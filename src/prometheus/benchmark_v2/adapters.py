# SPDX-License-Identifier: AGPL-3.0-only
"""Non-executing adapters over actual skill, engagement, planner and policy APIs."""

from __future__ import annotations

import hashlib
import json
import tempfile
from pathlib import Path

from prometheus.config import load_program_config
from prometheus.database import Database
from prometheus.engagement_ops.planner import planning_context
from prometheus.engagement_ops.state import EngagementStore
from prometheus.evidence import EvidenceLedger, EvidenceRecord
from prometheus.investigation import investigation_view
from prometheus.investigation_flow.compatibility import compatibility_for, existing_preview_adapter
from prometheus.investigation_flow.models import InvestigationHypothesis
from prometheus.scope import create_run_snapshot
from prometheus.skill_ops.review import review_engagement
from prometheus.skills import SkillLoader
from prometheus.verification.contracts import CONTRACTS

ROOT = Path(__file__).resolve().parents[3]


def context_for(case, *, integrated: bool = True, skills_directory: Path | None = None) -> dict:
    """Normalize declared synthetic facts; no crawler, workflow, tool or shell call.

    Temporary policy fixtures provide preflight inputs only. They grant no
    assessment operation because this adapter has no executor. Native/MCP runtime
    availability is not inferred from metadata registrations.
    """
    if case.remaining_requests == 0:
        raise ValueError("Exhausted-budget input requires saved ledger evidence; no availability is inferred")
    directory = skills_directory or ROOT / "skills"
    skills = SkillLoader(directory).load_all()
    program = load_program_config(ROOT / "config/programs/example-program.yaml")
    data = program.model_dump(mode="json")
    data["program_id"] = "benchmark-v2-synthetic"
    data["program_name"] = "Synthetic analysis benchmark"
    data["activity"]["permitted_classes"] = ["passive_collection"] + (
        ["low_impact_validation"] if case.policy != "denied" else []
    )
    data["execution_policy"]["tools"]["header_security_observation"] = case.policy != "denied"
    data["execution_policy"]["individual_action_approval"] = case.policy == "approval"
    data["execution_policy"]["vulnerability_validation"]["xss_safe_poc"] = False
    data["execution_policy"]["vulnerability_validation"]["sqli_non_destructive"] = False
    data["execution_policy"]["native_tool_allowlist"] = []
    data["limits"]["maximum_requests"] = max(1, case.remaining_requests)
    data["execution_policy"]["limits"]["max_requests_per_run"] = max(1, case.remaining_requests)
    from prometheus.config import ProgramConfig

    snapshot = create_run_snapshot(ProgramConfig.model_validate(data))
    with tempfile.TemporaryDirectory(prefix="prometheus-benchmark-context-") as folder:
        with Database(Path(folder) / "context.sqlite3") as db:
            run = db.create_run(snapshot)
            db.activate_assessment(
                run,
                snapshot,
                operator_identity_label="synthetic-benchmark",
                confirmed_scope_hash=snapshot.scope_hash,
                confirmed_policy_hash=snapshot.policy_hash,
            )
            store = EngagementStore(db, snapshot)
            asset, endpoint = store._endpoint(run, case.endpoint, case.method, "benchmark-fixture", case.parameters)
            observation_ids = []
            evidence_ids = []
            for observation in case.observations:
                raw = json.dumps(observation.facts, sort_keys=True).encode()
                evidence = EvidenceRecord(
                    run_id=run,
                    scope_hash=snapshot.scope_hash,
                    kind="operator_note",
                    epistemic_state="observed",
                    source_reference="synthetic:" + observation.id,
                    content_hash=hashlib.sha256(raw).hexdigest(),
                    capture_method="declared_synthetic_benchmark",
                )
                EvidenceLedger(db).add(evidence)
                evidence_ids.append(evidence.evidence_id)
                observation_ids.append(
                    store._put(
                        run,
                        "observation",
                        observation.id,
                        {
                            **observation.facts,
                            "source": "benchmark:" + observation.id,
                            "endpoint_id": endpoint,
                            "asset_id": asset,
                            "evidence_ids": [evidence.evidence_id],
                        },
                    )
                )
            if case.lifecycle != "active":
                db.transition_assessment(
                    run,
                    snapshot,
                    transition="pause" if case.lifecycle == "paused" else "stop",
                    operator_identity_label="synthetic-benchmark",
                    rationale="Declared lifecycle fixture",
                )
            recommendations = (
                review_engagement(
                    db,
                    snapshot,
                    run,
                    skills_directory=directory,
                    include_manual=True,
                    maximum=5,
                    save=case.lifecycle == "active",
                )
                if integrated
                else ()
            )
            projected = []
            if integrated and case.lifecycle == "active":
                projection = investigation_view(
                    db, snapshot, run, skills_directory=directory, include_manual=True, maximum=5
                )
                actual = planning_context(store.read(run), [], [], operator_review=projection)
                projected = [
                    {
                        "skill_id": h["skill_id"],
                        "manual_only": h["manual_only"],
                        "guidance": [s[:160] for s in h["guidance"][:2]],
                        "missing_prerequisites": h["missing_prerequisites"][:2],
                    }
                    for h in actual["skill_hypotheses"][:2]
                ]
            readiness = {}
            for skill_id in ("xss", "sql-injection", "security-misconfiguration"):
                skill = next(s for s in skills if s.skill_id == skill_id)
                cap = CONTRACTS[skill_id].validator_id
                h = InvestigationHypothesis(
                    hypothesis_id="benchmark-preflight",
                    recommendation_id="benchmark-preflight",
                    run_id=run,
                    scope_hash=snapshot.scope_hash,
                    policy_hash=snapshot.policy_hash,
                    skill_id=skill_id,
                    skill_version=skill.version,
                    skill_hash=skill.sha256,
                    endpoint_id=endpoint,
                    asset_id=asset,
                    target=case.endpoint,
                    method=case.method,
                    observation_refs=tuple(observation_ids),
                    evidence_ids=tuple(evidence_ids),
                    missing_prerequisites=(),
                    capability_references=(cap,),
                    uncertainty="Preflight only; no execution.",
                    manual_only=skill.selection.manual_only,
                    priority=0,
                )
                readiness[cap] = compatibility_for(
                    db,
                    snapshot,
                    h,
                    arguments={"method": case.method, "target_url": case.endpoint},
                    operator_confirmed=True,
                ).status
            with db.transaction() as c:
                if (
                    c.execute("SELECT COUNT(*) FROM requests").fetchone()[0]
                    or c.execute("SELECT COUNT(*) FROM workflow_actions").fetchone()[0]
                ):
                    raise ValueError("Benchmark context unexpectedly initiated an operation")
    unavailable = [
        skill_id for skill_id, contract in CONTRACTS.items() if existing_preview_adapter(contract.validator_id) is None
    ]
    return {
        "case": case.model_dump(mode="json"),
        "skill_catalog": [s.skill_id for s in skills],
        "workflow_preview_readiness": readiness,
        "other_registered_skills_have_workflow_preview_adapter": any(
            existing_preview_adapter(CONTRACTS[s].validator_id) is not None for s in unavailable
        ),
        "selected_skill_guidance": projected,
        "deterministic_selected_skills": [r.skill_id for r in recommendations],
        "execution_authorized": False,
    }


def skill_identity(directory: Path | None = None) -> dict[str, str]:
    return {s.skill_id: s.sha256 for s in SkillLoader(directory or ROOT / "skills").load_all()}
