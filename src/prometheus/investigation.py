# SPDX-License-Identifier: AGPL-3.0-only
"""Validated operator investigation projections; existing findings stay canonical."""

from __future__ import annotations

import json

from prometheus.engagement_ops.state import EngagementStore, digest, now, safe_text
from prometheus.investigation_flow.compatibility import compatibility_for, recorded_arguments
from prometheus.investigation_flow.models import InvestigationHypothesis, OperatorReviewContext
from prometheus.skill_ops.intelligence import SkillRecommendation
from prometheus.skills import SkillLoader


def inventory_records(database, snapshot, run_id: str) -> list[dict]:
    """Read bounded same-engagement notes without importing raw tool output."""
    EngagementStore(database, snapshot)._run(run_id)
    with database.transaction() as connection:
        rows = connection.execute(
            "SELECT record_json,created_at FROM engagement_inventory "
            "WHERE run_id=? AND scope_hash=? AND kind='observation' ORDER BY created_at,item_id LIMIT ?",
            (run_id, snapshot.scope_hash, EngagementStore.MAX_ROWS + 1),
        ).fetchall()
    if len(rows) > EngagementStore.MAX_ROWS:
        raise ValueError("Investigation view exceeds the inventory bound")
    records = []
    for row in rows:
        record = json.loads(row[0])
        if not isinstance(record, dict):
            raise ValueError("Malformed investigation inventory record")
        if str(record.get("source", "")).startswith("skill-review:"):
            records.append({**record, "_recorded_at": row[1]})
    return records


def save_note(
    database,
    snapshot,
    run_id: str,
    identity: str,
    record: dict,
    *,
    active: bool = False,
    fresh_action: tuple[str, str] | None = None,
) -> bool:
    """Atomically append a bounded inferred note, never a finding transition."""
    EngagementStore(database, snapshot)._run(run_id)
    item_id = digest((run_id, snapshot.scope_hash, "observation", identity))
    value = {
        **record,
        "id": item_id,
        "run_id": run_id,
        "scope_hash": snapshot.scope_hash,
        "policy_hash": snapshot.policy_hash,
        "execution_authorized": False,
    }
    encoded = json.dumps(value, sort_keys=True)
    if len(encoded.encode()) > 24000:
        raise ValueError("Investigation note exceeds its size bound")
    with database.transaction() as connection:
        row = connection.execute(
            "SELECT status FROM runs WHERE run_id=? AND scope_hash=?", (run_id, snapshot.scope_hash)
        ).fetchone()
        if row is None or (active and row[0] != "active"):
            raise ValueError("Investigation write requires the matching active assessment")
        if fresh_action:
            action = connection.execute(
                "SELECT status,action_hash,policy_decision_id FROM workflow_actions "
                "WHERE action_id=? AND run_id=? AND scope_hash=?",
                (fresh_action[0], run_id, snapshot.scope_hash),
            ).fetchone()
            if (
                action is None
                or action["status"] not in {"approved", "awaiting_approval"}
                or action["action_hash"] != fresh_action[1]
                or connection.execute(
                    "SELECT 1 FROM requests WHERE run_id=? AND scope_hash=? AND policy_decision_id=?",
                    (run_id, snapshot.scope_hash, action["policy_decision_id"]),
                ).fetchone()
            ):
                raise ValueError("An investigation link must precede the exact existing action execution")
        if connection.execute("SELECT 1 FROM engagement_inventory WHERE item_id=?", (item_id,)).fetchone():
            return False
        count = connection.execute(
            "SELECT COUNT(*) FROM engagement_inventory WHERE run_id=? AND scope_hash=?", (run_id, snapshot.scope_hash)
        ).fetchone()[0]
        if count >= EngagementStore.MAX_ROWS:
            raise ValueError("Investigation notes exceed the inventory limit")
        connection.execute(
            "INSERT INTO engagement_inventory VALUES (?,?,?,?,?,?)",
            (item_id, run_id, snapshot.scope_hash, "observation", encoded, now()),
        )
    return True


def base_hypotheses(database, snapshot, run_id: str, *, skills_directory="skills", include_manual=False):
    """Validate every latest question against canonical scope, source and skill bytes."""
    view = EngagementStore(database, snapshot).read(run_id)
    records = inventory_records(database, snapshot, run_id)
    latest = {}
    for record in records:
        if record.get("review_record_type") == "advisory_skill_recommendation":
            question = record.get("review_question_id")
            if not isinstance(question, str) or not question:
                raise ValueError("Saved hypothesis is missing its stable question identity")
            latest[question] = record
    skills = {s.skill_id: s for s in SkillLoader(skills_directory).load_all()}
    endpoints = {row["id"]: row for row in view.endpoints}
    assets = {row["id"] for row in view.assets}
    observations = {
        row["id"]: row for row in view.observations if not str(row.get("source", "")).startswith("skill-review:")
    }
    with database.transaction() as connection:
        rows = connection.execute(
            "SELECT evidence_id,record_json FROM evidence WHERE run_id=? AND scope_hash=? LIMIT ?",
            (run_id, snapshot.scope_hash, EngagementStore.MAX_ROWS + 1),
        ).fetchall()
    if len(rows) > EngagementStore.MAX_ROWS:
        raise ValueError("Investigation evidence exceeds the supported bound")
    evidence = {r[0] for r in rows}
    from prometheus.evidence import EvidenceRecord

    for row in rows:
        record = EvidenceRecord.model_validate_json(row["record_json"])
        if (
            record.evidence_id != row["evidence_id"]
            or record.run_id != run_id
            or record.scope_hash != snapshot.scope_hash
        ):
            raise ValueError("Hypothesis evidence record has inconsistent assessment provenance")
    hypotheses = []
    for question, record in latest.items():
        recommendation = SkillRecommendation.model_validate(record["recommendation"])
        skill = skills.get(recommendation.skill_id)
        if (
            not skill
            or not skill.metadata.intelligence
            or skill.metadata.intelligence.review_status != "author_reviewed"
            or skill.sha256 != recommendation.skill_hash
            or skill.version != recommendation.skill_version
        ):
            raise ValueError("Saved hypothesis has stale or unreviewed skill provenance; refresh its review")
        endpoint = endpoints.get(recommendation.endpoint_id)
        if endpoint is None or endpoint["asset_id"] not in assets:
            raise ValueError("Hypothesis references a foreign endpoint/asset")
        snapshot.check_url(endpoint["url"])
        if question != digest((run_id, snapshot.scope_hash, endpoint["id"], skill.skill_id)):
            raise ValueError("Hypothesis identity differs from its engagement/skill")
        if (
            record.get("run_id", run_id) != run_id
            or record.get("scope_hash", snapshot.scope_hash) != snapshot.scope_hash
            or record.get("policy_hash", snapshot.policy_hash) != snapshot.policy_hash
        ):
            raise ValueError("Hypothesis belongs to a foreign assessment")
        refs = set(recommendation.evidence_ids)
        support = set(recommendation.supporting_observation_ids)
        contrary = set(recommendation.contradicting_observation_ids)
        if not refs or not refs <= evidence or set(record.get("evidence_ids", ())) != refs:
            raise ValueError("Hypothesis contains foreign or inconsistent evidence")
        if not support or not (support | contrary) <= set(observations):
            raise ValueError("Hypothesis contains foreign observation references")
        if any(observations[key].get("endpoint_id") != endpoint["id"] for key in support | contrary):
            raise ValueError("Hypothesis contains unrelated endpoint observations")
        supported = {ref for key in support for ref in observations[key].get("evidence_ids", ())}
        if not refs <= supported:
            raise ValueError("Hypothesis evidence is not supported by its observations")
        if tuple(recommendation.capability_references) != skill.metadata.intelligence.compatible_capabilities:
            raise ValueError("Hypothesis capability reference differs from its reviewed skill")
        if skill.selection.manual_only and not include_manual:
            continue
        if len(support) > 8 or len(contrary) > 8 or len(refs) > 10:
            raise ValueError("Hypothesis references exceed the bounded planner projection; narrow its review")
        hypotheses.append(
            InvestigationHypothesis(
                hypothesis_id=question,
                recommendation_id=recommendation.recommendation_id,
                run_id=run_id,
                scope_hash=snapshot.scope_hash,
                policy_hash=snapshot.policy_hash,
                skill_id=skill.skill_id,
                skill_version=skill.version,
                skill_hash=skill.sha256,
                endpoint_id=endpoint["id"],
                asset_id=endpoint["asset_id"],
                target=endpoint["url"],
                method=endpoint["method"],
                observation_refs=tuple(sorted(support))[:8],
                evidence_ids=tuple(sorted(refs))[:10],
                contradicting_observation_refs=tuple(sorted(contrary)),
                missing_prerequisites=tuple(safe_text(s, 200) for s in recommendation.missing_preconditions[:4]),
                capability_references=recommendation.capability_references,
                uncertainty="Missing prerequisites need operator review; relevance is not proof or execution authority.",
                manual_only=skill.selection.manual_only,
                priority=recommendation.priority_score,
                guidance=tuple(safe_text(s, 220) for s in recommendation.analysis_guidance),
            )
        )
    return view, tuple(sorted(hypotheses, key=lambda h: (-h.priority, h.hypothesis_id))), records


def investigation_view(
    database, snapshot, run_id: str, *, skills_directory="skills", include_manual=False, maximum=8
) -> OperatorReviewContext:
    """Refresh a non-executable projection from existing records, without dispatch."""
    from prometheus.engagement_ops.planner import operation_fingerprint
    from prometheus.investigation_flow.reconcile import recorded_fingerprints, related_results

    if type(maximum) is not int or not 1 <= maximum <= 8:
        raise ValueError("Operator context supports one to eight hypotheses")
    view, hypotheses, records = base_hypotheses(
        database, snapshot, run_id, skills_directory=skills_directory, include_manual=include_manual
    )
    rows, gaps = [], []
    fingerprints = recorded_fingerprints(database, snapshot, run_id)
    for h in hypotheses[:maximum]:
        results = related_results(database, snapshot, h, records)
        current = [r for r in results if r["recommendation_id"] == h.recommendation_id]
        bound = [
            r
            for r in records
            if r.get("review_record_type") == "operator_investigation_link"
            and r.get("hypothesis_id") == h.hypothesis_id
        ]
        compatibility = compatibility_for(database, snapshot, h, operator_confirmed=bool(bound))
        status = (
            "eligible_for_investigation"
            if compatibility.status == "available_and_permitted"
            else "requires_human_review"
            if compatibility.status in {"analysis_only", "available_requires_approval"}
            else "awaiting_prerequisites"
        )
        suppressed = bool(current)
        if current:
            status = current[-1]["investigation_status"]
        args = recorded_arguments(database, snapshot, h)
        if args and h.capability_references:
            fingerprint = operation_fingerprint(snapshot, h.capability_references[0], args)
            suppressed = suppressed or fingerprint in fingerprints
        if bound and not current:
            with database.transaction() as connection:
                action = connection.execute(
                    "SELECT status FROM workflow_actions WHERE action_id=? AND run_id=? AND scope_hash=?",
                    (bound[-1]["action_id"], run_id, snapshot.scope_hash),
                ).fetchone()
            if action and action[0] == "executing":
                status = "investigation_in_progress"
                suppressed = True
        rows.append(
            h.model_copy(
                update={
                    "compatibility": compatibility,
                    "investigation_status": status,
                    "prior_results": tuple(results[-4:]),
                    "recommended": not suppressed,
                    "repeat_suppressed": suppressed,
                    "review_reason": compatibility.reason,
                    "policy_requirements": (
                        f"Frozen policy: {snapshot.policy_hash}",
                        "Final existing workflow scope, lifecycle and budget checks are mandatory.",
                        "Exact operator approval required."
                        if snapshot.program.execution_policy.individual_action_approval
                        else "Existing frozen workflow permission applies; this recommendation grants none.",
                    ),
                }
            )
        )
        if compatibility.status not in {"available_and_permitted", "available_requires_approval"}:
            gaps.append(f"{h.skill_id}: {compatibility.status}: {compatibility.reason}")
    if len(hypotheses) > maximum:
        gaps.append("Additional hypotheses remain stored outside this bounded review window.")
    projection = OperatorReviewContext(
        run_id=run_id,
        scope_hash=snapshot.scope_hash,
        policy_hash=snapshot.policy_hash,
        hypotheses=tuple(rows),
        gaps=tuple(gaps[:20]),
    )
    projection.validate_view(view)
    return projection
