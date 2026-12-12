# SPDX-License-Identifier: AGPL-3.0-only
"""Deterministic, policy-routed batch orchestration for bounded native validators."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from prometheus.autonomous_planner import AssessmentPlanner, PlannedAction
from prometheus.database import Database
from prometheus.findings import FindingRecord
from prometheus.knowledge_base.models import KnowledgeCitation
from prometheus.scope import RunScopeSnapshot
from prometheus.sqli import seed_input_candidates, sql_error_signal
from prometheus.validators import HeaderSecurityObservationValidator, SQLSyntaxProbeValidator
from prometheus.workflow import ApprovalWorkflow, WorkflowError


@dataclass(frozen=True, slots=True)
class AutonomousRunSummary:
    run_id: str
    considered: int
    proposed: int
    attempted: int
    blocked: int
    skipped: tuple[str, ...]
    stop_reason: str | None = None
    sql_results: tuple[str, ...] = ()


class AutonomousRunner:
    """Select only contract-supported candidates; the Policy Engine remains authoritative."""

    def __init__(
        self,
        database: Database,
        snapshot: RunScopeSnapshot,
        *,
        knowledge_retriever: Callable[[str], tuple[KnowledgeCitation, ...]] | None = None,
        data_root: str | Path = "recon_data",
    ) -> None:
        self.data_root = data_root
        self.database = database
        self.snapshot = snapshot
        self.workflow = ApprovalWorkflow(database)
        self.planner = AssessmentPlanner(snapshot, knowledge_retriever=knowledge_retriever)

    def run(
        self,
        run_id: str,
        *,
        maximum_actions: int = 10,
        finding_ids: tuple[str, ...] | None = None,
        cancelled: Callable[[], bool] | None = None,
        expected_plan: PlannedAction | None = None,
        expected_finding_hash: str | None = None,
    ) -> AutonomousRunSummary:
        if not 1 <= maximum_actions <= 100:
            raise ValueError("maximum_actions must be between 1 and 100")
        self.database.require_active_assessment(run_id, self.snapshot)
        if (expected_plan is not None or expected_finding_hash is not None) and (
            finding_ids is None or len(finding_ids) != 1
        ):
            raise ValueError("an expected plan/input must bind exactly one selected finding")
        if finding_ids is not None and (
            len(finding_ids) > 20
            or len(set(finding_ids)) != len(finding_ids)
            or any(not isinstance(value, str) or not value for value in finding_ids)
        ):
            raise ValueError("selected findings must be a bounded set of existing identifiers")
        discovery_gaps = seed_input_candidates(self.database, self.snapshot, run_id, data_root=self.data_root)
        with self.database.transaction() as connection:
            rows = connection.execute(
                """SELECT finding_id, record_json FROM findings
                   WHERE run_id=? AND scope_hash=? AND status IN ('candidate','needs_review')
                   ORDER BY CASE WHEN record_json LIKE '%SQLI%' THEN 0 ELSE 1 END, created_at, finding_id""",
                (run_id, self.snapshot.scope_hash),
            ).fetchall()
        if finding_ids is not None:
            rows = [row for row in rows if row["finding_id"] in finding_ids]
            if set(finding_ids) != {row["finding_id"] for row in rows}:
                raise ValueError("selected finding is unavailable in this active assessment")

        proposed = 0
        attempted = 0
        blocked = 0
        skipped: list[str] = list(discovery_gaps)
        sql_results: list[str] = []
        stop_reason: str | None = None
        considered = 0
        for row in rows:
            if cancelled and cancelled():
                stop_reason = "Assessment planning cancelled or time budget reached"
                break
            if attempted >= maximum_actions:
                skipped.append("Action budget reached; remaining input candidates were not tested")
                break
            considered += 1
            finding_id = row["finding_id"]
            try:
                finding = FindingRecord.model_validate_json(row["record_json"])
            except ValueError:
                skipped.append(f"{finding_id}: invalid persisted finding contract")
                continue
            if finding.run_id != run_id or finding.scope_hash != self.snapshot.scope_hash:
                skipped.append(f"{finding_id}: finding provenance does not match the active assessment")
                continue
            if (
                expected_finding_hash is not None
                and hashlib.sha256(finding.model_dump_json().encode("utf-8")).hexdigest() != expected_finding_hash
            ):
                raise ValueError("selected finding changed before dispatch; stale action refused")
            if finding.vulnerability_type.casefold() in {"sqli", "sqli_post", "sql_injection"}:
                with self.database.transaction() as c:
                    prior = c.execute(
                        "SELECT 1 FROM planner_steps WHERE run_id=? AND finding_id=? AND policy_hash=? AND json_extract(plan_json,'$.tool_name')='sql_syntax_probe_v1' LIMIT 1",
                        (run_id, finding_id, self.snapshot.policy_hash),
                    ).fetchone()
                if prior:
                    skipped.append(f"{finding_id}: prior planner step exists; review its recorded status")
                    continue
            plan = self.planner.plan(finding, expected_run_id=run_id)
            if expected_plan is not None and plan != expected_plan:
                raise ValueError("canonical validator plan changed before dispatch; stale action refused")
            step_id, fresh = self.database.reserve_planner_step(
                run_id,
                self.snapshot,
                finding,
                plan,
            )
            if not fresh:
                skipped.append(f"{finding_id}: prior planner step exists; review its recorded status")
                continue
            if plan.status != "ready" or plan.target_url is None or plan.method is None:
                skipped.append(f"{finding_id}: {plan.policy_reason}")
                continue

            if plan.tool_name == "sql_syntax_probe_v1":
                if attempted + 3 > maximum_actions:
                    self.database.begin_planner_step(step_id)
                    self.database.finish_planner_step(
                        step_id, status="blocked", reason="three-request SQL probe exceeds remaining action budget"
                    )
                    skipped.append("SQL differential requires three remaining requests; not dispatched")
                    continue
                self.database.begin_planner_step(step_id)
                workflow = ApprovalWorkflow(self.database, validator=SQLSyntaxProbeValidator())
                excerpts = []
                collected_ids = []
                action_id = None
                result = None
                try:
                    for value in ("SAFE_SQLI_A", "SAFE_SQLI_A_control", "SAFE_SQLI_A'"):
                        if cancelled and cancelled():
                            stop_reason = "SQL test cancelled or planning time budget reached; no conclusion"
                            blocked += 1
                            break
                        fields = plan.form_fields or tuple(parse_qsl(urlsplit(plan.target_url).query))
                        fields = tuple((name, value if i == 0 else "SAFE_SQLI_A") for i, (name, _) in enumerate(fields))
                        target = plan.target_url
                        if plan.method == "GET":
                            parts = urlsplit(target)
                            target = urlunsplit(parts._replace(query=urlencode(fields)))
                        preview = workflow.propose(
                            self.snapshot,
                            finding_id=finding_id,
                            method=plan.method,
                            target_url=target,
                            body_template=fields if plan.method == "POST" else None,
                            purpose=plan.purpose,
                            expected_impact=plan.expected_impact,
                            risk=plan.risk,
                            evidence_plan=plan.evidence_plan,
                        )
                        action_id = preview.action_id
                        proposed += 1
                        result = workflow.execute(
                            action_id, snapshot=self.snapshot, operator_identity_label="autonomous-policy-runner"
                        )
                        attempted += 1
                        collected_ids.extend(result.evidence_ids)
                        if result.status == "blocked":
                            blocked += 1
                            stop_reason = result.stop_reason
                            break
                        with self.database.transaction() as c:
                            row = c.execute(
                                "SELECT record_json FROM evidence WHERE evidence_id=?", (result.evidence_ids[-1],)
                            ).fetchone()
                        excerpts.append(json.loads(row[0]).get("excerpt") or "")
                except WorkflowError as exc:
                    self.database.finish_planner_step(
                        step_id,
                        status="blocked",
                        reason=str(exc),
                        action_id=action_id,
                        evidence_ids=tuple(collected_ids),
                    )
                    skipped.append(f"{finding_id}: SQL test blocked ({exc})")
                    continue
                except Exception as exc:
                    self.database.finish_planner_step(
                        step_id,
                        status="needs_review",
                        reason=type(exc).__name__,
                        action_id=action_id,
                        evidence_ids=tuple(collected_ids),
                    )
                    raise
                note = "SQL test interrupted; no conclusion"
                if len(excerpts) == 3:
                    signals = sql_error_signal(*excerpts)
                    note = (
                        "SQL error differential signal (" + ", ".join(signals) + "); human review required"
                        if signals
                        else "No SQL error differential observed; blind and other SQLi techniques remain untested"
                    )
                    sql_results.append(f"{finding_id}: {note}")
                    from prometheus.findings import FindingLedger, FindingTestEvent

                    FindingLedger(self.database).transition(
                        finding_id,
                        "needs_review",
                        test_event=FindingTestEvent(
                            status="test_attempted",
                            evidence_ids=tuple(collected_ids),
                            operator_identity_label="autonomous-policy-runner",
                            note=note,
                        ),
                    )
                self.database.finish_planner_step(
                    step_id,
                    status="blocked" if stop_reason else "completed",
                    reason=note,
                    action_id=action_id,
                    request_id=result.request_id if result else None,
                    evidence_ids=tuple(collected_ids),
                )
                if stop_reason:
                    break
                continue
            elif plan.tool_name == "header_security_observation_v1":
                workflow = ApprovalWorkflow(
                    self.database,
                    validator=HeaderSecurityObservationValidator(),
                )
            elif plan.tool_name == "inert_marker_xss_v1":
                workflow = self.workflow
            else:
                skipped.append(f"{finding_id}: selected tool has no native workflow adapter")
                continue
            self.database.begin_planner_step(step_id)
            action_id: str | None = None
            try:
                preview = workflow.propose(
                    self.snapshot,
                    finding_id=finding_id,
                    method=plan.method,
                    target_url=plan.target_url,
                    purpose=plan.purpose,
                    expected_impact=plan.expected_impact,
                    risk=plan.risk,
                    evidence_plan=plan.evidence_plan
                    + (
                        ("Advisory RAG chunk IDs (not finding evidence): " + ", ".join(plan.knowledge_chunk_ids),)
                        if plan.knowledge_chunk_ids
                        else ()
                    ),
                )
                action_id = preview.action_id
                proposed += 1
                result = workflow.execute(
                    preview.action_id,
                    snapshot=self.snapshot,
                    operator_identity_label="autonomous-policy-runner",
                )
            except WorkflowError as exc:
                self.database.finish_planner_step(
                    step_id,
                    status="blocked",
                    reason=str(exc),
                    action_id=action_id,
                )
                skipped.append(f"{finding_id}: policy workflow blocked the action ({exc})")
                continue
            except Exception as exc:
                self.database.finish_planner_step(
                    step_id,
                    status="needs_review",
                    reason=type(exc).__name__,
                    action_id=action_id,
                )
                raise
            self.database.finish_planner_step(
                step_id,
                status="blocked" if result.status == "blocked" else "completed",
                reason=result.stop_reason or result.status,
                action_id=action_id,
                request_id=result.request_id,
                evidence_ids=result.evidence_ids,
            )
            attempted += 1
            if result.status == "blocked":
                blocked += 1
                stop_reason = result.stop_reason or "validator blocked the operation"
                break

        return AutonomousRunSummary(
            run_id=run_id,
            considered=considered,
            proposed=proposed,
            attempted=attempted,
            blocked=blocked,
            skipped=tuple(skipped),
            stop_reason=stop_reason,
            sql_results=tuple(sql_results),
        )
