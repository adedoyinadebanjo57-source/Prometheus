# SPDX-License-Identifier: AGPL-3.0-only
"""Explicit operator links and deterministic reconciliation; never executes a test."""

from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime

from prometheus.engagement_ops.state import digest, now, safe_text
from prometheus.evidence import EvidenceRecord
from prometheus.findings import FindingRecord
from prometheus.investigation import base_hypotheses, inventory_records, save_note
from prometheus.investigation_flow.compatibility import compatibility_for
from prometheus.workflow_models import ActionPreview

OUTCOMES = frozenset(
    {
        "completed_observation",
        "negative_observation",
        "inconclusive",
        "execution_failed",
        "timeout",
        "missing_evidence",
        "requires_human_review",
        "unsupported_interpretation",
        "verified_finding",
    }
)


def _action(database, snapshot, run_id, action_id):
    with database.transaction() as connection:
        action = connection.execute(
            "SELECT * FROM workflow_actions WHERE action_id=? AND run_id=? AND scope_hash=?",
            (action_id, run_id, snapshot.scope_hash),
        ).fetchone()
        if action is None:
            raise ValueError("Action is absent or belongs to a foreign assessment")
        finding = connection.execute(
            "SELECT record_json FROM findings WHERE finding_id=? AND run_id=? AND scope_hash=?",
            (action["finding_id"], run_id, snapshot.scope_hash),
        ).fetchone()
        policy = connection.execute(
            "SELECT * FROM policy_decisions WHERE decision_id=? AND run_id=? AND scope_hash=?",
            (action["policy_decision_id"], run_id, snapshot.scope_hash),
        ).fetchone()
    preview = ActionPreview.from_record_json(action["preview_json"])
    if (
        preview.action_id != action_id
        or preview.run_id != run_id
        or preview.scope_hash != snapshot.scope_hash
        or preview.finding_id != action["finding_id"]
        or preview.action_hash != action["action_hash"]
        or finding is None
        or policy is None
        or not policy["allowed"]
        or policy["policy_hash"] != snapshot.policy_hash
        or policy["tool_version"] != preview.tool_version
        or policy["tool_schema_hash"] != preview.tool_schema_hash
    ):
        raise ValueError("Existing action/decision provenance is inconsistent")
    finding = FindingRecord.model_validate_json(finding[0])
    if finding.run_id != run_id or finding.scope_hash != snapshot.scope_hash:
        raise ValueError("Action finding belongs to another assessment")
    from prometheus.policy import PolicyEngine

    decision = PolicyEngine(snapshot).evaluate(
        tool_name=preview.validator_id,
        action_class=preview.action_class,
        target_url=preview.normalized_url,
        method=preview.method,
        request_budget_cost=preview.request_budget_cost,
        parameters={"action_hash": preview.action_hash},
    )
    # Historical permission is recorded by the original decision. Recompute its
    # exact proposal identity without granting any current execution authority.
    if decision.proposal_hash != policy["proposal_hash"]:
        raise ValueError("Action arguments differ from the saved policy proposal")
    return dict(action), preview, finding


def bind_action(
    database,
    snapshot,
    run_id: str,
    hypothesis_id: str,
    action_id: str,
    *,
    operator: str,
    rationale: str,
    skills_directory="skills",
    cycle_id: str | None = None,
) -> dict:
    """Associate an already-created preview before execution, without approving it."""
    database.require_active_assessment(run_id, snapshot)
    operator, rationale = safe_text(operator, 120).strip(), safe_text(rationale, 1000).strip()
    if not operator or not rationale:
        raise ValueError("Operator identity and rationale are required for a durable link")
    _, hypotheses, records = base_hypotheses(
        database, snapshot, run_id, skills_directory=skills_directory, include_manual=True
    )
    h = next((item for item in hypotheses if item.hypothesis_id == hypothesis_id), None)
    if h is None:
        raise ValueError("Selected hypothesis is unavailable in this engagement")
    action, preview, finding = _action(database, snapshot, run_id, action_id)
    if (
        finding.skill_id != h.skill_id
        or finding.skill_version != h.skill_version
        or finding.skill_hash != h.skill_hash
        or not set(h.evidence_ids) <= set(finding.evidence_ids)
    ):
        raise ValueError("Action finding does not preserve the hypothesis skill/source evidence")
    args = {"method": preview.method, "target_url": preview.normalized_url}
    if preview.body_template:
        args["form_fields"] = dict(preview.body_template)
    readiness = compatibility_for(
        database, snapshot, h, capability=preview.validator_id, arguments=args, operator_confirmed=True
    )
    if readiness.status not in {"available_and_permitted", "available_requires_approval"}:
        raise ValueError("The existing action is not compatible with this hypothesis")
    if cycle_id:
        with database.transaction() as connection:
            cycle = connection.execute(
                "SELECT input_json,proposal_json FROM ai_planning_cycles "
                "WHERE cycle_id=? AND run_id=? AND scope_hash=?",
                (cycle_id, run_id, snapshot.scope_hash),
            ).fetchone()
        if (
            cycle is None
            or json.loads(cycle[0]).get("workflow_mode") != "operator_review"
            or hypothesis_id not in json.loads(cycle[1] or "{}").get("hypothesis_ids", ())
        ):
            raise ValueError("Planning cycle did not recommend this operator hypothesis")
    for record in records:
        if record.get("review_record_type") == "operator_investigation_link" and record["action_id"] == action_id:
            if (
                record["hypothesis_id"] != hypothesis_id
                or record["recommendation_id"] != h.recommendation_id
                or record["action_hash"] != preview.action_hash
            ):
                raise ValueError("Existing action is already associated with a different hypothesis/revision")
            return {key: value for key, value in record.items() if key != "_recorded_at"}
    identity = digest(("operator-investigation-link-v1", run_id, snapshot.scope_hash, action_id))
    from prometheus.engagement_ops.planner import operation_fingerprint

    record = {
        "source": "skill-review:link:" + identity,
        "review_record_type": "operator_investigation_link",
        "intent_id": identity,
        "hypothesis_id": hypothesis_id,
        "recommendation_id": h.recommendation_id,
        "endpoint_id": h.endpoint_id,
        "skill_id": h.skill_id,
        "skill_version": h.skill_version,
        "skill_hash": h.skill_hash,
        "action_id": action_id,
        "action_hash": preview.action_hash,
        "finding_id": finding.finding_id,
        "capability": preview.validator_id,
        "operation_fingerprint": operation_fingerprint(snapshot, preview.validator_id, args),
        "bound_evidence_ids": list(h.evidence_ids),
        "operator": operator,
        "rationale": rationale,
        "cycle_id": cycle_id,
        "linked_at": now(),
        "epistemic_state": "inferred",
    }
    save_note(database, snapshot, run_id, identity, record, active=True, fresh_action=(action_id, preview.action_hash))
    return record


def _validate_link(snapshot, h, intent, preview, finding):
    if (
        intent["hypothesis_id"] != h.hypothesis_id
        or intent["endpoint_id"] != h.endpoint_id
        or intent["action_hash"] != preview.action_hash
        or intent["action_id"] != preview.action_id
        or intent["capability"] != preview.validator_id
        or preview.validator_id not in h.capability_references
        or finding.finding_id != intent["finding_id"]
        or finding.skill_id != intent["skill_id"]
        or finding.skill_hash != intent["skill_hash"]
        or finding.skill_version != intent["skill_version"]
        or intent["skill_hash"] != h.skill_hash
        or intent["skill_version"] != h.skill_version
        or intent.get("run_id", h.run_id) != h.run_id
        or intent.get("scope_hash", snapshot.scope_hash) != snapshot.scope_hash
        or intent.get("policy_hash", snapshot.policy_hash) != snapshot.policy_hash
        or not set(intent["bound_evidence_ids"]) <= set(finding.evidence_ids)
    ):
        raise ValueError("Investigation link provenance is inconsistent")


def _saved_approvals(
    connection: sqlite3.Connection, preview: ActionPreview, requests: list[dict], *, required: bool
) -> None:
    """Validate historical consent at request time, never renew or authorize it."""
    for request in requests:
        approval_id = request["approval_id"]
        if not approval_id:
            if required:
                raise ValueError("Saved execution is missing its required exact-action approval")
            continue
        approval = connection.execute(
            "SELECT * FROM approvals WHERE approval_id=? AND action_id=? AND run_id=?",
            (approval_id, preview.action_id, preview.run_id),
        ).fetchone()
        if (
            approval is None
            or approval["action_hash"] != preview.action_hash
            or approval["scope_hash"] != preview.scope_hash
            or approval["consumed_at"] is None
        ):
            raise ValueError("Saved execution approval provenance is inconsistent")
        approved = ActionPreview.from_record_json(approval["preview_json"])
        if (
            approved.action_id != preview.action_id
            or approved.run_id != preview.run_id
            or approved.finding_id != preview.finding_id
            or approved.scope_hash != preview.scope_hash
            or approved.action_hash != preview.action_hash
        ):
            raise ValueError("Saved approval preview differs from the executed action")
        actor = connection.execute(
            """SELECT 1 FROM workflow_events WHERE action_id=? AND run_id=?
               AND scope_hash=? AND action_hash=? AND created_at=?
               AND event_type='approved' AND to_status='approved'
               AND operator_identity_label IS NOT NULL AND trim(operator_identity_label)<>''""",
            (preview.action_id, preview.run_id, preview.scope_hash, preview.action_hash, approval["created_at"]),
        ).fetchone()
        if actor is None:
            raise ValueError("Saved approval has no matching recorded operator identity")
        try:
            started = datetime.fromisoformat(request["started_at"])
            created = datetime.fromisoformat(approval["created_at"])
            expires = datetime.fromisoformat(approval["expires_at"])
            consumed = datetime.fromisoformat(approval["consumed_at"])
            if any(value.utcoffset() is None for value in (started, created, expires, consumed)):
                raise ValueError("Saved approval timestamps require timezones")
            if not created <= consumed <= started < expires:
                raise ValueError("Saved approval was not valid when the request began")
        except (TypeError, OverflowError) as exc:
            raise ValueError("Saved approval timestamps are invalid") from exc


def _execution(database, snapshot, h, intent):
    action, preview, finding = _action(database, snapshot, h.run_id, intent["action_id"])
    _validate_link(snapshot, h, intent, preview, finding)
    original = next(
        (
            r
            for r in inventory_records(database, snapshot, h.run_id)
            if r.get("review_record_type") == "advisory_skill_recommendation"
            and r.get("recommendation", {}).get("recommendation_id") == intent["recommendation_id"]
        ),
        None,
    )
    if (
        original is None
        or original.get("review_question_id") != h.hypothesis_id
        or original["recommendation"]["skill_hash"] != intent["skill_hash"]
        or set(original["recommendation"]["evidence_ids"]) != set(intent["bound_evidence_ids"])
    ):
        raise ValueError("Investigation association has no matching original skill/evidence revision")
    if action["status"] in {"approved", "awaiting_approval", "executing"}:
        return None
    with database.transaction() as connection:
        requests = [
            dict(r)
            for r in connection.execute(
                "SELECT * FROM requests WHERE run_id=? AND scope_hash=? "
                "AND policy_decision_id=? ORDER BY started_at LIMIT 3",
                (h.run_id, snapshot.scope_hash, action["policy_decision_id"]),
            )
        ]
        events = [
            dict(r)
            for r in connection.execute(
                "SELECT * FROM workflow_events WHERE action_id=? AND run_id=? "
                "AND scope_hash=? AND action_hash=? ORDER BY created_at,event_id",
                (action["action_id"], h.run_id, snapshot.scope_hash, preview.action_hash),
            )
        ]
        rows = connection.execute(
            "SELECT record_json FROM evidence WHERE run_id=? AND scope_hash=? "
            "AND request_id IN (SELECT request_id FROM requests WHERE policy_decision_id=? AND run_id=? AND scope_hash=?)",
            (h.run_id, snapshot.scope_hash, action["policy_decision_id"], h.run_id, snapshot.scope_hash),
        ).fetchall()
        _saved_approvals(
            connection,
            preview,
            requests,
            required=(
                snapshot.program.execution_policy.individual_action_approval
                or preview.validator_id == "custom_operator_probe_v1"
            ),
        )
    linked_at = max(
        datetime.fromisoformat(intent["linked_at"]),
        datetime.fromisoformat(intent.get("_recorded_at", intent["linked_at"])),
    )
    if any(datetime.fromisoformat(r["started_at"]) < linked_at for r in requests):
        raise ValueError("The result predates its operator association")
    if any(
        r["normalized_url"] != preview.normalized_url
        or r["method"] != preview.method
        or r["scope_decision"] != "allowed"
        for r in requests
    ):
        raise ValueError("Recorded execution target/method differs from the linked preview")
    evidence = [EvidenceRecord.model_validate_json(row[0]) for row in rows]
    request_ids = {r["request_id"] for r in requests}
    if any(
        e.run_id != h.run_id or e.scope_hash != snapshot.scope_hash or e.request_id not in request_ids for e in evidence
    ):
        raise ValueError("Execution evidence has foreign assessment/request provenance")
    hashes = {r["request_id"]: r["response_hash"] for r in requests}
    if any(
        e.kind == "http_response" and hashes[e.request_id] and e.content_hash != hashes[e.request_id] for e in evidence
    ):
        raise ValueError("HTTP response evidence differs from its recorded response hash")
    refs = sorted(e.evidence_id for e in evidence)
    response_refs = {e.request_id for e in evidence if e.kind == "http_response"}
    input_refs = {e.request_id for e in evidence if e.kind == "http_request"}
    terminal = [e for e in events if e["to_status"] == action["status"]]
    history = [e for e in finding.test_history if set(e.evidence_ids) and set(e.evidence_ids) <= set(refs)]
    outcome = "unsupported_interpretation"
    if action["status"] in {"blocked", "cancelled"}:
        outcome = (
            "timeout"
            if any(
                re.search(r"\b(?:ReadTimeout|ConnectTimeout|TimeoutException|TimeoutExpired)\b", e["rationale"] or "")
                for e in terminal
            )
            else "execution_failed"
        )
    elif action["status"] == "completed":
        if (
            not terminal
            or len(requests) != 1
            or not response_refs
            or not input_refs
            or requests[0]["status_code"] is None
            or not requests[0]["response_hash"]
        ):
            outcome = "missing_evidence"
        elif finding.status == "verified" and finding.operator_confirmation is not None:
            outcome = "verified_finding"
        elif any(e.status == "not_reproduced" for e in history):
            outcome = "negative_observation"
        elif requests[0]["status_code"] >= 400:
            outcome = "inconclusive"
        elif preview.validator_id == "header_security_observation_v1":
            outcome = "completed_observation"
        else:
            # A single marker or SQL request does not establish executable XSS
            # or a completed comparison. Preserve uncertainty and human review.
            outcome = "requires_human_review"
    source_digest = digest(
        (
            intent["intent_id"],
            action["status"],
            action["action_hash"],
            [(r["request_id"], r["status_code"], r["response_hash"]) for r in requests],
            refs,
            [(e["event_id"], e["to_status"]) for e in terminal],
            [(e.status, e.evidence_ids) for e in history],
            finding.status if finding.operator_confirmation else None,
        )
    )
    return {
        "source": "skill-review:reconciliation:" + source_digest,
        "review_record_type": "investigation_reconciliation",
        "reconciliation_id": source_digest,
        "intent_id": intent["intent_id"],
        "hypothesis_id": h.hypothesis_id,
        "recommendation_id": intent["recommendation_id"],
        "action_id": preview.action_id,
        "action_hash": preview.action_hash,
        "capability": preview.validator_id,
        "request_ids": sorted(request_ids),
        "evidence_ids": refs,
        "investigation_status": outcome,
        "execution_status": action["status"],
        "authoritative_finding_status": finding.status,
        "verified_finding_id": finding.finding_id if outcome == "verified_finding" else None,
        "epistemic_state": "inferred",
        "interpretation_version": "operator-reconciliation-v1",
    }


def related_results(database, snapshot, hypothesis, records):
    """Validate stored associations; never infer a durable link from similar URLs."""
    links = {
        r["intent_id"]: r
        for r in records
        if r.get("review_record_type") == "operator_investigation_link"
        and r.get("hypothesis_id") == hypothesis.hypothesis_id
    }
    results = []
    for record in records:
        if (
            record.get("review_record_type") != "investigation_reconciliation"
            or record.get("hypothesis_id") != hypothesis.hypothesis_id
        ):
            continue
        intent = links.get(record.get("intent_id"))
        if (
            intent is None
            or record.get("investigation_status") not in OUTCOMES
            or record.get("execution_authorized") is not False
        ):
            raise ValueError("Reconciliation has no valid operator association/status")
        actual = _execution(database, snapshot, hypothesis, intent)
        if actual is None or not set(record.get("evidence_ids", ())) <= set(actual["evidence_ids"]):
            raise ValueError("Reconciliation references missing or unrelated execution evidence")
        if record["action_hash"] != actual["action_hash"] or record["capability"] != actual["capability"]:
            raise ValueError("Reconciliation action contract changed")
        if record["investigation_status"] == "negative_observation" and actual["investigation_status"] not in {
            "negative_observation",
            "verified_finding",
        }:
            raise ValueError("No authoritative negative observation supports this interpretation")
        if (
            record["investigation_status"] == "verified_finding"
            and actual["investigation_status"] != "verified_finding"
        ):
            raise ValueError("Only the existing human verification workflow can establish verification")
        if (
            record["reconciliation_id"] == actual["reconciliation_id"]
            and record["investigation_status"] != actual["investigation_status"]
        ):
            raise ValueError("Reconciliation interpretation differs from its authoritative source")
        results.append(
            {
                key: record.get(key)
                for key in (
                    "reconciliation_id",
                    "action_id",
                    "capability",
                    "recommendation_id",
                    "investigation_status",
                    "execution_status",
                    "evidence_ids",
                    "verified_finding_id",
                )
            }
        )
    return results


def recorded_fingerprints(database, snapshot, run_id):
    from prometheus.engagement_ops.planner import operation_fingerprint

    with database.transaction() as connection:
        rows = connection.execute(
            "SELECT action_id FROM workflow_actions WHERE run_id=? AND scope_hash=? "
            "AND status NOT IN ('approved','awaiting_approval') LIMIT 2001",
            (run_id, snapshot.scope_hash),
        ).fetchall()
    if len(rows) > 2000:
        raise ValueError("Action history exceeds the review bound")
    result = set()
    for row in rows:
        _, preview, _ = _action(database, snapshot, run_id, row[0])
        args = {
            "target_url": preview.normalized_url,
            "method": preview.method,
            "form_fields": dict(preview.body_template or ()),
        }
        result.add(operation_fingerprint(snapshot, preview.validator_id, args))
    # Existing planner decisions already persist the same semantic fingerprint;
    # reuse it for suppression without asserting any hypothesis/result relation.
    from prometheus.engagement_ops.state import EngagementStore

    view = EngagementStore(database, snapshot).read(run_id)
    for cycle in view.cycles:
        fingerprint = cycle.get("action_fingerprint")
        if fingerprint:
            result.add(fingerprint)
    for step in view.actions:
        plan = json.loads(step["plan_json"])
        if plan.get("tool_name"):
            result.add(
                operation_fingerprint(
                    snapshot,
                    plan["tool_name"],
                    {
                        "target_url": plan.get("target_url"),
                        "method": plan.get("method"),
                        "form_fields": plan.get("form_fields", {}),
                    },
                )
            )
    return result


def reconcile_results(database, snapshot, run_id: str, *, skills_directory="skills") -> dict:
    """Append idempotent interpretations of actual ledger records, even after stop."""
    # Parsing, approval/evidence verification, new notes and inventory refresh
    # are one local transaction. A later failure cannot leave partial feedback.
    with database.transaction():
        return _reconcile_results(database, snapshot, run_id, skills_directory=skills_directory)


def _reconcile_results(database, snapshot, run_id: str, *, skills_directory="skills") -> dict:
    """Existing reconciliation logic inside the caller-owned atomic unit."""
    _, hypotheses, records = base_hypotheses(
        database, snapshot, run_id, skills_directory=skills_directory, include_manual=True
    )
    by_id = {h.hypothesis_id: h for h in hypotheses}
    new, pending, outcomes = 0, 0, []
    for intent in records:
        if intent.get("review_record_type") != "operator_investigation_link":
            continue
        h = by_id.get(intent["hypothesis_id"])
        if h is None:
            raise ValueError("Operator link references an unavailable hypothesis")
        result = _execution(database, snapshot, h, intent)
        if result is None:
            pending += 1
            continue
        prior = related_results(database, snapshot, h, records)
        result["from_status"] = prior[-1]["investigation_status"] if prior else "eligible_for_investigation"
        new += int(save_note(database, snapshot, run_id, result["reconciliation_id"], result))
        outcomes.append(
            {key: result[key] for key in ("hypothesis_id", "action_id", "investigation_status", "evidence_ids")}
        )
    from prometheus.engagement_ops.state import EngagementStore

    store = EngagementStore(database, snapshot)
    view = store.refresh(run_id) if new else store.read(run_id)
    return {
        "new_reconciliations": new,
        "pending_actions": pending,
        "outcomes": outcomes,
        "inventory_state_hash": view.state_hash,
        "state_refreshed": bool(new),
        "execution_authorized": False,
    }
