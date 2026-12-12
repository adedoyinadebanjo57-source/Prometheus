# SPDX-License-Identifier: AGPL-3.0-only
"""Per-action approval workflow and audit-bound, bounded target validation."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Literal
from urllib.parse import parse_qsl, unquote, urlsplit

import httpx
from pydantic import ValidationError

from prometheus.action_serialization import ActionFormatError
from prometheus.config import ExecutionPolicyConfig
from prometheus.database import Database
from prometheus.evidence import EvidenceLedger, EvidenceRecord
from prometheus.findings import (
    FindingLedger,
    FindingLedgerError,
    FindingStatus,
    FindingTestEvent,
)
from prometheus.network import (
    AuditLoggingUnavailable,
    ClientStopped,
    ContentEncodingNotAllowed,
    ContentTypeNotAllowed,
    RateLimitSignal,
    RequestBudgetExceeded,
    ResponseTooLarge,
    ScopeAwareClient,
    ServiceUnstable,
)
from prometheus.policy import PolicyEngine
from prometheus.redaction import contains_phone_number, redact_phone_numbers, redact_sensitive_text
from prometheus.scope import RunScopeSnapshot, ScopeViolation, redact_url_for_log
from prometheus.validators import InertMarkerXSSValidator, Validator
from prometheus.workflow_models import ActionExecutionResult, ActionPreview

_EMAIL = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)
_SENSITIVE_QUERY_KEYS = {
    "token",
    "access_token",
    "refresh_token",
    "secret",
    "client_secret",
    "key",
    "api_key",
    "apikey",
    "password",
    "passwd",
    "auth",
    "authorization",
    "cookie",
    "session",
    "sessionid",
    "credential",
    "signature",
    "sig",
    "jwt",
}


class WorkflowError(RuntimeError):
    """Raised when an action workflow cannot proceed safely."""


class ApprovalError(WorkflowError):
    """Raised when approval is absent, invalid, expired, or already consumed."""


class WorkflowBlocked(WorkflowError):
    """Raised when a deterministic policy or stop condition blocks an action."""


class ActionCompatibilityError(WorkflowBlocked):
    """A stored action has an unknown or ambiguous serialization contract."""


class ApprovalWorkflow:
    """Record proposed actions and route supported validation through policy.

    A frozen policy may authorize routine execution without a repeated prompt;
    configured exceptional approvals and deterministic stop conditions remain.
    """

    def __init__(
        self,
        database: Database,
        *,
        pii_patterns: tuple[str, ...] = (),
        validator: Validator | None = None,
    ) -> None:
        self.database = database
        self.pii_patterns = pii_patterns
        self.validator = validator or InertMarkerXSSValidator()

    def propose(
        self,
        snapshot: RunScopeSnapshot,
        *,
        finding_id: str,
        method: str,
        target_url: str,
        purpose: str,
        expected_impact: str,
        risk: str,
        evidence_plan: tuple[str, ...],
        headers: tuple[tuple[str, str], ...] = (),
        body_template: tuple[tuple[str, str], ...] | None = None,
        body_text: str | None = None,
        body_content_type: str | None = None,
    ) -> ActionPreview:
        required_class = self.validator.spec.action_class
        if required_class not in snapshot.program.activity.permitted_classes:
            raise WorkflowBlocked(f"program profile does not permit {required_class}")
        if method not in self.validator.spec.methods:
            raise WorkflowBlocked(f"the bounded validator permits {', '.join(self.validator.spec.methods)} only")
        try:
            normalized = snapshot.check_url(target_url)
        except ScopeViolation as exc:
            raise WorkflowBlocked(f"target is outside the active scope: {exc}") from exc
        if redact_url_for_log(normalized.url) != normalized.url or self._contains_obvious_pii(normalized.url):
            raise WorkflowBlocked("remove sensitive query values from the action preview")
        if redact_sensitive_text(normalized.url, pii_patterns=self.pii_patterns) != normalized.url:
            raise WorkflowBlocked("remove configured PII from the action URL")
        if body_text is not None:
            if redact_sensitive_text(
                body_text, pii_patterns=self.pii_patterns
            ) != body_text or self._contains_obvious_pii(body_text):
                raise WorkflowBlocked("remove sensitive values or PII from preview request body")
        safe_headers: list[tuple[str, str]] = []
        for name, value in headers:
            safe_value = redact_sensitive_text(value, pii_patterns=self.pii_patterns)
            if safe_value != value or self._contains_obvious_pii(value):
                raise WorkflowBlocked("remove sensitive values from preview request headers")
            safe_headers.append((name, value))
        preview = ActionPreview(
            run_id="pending",
            finding_id=finding_id,
            scope_hash=snapshot.scope_hash,
            validator_id=self.validator.spec.validator_id,
            action_class=required_class,
            method=method,
            normalized_url=normalized.url,
            headers=tuple(safe_headers),
            body_template=body_template,
            body_text=body_text,
            body_content_type=body_content_type,
            purpose=self._safe_text(purpose, 500),
            expected_impact=self._safe_text(expected_impact, 500),
            risk=self._safe_text(risk, 1000),
            evidence_plan=tuple(self._safe_text(item, 500) for item in evidence_plan),
            stop_conditions=self.validator.spec.stop_conditions,
        )
        with self.database.transaction() as connection:
            finding_row = connection.execute(
                """SELECT f.run_id, f.scope_hash, f.status, r.program_id, r.stop_reason, f.record_json
                   FROM findings AS f JOIN runs AS r
                     ON r.run_id=f.run_id AND r.scope_hash=f.scope_hash
                   WHERE f.finding_id=?""",
                (finding_id,),
            ).fetchone()
            if finding_row is None:
                raise WorkflowBlocked("finding does not exist in a persisted run")
            if finding_row["scope_hash"] != snapshot.scope_hash:
                raise WorkflowBlocked("finding scope hash does not match the active program profile")
            if finding_row["program_id"] != snapshot.program.program_id:
                raise WorkflowBlocked("finding program does not match the active program profile")
            finding_record = json.loads(finding_row["record_json"])
            self._enforce_skill_safe_contract(finding_record.get("vulnerability_type", ""), normalized.url)
            preview = preview.model_copy(update={"run_id": finding_row["run_id"]})
            self.validator.validate_preview(preview)
            if finding_row["stop_reason"]:
                raise WorkflowBlocked("run is stopped: " + finding_row["stop_reason"])
            active_action = connection.execute(
                """SELECT 1 FROM workflow_actions WHERE finding_id=?
                   AND status IN ('awaiting_approval','approved','executing') LIMIT 1""",
                (finding_id,),
            ).fetchone()
            if active_action:
                raise WorkflowBlocked("finding already has a pending action")

        decision = PolicyEngine(snapshot).evaluate(
            tool_name=preview.validator_id,
            action_class=preview.action_class,
            target_url=preview.normalized_url,
            method=preview.method,
            request_budget_cost=preview.request_budget_cost,
            parameters={"action_hash": preview.action_hash},
        )
        self.database.record_policy_decision(
            preview.run_id,
            preview.scope_hash,
            decision,
            tool_version=preview.tool_version,
            tool_schema_hash=preview.tool_schema_hash,
        )
        if not decision.allowed:
            raise WorkflowBlocked(decision.reason)

        self._prepare_finding_for_preview(finding_id)
        self._transition_finding(finding_id, "policy_check")
        self._transition_finding(finding_id, "policy_authorized")
        now = datetime.now(UTC).isoformat()
        approval_required = (
            snapshot.program.execution_policy.individual_action_approval
            or preview.validator_id == "custom_operator_probe_v1"
        )
        action_status = "awaiting_approval" if approval_required else "approved"
        if approval_required:
            self._transition_finding(finding_id, "awaiting_approval")
        event_type = "previewed" if approval_required else "policy_authorized"
        with self.database.transaction() as connection:
            connection.execute(
                """INSERT INTO workflow_actions(
                     action_id, finding_id, run_id, scope_hash, action_hash, policy_decision_id, status,
                     preview_json, created_at, updated_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    preview.action_id,
                    preview.finding_id,
                    preview.run_id,
                    preview.scope_hash,
                    preview.action_hash,
                    decision.decision_id,
                    action_status,
                    preview.model_dump_json(),
                    now,
                    now,
                ),
            )
            self._event(
                connection,
                preview,
                event_type=event_type,
                from_status=None,
                to_status=action_status,
                operator=None,
                rationale=(
                    "Waiting for the configured additional operator approval."
                    if approval_required
                    else "Authorized by the operator-confirmed frozen assessment policy."
                ),
                created_at=now,
            )
        return preview

    def approve(
        self,
        action_id: str,
        *,
        operator_identity_label: str,
        rationale: str,
        expires_in: timedelta = timedelta(minutes=5),
    ) -> str:
        if expires_in <= timedelta(0) or expires_in > timedelta(hours=1):
            raise ApprovalError("approval expiry must be between 0 and 60 minutes")
        operator = self._safe_label(operator_identity_label)
        safe_rationale = self._safe_text(rationale, maximum=2000)
        now = datetime.now(UTC)
        approval_id = str(uuid.uuid4())
        with self.database.transaction() as connection:
            row = self._get_action(connection, action_id)
            preview = self._parse_preview(row)
            run = connection.execute(
                "SELECT status, stop_reason, snapshot_json FROM runs WHERE run_id=? AND scope_hash=?",
                (preview.run_id, preview.scope_hash),
            ).fetchone()
            if run is None or run["status"] != "active" or run["stop_reason"]:
                raise WorkflowBlocked("assessment is not active")
            frozen_policy = ExecutionPolicyConfig.model_validate(
                json.loads(run["snapshot_json"])["program"]["execution_policy"]
            )
            if not frozen_policy.individual_action_approval and preview.validator_id != "custom_operator_probe_v1":
                raise ApprovalError(
                    "this action is already authorized by the frozen policy; per-action approval is disabled"
                )
            if row["status"] != "awaiting_approval":
                raise ApprovalError("action is not waiting for approval")
            if preview.action_hash != row["action_hash"]:
                raise ApprovalError("stored action preview hash is invalid")
            finding = connection.execute(
                "SELECT status, record_json FROM findings WHERE finding_id=? AND run_id=? AND scope_hash=?",
                (preview.finding_id, preview.run_id, preview.scope_hash),
            ).fetchone()
            if finding is None or finding["status"] not in {"test_proposed", "awaiting_approval"}:
                raise ApprovalError("finding state changed after the action was approved")
            try:
                finding_record = json.loads(finding["record_json"])
            except (TypeError, json.JSONDecodeError) as exc:
                raise WorkflowBlocked("finding record is invalid") from exc
            self._enforce_skill_safe_contract(finding_record.get("vulnerability_type", ""), preview.normalized_url)
            connection.execute(
                """INSERT INTO approvals(
                     approval_id, action_id, run_id, action_hash, scope_hash, preview_json,
                     created_at, expires_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    approval_id,
                    action_id,
                    preview.run_id,
                    preview.action_hash,
                    preview.scope_hash,
                    preview.model_dump_json(),
                    now.isoformat(),
                    (now + expires_in).isoformat(),
                ),
            )
            connection.execute(
                "UPDATE workflow_actions SET status='approved', updated_at=? WHERE action_id=?",
                (now.isoformat(), action_id),
            )
            self._event(
                connection,
                preview,
                event_type="approved",
                from_status="awaiting_approval",
                to_status="approved",
                operator=operator,
                rationale=safe_rationale,
                created_at=now.isoformat(),
            )
        if finding["status"] == "test_proposed":
            self._transition_finding(preview.finding_id, "awaiting_approval")
        return approval_id

    def reject(self, action_id: str, *, operator_identity_label: str, rationale: str) -> None:
        self._decide(action_id, "rejected", operator_identity_label, rationale)

    def defer(self, action_id: str, *, operator_identity_label: str, rationale: str) -> None:
        self._decide(action_id, "deferred", operator_identity_label, rationale)

    def _decide(self, action_id: str, decision: str, operator: str, rationale: str) -> None:
        safe_operator = self._safe_label(operator)
        safe_rationale = self._safe_text(rationale, maximum=2000)
        now = datetime.now(UTC).isoformat()
        with self.database.transaction() as connection:
            row = self._get_action(connection, action_id)
            preview = self._parse_preview(row)
            if row["status"] not in {"awaiting_approval", "approved"}:
                raise WorkflowBlocked("action is no longer available for operator decision")
            # Revoking an already policy-authorized preview must use the
            # existing legal lifecycle, not policy_authorized -> needs_review
            # (or -> rejected). Commit the finding/action decision together.
            ledger = FindingLedger(self.database)
            try:
                if row["status"] == "approved":
                    ledger.transition(preview.finding_id, "operator_input_required", _connection=connection)
                    if decision == "rejected":
                        ledger.transition(preview.finding_id, "rejected", _connection=connection)
                else:
                    ledger.transition(
                        preview.finding_id,
                        "rejected" if decision == "rejected" else "needs_review",
                        _connection=connection,
                    )
            except FindingLedgerError as exc:
                raise WorkflowBlocked(str(exc)) from exc
            target_status = decision
            connection.execute(
                "UPDATE workflow_actions SET status=?, updated_at=? WHERE action_id=?",
                (target_status, now, action_id),
            )
            connection.execute(
                "UPDATE approvals SET consumed_at=? WHERE action_id=? AND consumed_at IS NULL",
                (now, action_id),
            )
            self._event(
                connection,
                preview,
                event_type=decision,
                from_status=row["status"],
                to_status=target_status,
                operator=safe_operator,
                rationale=safe_rationale,
                created_at=now,
            )

    def edit(
        self,
        snapshot: RunScopeSnapshot,
        *,
        action_id: str,
        target_url: str,
        purpose: str,
        expected_impact: str,
        risk: str,
        evidence_plan: tuple[str, ...],
        operator_identity_label: str,
        rationale: str,
        method: str = "GET",
    ) -> ActionPreview:
        operator = self._safe_label(operator_identity_label)
        safe_rationale = self._safe_text(rationale, maximum=2000)
        now = datetime.now(UTC).isoformat()
        with self.database.transaction() as connection:
            row = self._get_action(connection, action_id)
            old_preview = self._parse_preview(row)
            if row["status"] not in {"awaiting_approval", "approved"}:
                raise WorkflowBlocked("only a pending action can be edited")
            connection.execute(
                "UPDATE workflow_actions SET status='edited', updated_at=? WHERE action_id=?",
                (now, action_id),
            )
            connection.execute(
                "UPDATE approvals SET consumed_at=? WHERE action_id=? AND consumed_at IS NULL",
                (now, action_id),
            )
            self._event(
                connection,
                old_preview,
                event_type="edited",
                from_status=row["status"],
                to_status="edited",
                operator=operator,
                rationale=safe_rationale,
                created_at=now,
            )
        self._transition_finding(old_preview.finding_id, "needs_review")
        return self.propose(
            snapshot,
            finding_id=old_preview.finding_id,
            method=method,
            target_url=target_url,
            purpose=purpose,
            expected_impact=expected_impact,
            risk=risk,
            evidence_plan=evidence_plan,
            headers=old_preview.headers,
        )

    def execute(
        self,
        action_id: str,
        approval_id: str | None = None,
        *,
        snapshot: RunScopeSnapshot,
        operator_identity_label: str = "local-operator",
    ) -> ActionExecutionResult:
        """Execute a still-current action under its immutable scope and policy.

        A separate approval ID is required only when that action class was
        configured for individual approval; stale previews or state fail closed.
        """
        operator = self._safe_label(operator_identity_label)
        with self.database.transaction() as connection:
            row = self._get_action(connection, action_id)
            preview = self._parse_preview(row)
            expected_status = "approved"
            requires_approval = (
                snapshot.program.execution_policy.individual_action_approval
                or preview.validator_id == "custom_operator_probe_v1"
            )
            if requires_approval and approval_id is None:
                raise ApprovalError(
                    "this assessment policy requires a distinct, unexpired approval for this exact preview"
                )
            if not requires_approval and approval_id is not None:
                raise ApprovalError("this assessment policy authorizes routine actions without per-action approvals")
            if row["status"] != expected_status:
                if row["status"] == "awaiting_approval" and approval_id is None:
                    raise ApprovalError("legacy action is awaiting its recorded operator approval")
                raise ApprovalError("action is no longer approved or is not available for execution")
            if preview.action_hash != row["action_hash"]:
                raise ApprovalError("action preview changed after policy evaluation")
            if snapshot.scope_hash != preview.scope_hash:
                raise ApprovalError("active scope changed after preview evaluation")
            if snapshot.program.program_id != self._program_id(connection, preview.run_id, preview.scope_hash):
                raise ApprovalError("active program changed after preview evaluation")
            try:
                normalized = snapshot.check_url(preview.normalized_url)
            except ScopeViolation as exc:
                raise WorkflowBlocked("authorized target is no longer in scope") from exc
            if normalized.url != preview.normalized_url:
                raise ApprovalError("authorized URL no longer matches its normalized preview")
            self.validator.validate_preview(preview)
            decision_id = row["policy_decision_id"]
            decision_row = connection.execute(
                """SELECT allowed, policy_hash, proposal_hash, tool_version, tool_schema_hash
                   FROM policy_decisions
                   WHERE decision_id=? AND run_id=? AND scope_hash=?""",
                (decision_id, preview.run_id, preview.scope_hash),
            ).fetchone()
            if (
                not decision_id
                or decision_row is None
                or decision_row["allowed"] != 1
                or decision_row["policy_hash"] != snapshot.policy_hash
                or decision_row["tool_version"] != preview.tool_version
                or decision_row["tool_schema_hash"] != preview.tool_schema_hash
            ):
                raise WorkflowBlocked("action has no allowed decision from the frozen run policy")
            current_decision = PolicyEngine(snapshot).evaluate(
                tool_name=preview.validator_id,
                action_class=preview.action_class,
                target_url=preview.normalized_url,
                method=preview.method,
                request_budget_cost=preview.request_budget_cost,
                parameters={"action_hash": preview.action_hash},
            )
            if not current_decision.allowed or current_decision.proposal_hash != decision_row["proposal_hash"]:
                raise WorkflowBlocked("action no longer matches its frozen policy decision")
            if approval_id:
                approval = connection.execute(
                    """SELECT action_hash, scope_hash, expires_at, consumed_at, preview_json, created_at
                       FROM approvals WHERE approval_id=? AND action_id=? AND run_id=?""",
                    (approval_id, action_id, preview.run_id),
                ).fetchone()
                if approval is None:
                    raise ApprovalError("approval does not exist for this action")
                if approval["action_hash"] != preview.action_hash or approval["scope_hash"] != preview.scope_hash:
                    raise ApprovalError("approval is bound to a different preview or scope")
                try:
                    approved_preview = ActionPreview.from_record_json(approval["preview_json"])
                except ValueError as exc:
                    raise ApprovalError("saved approval preview is invalid") from exc
                if (
                    approved_preview.action_id != preview.action_id
                    or approved_preview.run_id != preview.run_id
                    or approved_preview.finding_id != preview.finding_id
                    or approved_preview.scope_hash != preview.scope_hash
                    or approved_preview.action_hash != preview.action_hash
                ):
                    raise ApprovalError("saved approval preview differs from this exact action")
                actor = connection.execute(
                    """SELECT 1 FROM workflow_events WHERE action_id=? AND run_id=?
                       AND scope_hash=? AND action_hash=? AND created_at=?
                       AND event_type='approved' AND to_status='approved'
                       AND operator_identity_label IS NOT NULL AND trim(operator_identity_label)<>''""",
                    (
                        preview.action_id,
                        preview.run_id,
                        preview.scope_hash,
                        preview.action_hash,
                        approval["created_at"],
                    ),
                ).fetchone()
                if actor is None:
                    raise ApprovalError("approval has no matching recorded operator identity")
                if approval["consumed_at"] is not None:
                    raise ApprovalError("approval has already been consumed")
                if datetime.fromisoformat(approval["expires_at"]) <= datetime.now(UTC):
                    raise ApprovalError("approval has expired")
            run = connection.execute(
                "SELECT status, stop_reason FROM runs WHERE run_id=? AND scope_hash=?",
                (preview.run_id, preview.scope_hash),
            ).fetchone()
            if run is None or run["stop_reason"] or run["status"] != "active":
                raise WorkflowBlocked("assessment is not active or has been stopped")

        with self.database.transaction() as connection:
            finding_row = connection.execute(
                "SELECT status FROM findings WHERE finding_id=?",
                (preview.finding_id,),
            ).fetchone()
        if finding_row is not None and finding_row["status"] == "policy_authorized":
            self._transition_finding(preview.finding_id, "test_executing")

        observer = self.database.request_observer(
            preview.run_id,
            preview.scope_hash,
            approval_id=approval_id,
            policy_decision_id=decision_id,
            action_id=action_id,
            action_hash=preview.action_hash,
            maximum_requests=min(
                snapshot.program.limits.maximum_requests,
                snapshot.program.execution_policy.limits.max_requests_per_run,
            ),
            minimum_interval_seconds=1.0
            / min(
                snapshot.program.limits.requests_per_second,
                snapshot.program.execution_policy.limits.requests_per_host_per_second,
            ),
        )
        client = ScopeAwareClient(
            snapshot,
            request_observer=observer,
            max_redirects=0,
            requests_per_second=min(
                snapshot.program.limits.requests_per_second,
                snapshot.program.execution_policy.limits.requests_per_host_per_second,
            ),
        )
        try:
            response = self.validator.dispatch(client, preview)
            body = bytes(response.content)
            status_code = response.status_code
            response_headers = response.headers
            response.close()
            sensitive = self._response_is_sensitive(body)
            request_evidence, response_evidence = self._persist_request_evidence(
                preview,
                approval_id,
                decision_id,
                body=body,
                response_status=status_code,
                response_headers=response_headers,
                sensitive=sensitive,
            )
            evidence_ids = (request_evidence.evidence_id, response_evidence.evidence_id)
            if sensitive:
                reason = "sensitive response content detected; run stopped"
                client.stop(reason)
                self._record_blocked(preview, operator, reason, evidence_ids)
                self.stop_run(preview.run_id, operator_identity_label=operator, reason=reason)
                return ActionExecutionResult(
                    action_id=action_id,
                    approval_id=approval_id,
                    status="blocked",
                    request_id=request_evidence.request_id,
                    response_status=status_code,
                    evidence_ids=evidence_ids,
                    stop_reason=reason,
                )
            if 300 <= status_code < 400:
                reason = "unexpected redirect response; redirects are disabled"
                client.stop(reason)
                self._record_blocked(preview, operator, reason, evidence_ids)
                self.stop_run(preview.run_id, operator_identity_label=operator, reason=reason)
                return ActionExecutionResult(
                    action_id=action_id,
                    approval_id=approval_id,
                    status="blocked",
                    request_id=request_evidence.request_id,
                    response_status=status_code,
                    evidence_ids=evidence_ids,
                    stop_reason=reason,
                )
            trailing_errors = self._has_three_consecutive_server_errors(preview.run_id)
            if trailing_errors:
                reason = "three consecutive server errors; run stopped"
                client.stop(reason)
                self._record_blocked(preview, operator, reason, evidence_ids)
                self.stop_run(preview.run_id, operator_identity_label=operator, reason=reason)
                return ActionExecutionResult(
                    action_id=action_id,
                    approval_id=approval_id,
                    status="blocked",
                    request_id=request_evidence.request_id,
                    response_status=status_code,
                    evidence_ids=evidence_ids,
                    stop_reason=reason,
                )
            test_event = FindingTestEvent(
                status="test_attempted",
                evidence_ids=evidence_ids,
                operator_identity_label=operator,
                note="One approved, bounded request was dispatched; response is evidence, not proof.",
            )
            self._transition_finding(preview.finding_id, "test_attempted", test_event=test_event)
            self._finish_action(preview, operator, "completed", "Approved request completed.")
            return ActionExecutionResult(
                action_id=action_id,
                approval_id=approval_id,
                status="test_attempted",
                request_id=request_evidence.request_id,
                response_status=status_code,
                evidence_ids=evidence_ids,
            )
        except (
            AuditLoggingUnavailable,
            ClientStopped,
            ContentEncodingNotAllowed,
            ContentTypeNotAllowed,
            RateLimitSignal,
            RequestBudgetExceeded,
            ResponseTooLarge,
            ScopeViolation,
            ServiceUnstable,
            OSError,
            ValueError,
            httpx.HTTPError,
        ) as exc:
            reason = self._execution_block_reason(exc)
            evidence_ids: tuple[str, ...] = ()
            request_id = None
            status_code = getattr(exc, "status_code", None)
            try:
                request_evidence, response_evidence = self._persist_request_evidence(
                    preview,
                    approval_id,
                    decision_id,
                    body=None,
                    response_status=status_code,
                    response_headers=None,
                    sensitive=False,
                )
                request_id = request_evidence.request_id
                evidence_ids = tuple(
                    item.evidence_id for item in (request_evidence, response_evidence) if item is not None
                )
            except Exception:
                pass
            self._record_blocked(preview, operator, reason, evidence_ids)
            self.stop_run(preview.run_id, operator_identity_label=operator, reason=reason)
            return ActionExecutionResult(
                action_id=action_id,
                approval_id=approval_id,
                status="blocked",
                request_id=request_id,
                response_status=status_code,
                evidence_ids=evidence_ids,
                stop_reason=reason,
            )
        finally:
            client.close()

    def stop_run(self, run_id: str, *, operator_identity_label: str, reason: str) -> None:
        operator = self._safe_label(operator_identity_label)
        safe_reason = self._safe_text(reason, maximum=1000)
        now = datetime.now(UTC).isoformat()
        with self.database.transaction() as connection:
            run = connection.execute("SELECT scope_hash, snapshot_json FROM runs WHERE run_id=?", (run_id,)).fetchone()
            if run is None:
                raise WorkflowBlocked("run does not exist")
            frozen = json.loads(run["snapshot_json"])
            frozen_policy = ExecutionPolicyConfig.model_validate(frozen["program"]["execution_policy"])
            connection.execute(
                "UPDATE runs SET status='blocked', stop_reason=?, finished_at=? WHERE run_id=?",
                (safe_reason, now, run_id),
            )
            connection.execute(
                """INSERT INTO assessment_events(
                     event_id, run_id, scope_hash, policy_hash, event_type,
                     operator_identity_label, rationale, created_at
                   ) VALUES (?, ?, ?, ?, 'stopped', ?, ?, ?)""",
                (str(uuid.uuid4()), run_id, run["scope_hash"], frozen_policy.policy_hash, operator, safe_reason, now),
            )
            connection.execute(
                "UPDATE approvals SET consumed_at=? WHERE run_id=? AND consumed_at IS NULL",
                (now, run_id),
            )
            actions = connection.execute(
                """SELECT action_id, finding_id, status, preview_json, action_hash
                   FROM workflow_actions WHERE run_id=?
                   AND status IN ('awaiting_approval','approved','executing')""",
                (run_id,),
            ).fetchall()
            for row in actions:
                preview = ActionPreview.from_record_json(row["preview_json"])
                connection.execute(
                    "UPDATE workflow_actions SET status='blocked', updated_at=? WHERE action_id=?",
                    (now, row["action_id"]),
                )
                self._event(
                    connection,
                    preview,
                    event_type="run_stopped",
                    from_status=row["status"],
                    to_status="blocked",
                    operator=operator,
                    rationale=safe_reason,
                    created_at=now,
                )
                finding_row = connection.execute(
                    "SELECT record_json, status FROM findings WHERE finding_id=?",
                    (row["finding_id"],),
                ).fetchone()
                if finding_row is not None and finding_row["status"] != "blocked":
                    finding = json.loads(finding_row["record_json"])
                    if finding["status"] not in {"verified", "rejected"}:
                        finding["status"] = "blocked"
                        finding["updated_at"] = now
                        connection.execute(
                            "UPDATE findings SET status='blocked', record_json=?, updated_at=? WHERE finding_id=?",
                            (json.dumps(finding, sort_keys=True), now, row["finding_id"]),
                        )

    def _prepare_finding_for_preview(self, finding_id: str) -> None:
        ledger = FindingLedger(self.database)
        with self.database.transaction() as connection:
            row = connection.execute("SELECT status FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
        if row is None:
            raise WorkflowBlocked("finding does not exist")
        status = row["status"]
        if status == "candidate":
            ledger.transition(finding_id, "needs_review")
            status = "needs_review"
        if status == "test_attempted":
            ledger.transition(finding_id, "needs_review")
            status = "needs_review"
        if status == "needs_review":
            ledger.transition(finding_id, "test_planned")
            status = "test_planned"
        if status == "test_proposed":
            ledger.transition(finding_id, "test_planned")
            status = "test_planned"
        if status == "test_planned":
            return
        if status != "awaiting_approval":
            raise WorkflowBlocked(f"finding in {status!r} state cannot propose an action")

    def _transition_finding(
        self,
        finding_id: str,
        status: FindingStatus,
        *,
        test_event: FindingTestEvent | None = None,
    ) -> None:
        try:
            FindingLedger(self.database).transition(finding_id, status, test_event=test_event)
        except FindingLedgerError as exc:
            raise WorkflowBlocked(str(exc)) from exc

    def _persist_request_evidence(
        self,
        preview: ActionPreview,
        approval_id: str | None,
        policy_decision_id: str,
        *,
        body: bytes | None,
        response_status: int | None,
        response_headers,
        sensitive: bool,
    ) -> tuple[EvidenceRecord, EvidenceRecord | None]:
        with self.database.transaction() as connection:
            row = connection.execute(
                """SELECT request_id, normalized_url, method, status_code, response_hash,
                          response_bytes, response_headers_json
                   FROM requests WHERE policy_decision_id=? AND run_id=? AND scope_hash=?
                   ORDER BY started_at DESC LIMIT 1""",
                (policy_decision_id, preview.run_id, preview.scope_hash),
            ).fetchone()
        if row is None:
            raise WorkflowBlocked("policy-authorized dispatch has no persisted request audit record")
        request_id = row["request_id"]
        request_content = json.dumps(
            {"method": row["method"], "url": row["normalized_url"], "form_fields": preview.body_template},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        now = datetime.now(UTC)
        request_record = EvidenceRecord(
            run_id=preview.run_id,
            scope_hash=preview.scope_hash,
            kind="http_request",
            epistemic_state="attempted",
            source_reference=(
                f"action {preview.action_id}; policy decision {policy_decision_id}; see request {request_id}"
            ),
            source_url=preview.normalized_url,
            request_id=request_id,
            captured_at=now,
            capture_method="scope_aware_policy_authorized_request",
            content_hash=hashlib.sha256(request_content).hexdigest(),
        )
        EvidenceLedger(self.database).add(request_record)

        if response_status is None and row["status_code"] is None:
            return request_record, None
        status_code = response_status if response_status is not None else row["status_code"]
        response_body = body
        response_hash = row["response_hash"]
        if response_body is not None:
            response_hash = hashlib.sha256(response_body).hexdigest()
        if not response_hash:
            response_hash = hashlib.sha256(f"http-status:{status_code}".encode("ascii")).hexdigest()
        try:
            header_map = dict(response_headers or {})
        except (TypeError, ValueError):
            header_map = {}
        content_type = header_map.get("content-type") or "unknown"
        excerpt: str | None = None
        redaction_status: Literal["not_required", "redacted"] = "not_required"
        redaction_rules: tuple[str, ...] = ()
        if response_body is not None:
            text = response_body.decode("utf-8", errors="replace")
            sanitized = redact_sensitive_text(text, pii_patterns=self.pii_patterns)
            if sensitive:
                redaction_status = "redacted"
                redaction_rules = ("sensitive_response_content_withheld",)
            else:
                excerpt = sanitized[:700]
                if sanitized != text:
                    redaction_status = "redacted"
                    redaction_rules = ("secret_and_url_redaction",)
        elif row["response_hash"]:
            redaction_status = "redacted" if sensitive else "not_required"
            redaction_rules = ("sensitive_response_content_withheld",) if sensitive else ()
        response_record = EvidenceRecord(
            run_id=preview.run_id,
            scope_hash=preview.scope_hash,
            kind="http_response",
            epistemic_state="observed",
            source_reference=(
                f"HTTP {status_code}; {row['response_bytes'] or 0} response bytes; "
                f"sha256:{response_hash}; content-type:{content_type}"
            ),
            source_url=preview.normalized_url,
            request_id=request_id,
            captured_at=now,
            capture_method="scope_aware_policy_authorized_response",
            content_hash=response_hash,
            redaction_status=redaction_status,
            redaction_rules_applied=redaction_rules,
            excerpt=excerpt,
        )
        EvidenceLedger(self.database).add(response_record)
        return request_record, response_record

    def _response_is_sensitive(self, body: bytes) -> bool:
        text = body.decode("utf-8", errors="replace")
        sanitized = redact_sensitive_text(text, pii_patterns=self.pii_patterns)
        return sanitized != text or _EMAIL.search(text) is not None or contains_phone_number(text)

    @staticmethod
    def _execution_block_reason(exc: Exception) -> str:
        cause: BaseException = exc
        while cause.__cause__ is not None:
            cause = cause.__cause__
        if isinstance(exc, RateLimitSignal) or "HTTP 429" in str(cause):
            return "HTTP 429 rate limit received; run stopped"
        cause_text = str(cause).casefold()
        if "request budget is exhausted" in cause_text:
            return "run request budget exhausted; run stopped"
        if "rate limit has not elapsed" in cause_text:
            return "per-host request rate limit reached; run stopped"
        if isinstance(exc, ServiceUnstable):
            return "three consecutive server errors; run stopped"
        if isinstance(exc, ScopeViolation):
            return "approved action failed a scope check; run stopped"
        return f"approved action was blocked by a safety guard: {type(exc).__name__}"

    def _record_blocked(
        self,
        preview: ActionPreview,
        operator: str,
        reason: str,
        evidence_ids: tuple[str, ...],
    ) -> None:
        if evidence_ids:
            event = FindingTestEvent(
                status="blocked",
                evidence_ids=evidence_ids,
                operator_identity_label=operator,
                note=self._safe_text(reason, maximum=2000),
            )
            self._transition_finding(preview.finding_id, "blocked", test_event=event)
        else:
            try:
                self._transition_finding(preview.finding_id, "blocked")
            except WorkflowBlocked:
                pass
        self._finish_action(preview, operator, "blocked", reason)

    def _finish_action(self, preview: ActionPreview, operator: str, status: str, rationale: str) -> None:
        now = datetime.now(UTC).isoformat()
        with self.database.transaction() as connection:
            row = self._get_action(connection, preview.action_id)
            from_status = row["status"]
            connection.execute(
                "UPDATE workflow_actions SET status=?, updated_at=? WHERE action_id=?",
                (status, now, preview.action_id),
            )
            self._event(
                connection,
                preview,
                event_type=status,
                from_status=from_status,
                to_status=status,
                operator=operator,
                rationale=self._safe_text(rationale, 2000),
                created_at=now,
            )

    def _has_three_consecutive_server_errors(self, run_id: str) -> bool:
        with self.database.transaction() as connection:
            rows = connection.execute(
                """SELECT status_code FROM requests WHERE run_id=? AND scope_decision='allowed'
                   AND status_code IS NOT NULL ORDER BY started_at DESC LIMIT 3""",
                (run_id,),
            ).fetchall()
        return len(rows) == 3 and all(500 <= row["status_code"] <= 599 for row in rows)

    def _get_action(self, connection, action_id: str):
        row = connection.execute("SELECT * FROM workflow_actions WHERE action_id=?", (action_id,)).fetchone()
        if row is None:
            raise WorkflowBlocked("action does not exist")
        return row

    @staticmethod
    def _parse_preview(row) -> ActionPreview:
        try:
            preview = ActionPreview.from_record_json(row["preview_json"])
            for key in ("action_id", "run_id", "finding_id", "scope_hash"):
                if key in row.keys() and getattr(preview, key) != row[key]:
                    raise ValueError("stored action identity differs from its preview")
            return preview
        except ActionFormatError as exc:
            raise ActionCompatibilityError("stored action format is unsupported or ambiguous: " + str(exc)) from exc
        except (ValidationError, ValueError) as exc:
            raise WorkflowBlocked("stored action preview is invalid") from exc

    @staticmethod
    def _program_id(connection, run_id: str, scope_hash: str) -> str:
        row = connection.execute(
            "SELECT program_id FROM runs WHERE run_id=? AND scope_hash=?", (run_id, scope_hash)
        ).fetchone()
        if row is None:
            raise WorkflowBlocked("run no longer matches the approved scope")
        return row["program_id"]

    def _event(
        self,
        connection,
        preview: ActionPreview,
        *,
        event_type: str,
        from_status: str | None,
        to_status: str | None,
        operator: str | None,
        rationale: str | None,
        created_at: str,
    ) -> None:
        connection.execute(
            """INSERT INTO workflow_events(
                 event_id, action_id, run_id, scope_hash, event_type, from_status,
                 to_status, action_hash, operator_identity_label, rationale, created_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                str(uuid.uuid4()),
                preview.action_id,
                preview.run_id,
                preview.scope_hash,
                event_type,
                from_status,
                to_status,
                preview.action_hash,
                operator,
                rationale,
                created_at,
            ),
        )

    def _safe_label(self, value: str) -> str:
        safe = self._safe_text(value, maximum=120)
        if not safe:
            raise ValueError("operator identity label cannot be empty")
        return safe

    def _safe_text(self, value: str, maximum: int) -> str:
        if not value.strip():
            raise ValueError("operator rationale and preview text cannot be empty")
        sanitized = redact_sensitive_text(value.strip(), pii_patterns=self.pii_patterns)
        sanitized = _EMAIL.sub("[REDACTED_PII]", sanitized)
        sanitized = redact_phone_numbers(sanitized)
        return sanitized[:maximum]

    @staticmethod
    def _contains_obvious_pii(value: str) -> bool:
        return _EMAIL.search(value) is not None or contains_phone_number(value)

    def _enforce_skill_safe_contract(self, vulnerability_type: str, target_url: str) -> None:
        if self.validator.spec.validator_id == "header_security_observation_v1":
            return
        if self.validator.spec.validator_id == "custom_operator_probe_v1":
            self._reject_private_nested_destinations(target_url)
            return
        normalized_type = vulnerability_type.casefold().replace("/", "_").replace("-", "_")
        if normalized_type in {"sqli", "sqli_post", "sql_injection"}:
            if self.validator.spec.validator_id != "sql_syntax_probe_v1":
                raise WorkflowBlocked("SQLi testing requires the bounded SQL syntax probe")
            return
        if normalized_type in {"idor_bola", "idor", "bola", "ssrf"}:
            raise WorkflowBlocked(
                f"{vulnerability_type} validation is unavailable until a safe, researcher-controlled "
                "test contract is configured"
            )
        if normalized_type != "xss":
            raise WorkflowBlocked(f"no bounded validation contract is configured for {vulnerability_type!r}")
        if self.validator.spec.validator_id != "inert_marker_xss_v1":
            raise WorkflowBlocked("XSS validation requires the inert-marker validator")
        self._reject_private_nested_destinations(target_url)
        if normalized_type == "xss":
            decoded = target_url
            for _ in range(3):
                decoded = unquote(decoded)
            parsed = urlsplit(decoded)
            marker_present = any(
                re.fullmatch(r"(?:SAFE|INERT)_MARKER_[A-Za-z0-9_-]{2,}", value, re.IGNORECASE)
                for _key, value in parse_qsl(parsed.query, keep_blank_values=True)
            )
            if not marker_present:
                raise WorkflowBlocked("XSS validation permits an inert SAFE_MARKER or INERT_MARKER value only")
            if any(not re.fullmatch(r"[A-Za-z0-9_.~-]+", part) for part in parsed.path.split("/") if part):
                raise WorkflowBlocked("XSS preview path contains characters outside the inert marker contract")
            if any(
                not key
                or not re.fullmatch(r"[A-Za-z0-9_.~-]+", key)
                or not value
                or not re.fullmatch(r"[A-Za-z0-9_.~-]+", value)
                for key, value in parse_qsl(parsed.query, keep_blank_values=True)
            ):
                raise WorkflowBlocked("XSS preview query must contain inert alphanumeric marker values only")
            if re.search(
                r"<|>|['\"();]|javascript\s*:|\bon[a-z]+\s*=|data\s*:\s*text/html|srcdoc",
                decoded,
                re.IGNORECASE,
            ):
                raise WorkflowBlocked("active script and markup payloads are prohibited; use an inert marker")

    @staticmethod
    def _reject_private_nested_destinations(target_url: str) -> None:
        decoded = target_url
        for _ in range(3):
            decoded = unquote(decoded)
        query_values = [
            value.strip() for _key, value in parse_qsl(urlsplit(decoded).query, keep_blank_values=True) if value.strip()
        ]
        for value in query_values:
            candidates = [value]
            candidates.extend(match.group(0) for match in re.finditer(r"(?i)(?:https?:)?//[^\s/?#&\"'<>]+", value))
            for candidate in candidates:
                nested = urlsplit(candidate if "://" in candidate else "//" + candidate.lstrip("/"))
                host = (nested.hostname or "").casefold().rstrip(".")
                if not host:
                    continue
                if host in {
                    "localhost",
                    "localhost.localdomain",
                    "metadata",
                    "metadata.google.internal",
                } or host.endswith((".localhost", ".local", ".internal")):
                    raise WorkflowBlocked("internal-network SSRF destinations are prohibited")
                try:
                    address = ipaddress.ip_address(host)
                except ValueError:
                    if re.search(
                        r"(?:^|\.)(?:127\.\d+\.\d+\.\d+|169\.254\.\d+\.\d+|10\.\d+\.\d+\.\d+|"
                        r"192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)(?:\.|$)",
                        host,
                    ):
                        raise WorkflowBlocked("internal-network SSRF destinations are prohibited") from None
                else:
                    if not address.is_global:
                        raise WorkflowBlocked("internal-network SSRF destinations are prohibited")
