# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only compatibility through existing contracts, previews and policy checks."""

from __future__ import annotations

import inspect
from urllib.parse import urlsplit

from prometheus import validators
from prometheus.engagement_ops.state import EngagementStore, digest
from prometheus.investigation_flow.models import CompatibilityResult, InvestigationHypothesis
from prometheus.policy import PolicyEngine
from prometheus.verification.contracts import CONTRACTS
from prometheus.workflow_models import ActionPreview


def existing_preview_adapter(capability: str):
    """Inspect installed native preview adapters; this registers/activates nothing."""
    for _, cls in inspect.getmembers(validators, inspect.isclass):
        if issubclass(cls, validators.BoundedReadOnlyValidator) and cls.spec.validator_id == capability:
            return cls()
    return None


def recorded_arguments(database, snapshot, hypothesis: InvestigationHypothesis) -> dict | None:
    """Recover an exact recorded request, never synthesize probe values/commands."""
    view = EngagementStore(database, snapshot).read(hypothesis.run_id)
    endpoint = next(row for row in view.endpoints if row["id"] == hypothesis.endpoint_id)
    for row in view.observations:
        source = str(row.get("source", ""))
        if row["id"] not in hypothesis.observation_refs or not source.startswith("requests:"):
            continue
        with database.transaction() as connection:
            request = connection.execute(
                "SELECT normalized_url,method FROM requests WHERE request_id=? AND run_id=? AND scope_hash=?",
                (source.split(":", 1)[1], hypothesis.run_id, snapshot.scope_hash),
            ).fetchone()
        if request and digest(request["normalized_url"]) == endpoint["url_hash"]:
            return {"target_url": request["normalized_url"], "method": request["method"]}
    if digest(endpoint["url"]) == endpoint["url_hash"]:
        return {"target_url": endpoint["url"], "method": endpoint["method"]}
    return None


def compatibility_for(
    database,
    snapshot,
    hypothesis: InvestigationHypothesis,
    *,
    capability: str | None = None,
    arguments: dict | None = None,
    operator_confirmed: bool = False,
    adapter_provider=existing_preview_adapter,
) -> CompatibilityResult:
    """Report readiness only. Final workflow authorization is always independent."""
    view = EngagementStore(database, snapshot).read(hypothesis.run_id)
    capability = capability or next(iter(hypothesis.capability_references), None)

    def result(status, reason, *, cost=0, remaining=0):
        return CompatibilityResult(
            status=status,
            capability=capability,
            reason=reason,
            policy_hash=snapshot.policy_hash,
            request_cost=cost,
            remaining_budget=remaining,
        )

    if hypothesis.scope_hash != snapshot.scope_hash or hypothesis.policy_hash != snapshot.policy_hash:
        raise ValueError("Compatibility requires the same frozen engagement")
    contract = CONTRACTS.get(hypothesis.skill_id)
    if not contract or capability != contract.validator_id:
        return result("unsupported", "No compatible registered skill contract matches this reference.")
    if capability not in hypothesis.capability_references:
        return result("unsupported", "Capability is not declared by this reviewed hypothesis.")
    if view.status != "active":
        return result("denied_by_policy", "The frozen assessment is paused, stopped or otherwise inactive.")
    endpoint = next((row for row in view.endpoints if row["id"] == hypothesis.endpoint_id), None)
    if endpoint is None or urlsplit(hypothesis.target).scheme not in {"http", "https"}:
        return result("incompatible_target", "The registered operation requires an observed HTTP endpoint.")
    args = arguments if arguments is not None else recorded_arguments(database, snapshot, hypothesis)
    if args is None:
        return result(
            "analysis_only",
            "An exact operator-reviewed preview is needed; redacted targets are not executable arguments.",
        )
    if not isinstance(args, dict) or set(args) - {"method", "target_url", "form_fields"}:
        return result("incompatible_arguments", "Arguments do not match the existing bounded preview schema.")
    if not isinstance(args.get("target_url"), str) or not isinstance(args.get("method"), str):
        return result("incompatible_arguments", "Recorded target_url and method are required.")
    try:
        target = snapshot.check_url(args["target_url"]).url
    except ValueError:
        return result("incompatible_target", "The target is outside the frozen engagement scope.")
    if digest(target) != endpoint["url_hash"]:
        return result("incompatible_target", "The preview does not name this exact recorded endpoint.")
    adapter = adapter_provider(capability)
    if adapter is None or adapter.spec.validator_id != capability:
        return result(
            "registered_unavailable", "Registered metadata has no installed preview adapter in this workflow."
        )
    if adapter.spec.action_class != contract.action_class:
        return result("registered_unavailable", "Runtime activity contract differs from registered metadata.")
    try:
        fields = args.get("form_fields")
        if fields is not None and not isinstance(fields, dict):
            raise ValueError("form_fields must be an object")
        preview = ActionPreview(
            run_id=hypothesis.run_id,
            finding_id="operator-review-only",
            scope_hash=snapshot.scope_hash,
            validator_id=capability,
            action_class=contract.action_class,
            method=args["method"],
            normalized_url=target,
            body_template=tuple(fields.items()) if fields else None,
            purpose="Operator compatibility review only.",
            expected_impact="No execution.",
            risk="Final workflow checks required.",
            evidence_plan=("existing request/response ledger",),
            stop_conditions=adapter.spec.stop_conditions,
        )
        adapter.validate_preview(preview)
    except (TypeError, ValueError):
        return result("incompatible_arguments", "Arguments fail the installed validator preview contract.")
    cost = adapter.spec.maximum_requests
    decision = PolicyEngine(snapshot).evaluate(
        tool_name=capability,
        action_class=contract.action_class,
        target_url=target,
        method=preview.method,
        request_budget_cost=cost,
        parameters={"action_hash": preview.action_hash},
    )
    if view.status != "active" or not decision.allowed:
        return result(
            "denied_by_policy", "The assessment is inactive or the frozen policy denies this operation.", cost=cost
        )
    with database.transaction() as connection:
        requests = connection.execute(
            "SELECT COUNT(*) FROM requests WHERE run_id=? AND scope_hash=? AND scope_decision='allowed'",
            (hypothesis.run_id, snapshot.scope_hash),
        ).fetchone()[0]
        tool_cost = connection.execute(
            "SELECT COALESCE(SUM(p.request_budget_cost),0) FROM mcp_tool_executions x "
            "JOIN policy_decisions p ON p.decision_id=x.decision_id WHERE x.run_id=? AND x.scope_hash=?",
            (hypothesis.run_id, snapshot.scope_hash),
        ).fetchone()[0]
    maximum = min(
        snapshot.program.limits.maximum_requests, snapshot.program.execution_policy.limits.max_requests_per_run
    )
    remaining = max(0, maximum - requests - tool_cost)
    if remaining < cost:
        return result(
            "denied_by_policy",
            "Existing recorded request/tool costs exhaust the frozen budget.",
            cost=cost,
            remaining=remaining,
        )
    if hypothesis.manual_only and not operator_confirmed:
        return result(
            "analysis_only",
            "Manual-only guidance needs explicit operator review; selection cannot activate it.",
            cost=cost,
            remaining=remaining,
        )
    if snapshot.program.execution_policy.individual_action_approval:
        return result(
            "available_requires_approval",
            "Runtime/argument preflight passed; the existing workflow requires exact operator approval.",
            cost=cost,
            remaining=remaining,
        )
    return result(
        "available_and_permitted",
        "Read-only preflight passed; initiate validation only through the existing operator workflow.",
        cost=cost,
        remaining=remaining,
    )
