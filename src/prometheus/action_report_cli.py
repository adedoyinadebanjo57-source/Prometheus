# SPDX-License-Identifier: AGPL-3.0-only
"""Action approval, workflow stop, and report drafting/export CLI commands."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

import httpx
import typer

from prometheus.ollama import OllamaError
from prometheus.reports import ReportError, ReportInputs, ReportService
from prometheus.scope import create_run_snapshot
from prometheus.workflow import ApprovalWorkflow, WorkflowError


def _report_service_for(database, report_root: str | Path = "reports") -> ReportService:
    from prometheus import cli as _cli

    return ReportService(
        database,
        report_root=report_root,
        pii_patterns=_cli.load_app_config().redaction.pii_patterns,
    )


def _confirm_report_signoff(prompt: str) -> bool:
    from prometheus import cli as _cli

    if not _cli.sys.stdin.isatty():
        raise ReportError("report sign-off requires an interactive terminal")
    return _cli.typer.confirm(prompt, default=False)


def _validator_for_id(validator_id: str):
    from prometheus.validators import (
        BoundedReadOnlyValidator,
        CustomOperatorProbeValidator,
        HeaderSecurityObservationValidator,
        InertMarkerXSSValidator,
        SQLSyntaxProbeValidator,
    )

    mapping = {
        "bounded_read_only_http_v1": BoundedReadOnlyValidator,
        "inert_marker_xss_v1": InertMarkerXSSValidator,
        "header_security_observation_v1": HeaderSecurityObservationValidator,
        "sql_syntax_probe_v1": SQLSyntaxProbeValidator,
        "custom_operator_probe_v1": CustomOperatorProbeValidator,
    }
    factory = mapping.get(validator_id, InertMarkerXSSValidator)
    return factory()


def _workflow_for(database, *, validator=None) -> ApprovalWorkflow:
    from prometheus import cli as _cli

    return ApprovalWorkflow(
        database,
        pii_patterns=_cli.load_app_config().redaction.pii_patterns,
        validator=validator,
    )


def _confirm_active_action(prompt: str) -> bool:
    from prometheus import cli as _cli

    if not _cli.sys.stdin.isatty():
        raise WorkflowError("active validation requires an interactive terminal")
    return _cli.typer.confirm(prompt, default=False)


def _parse_preview_header(value: str) -> tuple[str, str]:
    name, separator, header_value = value.partition(":")
    if not separator or not name.strip() or not header_value.strip():
        raise ValueError("headers must use the format 'Name: value'")
    return name.strip(), header_value.strip()


def _print_action_preview(preview) -> None:
    from prometheus import cli as _cli
    from prometheus.action_preview_display import custom_probe_warnings, preview_display_payload

    for warning in custom_probe_warnings(preview):
        _cli.console.print(warning, style="bold red", markup=False, highlight=False)
    if preview.validator_id == "custom_operator_probe_v1":
        _cli.console.print(
            "Request preview: method, URL, headers and body below. Sensitive values are masked for display only; "
            "approval binds the original immutable request.",
            markup=False,
        )
        _cli.console.print(f"Approval request hash: {preview.action_hash}", markup=False)
    _cli.console.print_json(json.dumps(preview_display_payload(preview), ensure_ascii=False, indent=2))


def _load_action(database, action_id: str):
    from prometheus.workflow_models import ActionPreview

    with database.transaction() as connection:
        row = connection.execute(
            "SELECT preview_json, status FROM workflow_actions WHERE action_id=?", (action_id,)
        ).fetchone()
        if row is None:
            from prometheus.workflow import WorkflowBlocked

            raise WorkflowBlocked("action does not exist")
        events = connection.execute(
            "SELECT event_type, operator_identity_label, created_at FROM workflow_events "
            "WHERE action_id=? ORDER BY created_at, event_id",
            (action_id,),
        ).fetchall()
    try:
        preview = ActionPreview.from_record_json(row["preview_json"])
    except ValueError as exc:
        from prometheus.workflow import WorkflowBlocked

        raise WorkflowBlocked("stored action preview is invalid") from exc
    return preview, row["status"], events


def _decide_action(action_id: str, operator: str, rationale: str, *, decision: str, database_path: Path) -> None:
    from prometheus import cli as _cli

    console = _cli.console
    database = _cli.Database(database_path)
    try:
        workflow = _workflow_for(database)
        preview, status, _events = _load_action(database, action_id)
        console.print(f"Current status: {status}")
        _print_action_preview(preview)
        if decision == "reject":
            workflow.reject(action_id, operator_identity_label=operator, rationale=rationale)
        else:
            workflow.defer(action_id, operator_identity_label=operator, rationale=rationale)
    except (WorkflowError, ValueError, OSError) as exc:
        console.print(f"[red]Action decision blocked:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        database.close()
    console.print(f"Action {decision} recorded; no target request was made.")


def action_preview(
    finding_id: str = typer.Option(..., "--finding-id"),
    program_file: Path = typer.Option(..., "--program", exists=True, dir_okay=False, readable=True),
    target_url: str = typer.Option(..., "--url"),
    purpose: str = typer.Option(..., "--purpose"),
    expected_impact: str = typer.Option(..., "--expected-impact"),
    risk: str = typer.Option(..., "--risk"),
    evidence_plan: str = typer.Option(..., "--evidence-plan", help="Use | to separate evidence steps."),
    method: str = typer.Option("GET", "--method"),
    header: list[str] | None = typer.Option(None, "--header", help="Repeat for allowed headers only."),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Create an exact, no-network action preview for operator review."""
    from prometheus import cli as _cli

    console = _cli.console
    try:
        snapshot = create_run_snapshot(_cli.load_program_config(program_file))
        database = _cli.Database(database_path)
        try:
            preview = _workflow_for(database).propose(
                snapshot,
                finding_id=finding_id,
                method=method.upper(),
                target_url=target_url,
                purpose=purpose,
                expected_impact=expected_impact,
                risk=risk,
                evidence_plan=tuple(step.strip() for step in evidence_plan.split("|") if step.strip()),
                headers=tuple(_parse_preview_header(item) for item in (header or [])),
            )
        finally:
            database.close()
    except (WorkflowError, ValueError, OSError) as exc:
        console.print(f"[red]Action preview blocked:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    _print_action_preview(preview)
    if snapshot.program.execution_policy.individual_action_approval:
        console.print(
            "No target request was made. This frozen policy requires a distinct, unexpired "
            "approval for this exact preview."
        )
    else:
        console.print(
            "No target request was made. This operation is authorized by the active frozen "
            "policy; execution remains subject to the scope, budget, and stop checks."
        )


def action_show(
    action_id: str = typer.Option(..., "--action-id"),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Show an action preview, status, and its audit events."""
    from prometheus import cli as _cli

    console = _cli.console
    database = _cli.Database(database_path)
    try:
        preview, status, events = _load_action(database, action_id)
    except WorkflowError as exc:
        console.print(f"[red]Action unavailable:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        database.close()
    console.print(f"Status: {status}")
    _print_action_preview(preview)
    if events:
        console.print("Audit events:")
        for event in events:
            console.print(
                f"{event['created_at']}  {event['event_type']}  operator={event['operator_identity_label'] or 'system'}"
            )


def action_list(
    run_id: str = typer.Option(..., "--run-id"),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """List action statuses for one persisted run."""
    from prometheus import cli as _cli

    console = _cli.console
    database = _cli.Database(database_path)
    try:
        with database.transaction() as connection:
            rows = connection.execute(
                "SELECT action_id, finding_id, status, created_at FROM workflow_actions "
                "WHERE run_id=? ORDER BY created_at, action_id",
                (run_id,),
            ).fetchall()
    finally:
        database.close()
    if not rows:
        console.print("No actions found for that run.")
        return
    for row in rows:
        console.print(f"{row['action_id']}  {row['status']}  finding={row['finding_id']}  {row['created_at']}")


def action_approve(
    action_id: str = typer.Option(..., "--action-id"),
    operator: str = typer.Option(..., "--operator"),
    rationale: str = typer.Option(..., "--rationale"),
    expires_minutes: int = typer.Option(5, "--expires-minutes", min=1, max=60),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Add explicit approval when the frozen assessment policy requires it."""
    from prometheus import cli as _cli

    console = _cli.console
    database = _cli.Database(database_path)
    try:
        workflow = _workflow_for(database)
        preview, status, _events = _load_action(database, action_id)
        console.print(f"Current status: {status}")
        _print_action_preview(preview)
        if not _cli._confirm_active_action("Approve this exact one-request action preview?"):
            workflow.defer(
                action_id,
                operator_identity_label=operator,
                rationale="Operator declined the approval prompt.",
            )
            console.print("Action deferred; no request was made.")
            return
        approval_id = workflow.approve(
            action_id,
            operator_identity_label=operator,
            rationale=rationale,
            expires_in=timedelta(minutes=expires_minutes),
        )
    except (WorkflowError, ValueError, OSError) as exc:
        console.print(f"[red]Approval blocked:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        database.close()
    console.print(f"Approval recorded: {approval_id} (expires in {expires_minutes} minute(s)).")
    console.print("No target request was made. Run action execute for a second confirmation.")


def action_reject(
    action_id: str = typer.Option(..., "--action-id"),
    operator: str = typer.Option(..., "--operator"),
    rationale: str = typer.Option(..., "--rationale"),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Reject a pending action and record the operator rationale."""
    _decide_action(action_id, operator, rationale, decision="reject", database_path=database_path)


def action_defer(
    action_id: str = typer.Option(..., "--action-id"),
    operator: str = typer.Option(..., "--operator"),
    rationale: str = typer.Option(..., "--rationale"),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Defer an action and return its finding to review."""
    _decide_action(action_id, operator, rationale, decision="defer", database_path=database_path)


def action_edit(
    action_id: str = typer.Option(..., "--action-id"),
    program_file: Path = typer.Option(..., "--program", exists=True, dir_okay=False, readable=True),
    target_url: str = typer.Option(..., "--url"),
    purpose: str = typer.Option(..., "--purpose"),
    expected_impact: str = typer.Option(..., "--expected-impact"),
    risk: str = typer.Option(..., "--risk"),
    evidence_plan: str = typer.Option(..., "--evidence-plan", help="Use | to separate evidence steps."),
    operator: str = typer.Option(..., "--operator"),
    rationale: str = typer.Option(..., "--rationale"),
    method: str | None = typer.Option(None, "--method"),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Replace a pending preview; all prior approvals are invalidated."""
    from prometheus import cli as _cli

    console = _cli.console
    try:
        snapshot = create_run_snapshot(_cli.load_program_config(program_file))
        database = _cli.Database(database_path)
        try:
            workflow = _workflow_for(database)
            previous, _status, _events = _load_action(database, action_id)
            preview = workflow.edit(
                snapshot,
                action_id=action_id,
                target_url=target_url,
                purpose=purpose,
                expected_impact=expected_impact,
                risk=risk,
                evidence_plan=tuple(step.strip() for step in evidence_plan.split("|") if step.strip()),
                operator_identity_label=operator,
                rationale=rationale,
                method=(method or previous.method).upper(),
            )
        finally:
            database.close()
    except (WorkflowError, ValueError, OSError) as exc:
        console.print(f"[red]Action edit blocked:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    console.print("The previous policy decision is invalidated. Review the replacement preview.")
    _print_action_preview(preview)


def action_execute(
    action_id: str = typer.Option(..., "--action-id"),
    approval_id: str | None = typer.Option(
        None, "--approval-id", help="Required only when the frozen policy explicitly requires extra approval."
    ),
    program_file: Path = typer.Option(..., "--program", exists=True, dir_okay=False, readable=True),
    operator: str = typer.Option("local-operator", "--operator"),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Execute one bounded action after deterministic frozen-policy checks."""
    from prometheus import cli as _cli

    console = _cli.console
    try:
        snapshot = create_run_snapshot(_cli.load_program_config(program_file))
        database = _cli.Database(database_path)
        try:
            preview, status, _events = _load_action(database, action_id)
            workflow = _workflow_for(database, validator=_validator_for_id(preview.validator_id))
            console.print(f"Current status: {status}")
            _print_action_preview(preview)
            requires_approval = (
                snapshot.program.execution_policy.individual_action_approval
                or preview.validator_id == "custom_operator_probe_v1"
            )
            if requires_approval:
                if not approval_id:
                    raise WorkflowError("this action requires --approval-id")
                if not _cli._confirm_active_action(
                    "Immediately send this explicitly approved one-request action to the target?"
                ):
                    workflow.defer(
                        action_id,
                        operator_identity_label=operator,
                        rationale="Operator declined the execution confirmation.",
                    )
                    console.print("Execution cancelled and recorded as deferred; no request was made.")
                    return
            result = workflow.execute(
                action_id,
                approval_id,
                snapshot=snapshot,
                operator_identity_label=operator,
            )
        finally:
            database.close()
    except (WorkflowError, ValueError, OSError) as exc:
        console.print(f"[red]Execution blocked:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    console.print_json(result.model_dump_json())
    if result.status == "blocked":
        raise typer.Exit(code=2)


def workflow_stop(
    run_id: str = typer.Option(..., "--run-id"),
    operator: str = typer.Option(..., "--operator"),
    reason: str = typer.Option(..., "--reason"),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Trip the run kill switch and invalidate all unused approvals."""
    from prometheus import cli as _cli

    console = _cli.console
    database = _cli.Database(database_path)
    try:
        _workflow_for(database).stop_run(run_id, operator_identity_label=operator, reason=reason)
    except (WorkflowError, ValueError, OSError) as exc:
        console.print(f"[red]Run stop failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        database.close()
    console.print("Run stopped. Pending actions were blocked and unused approvals invalidated.")


def report_draft(
    finding_id: str = typer.Option(..., "--finding-id"),
    threat_model: str = typer.Option("", "--threat-model"),
    precondition: list[str] | None = typer.Option(None, "--precondition", help="Repeat for each precondition."),
    role: list[str] | None = typer.Option(None, "--role", help="Repeat for each affected role."),
    test_account_label: list[str] | None = typer.Option(
        None, "--test-account-label", help="Repeat; use an explicit not-applicable label when no account was used."
    ),
    expected_outcome: list[str] | None = typer.Option(
        None, "--expected-outcome", help="Repeat in reproduction-step order."
    ),
    severity: str | None = typer.Option(
        None, "--severity", help="Tentative: informational, low, medium, high, or critical."
    ),
    severity_rationale: str = typer.Option("", "--severity-rationale"),
    remediation: list[str] | None = typer.Option(None, "--remediation", help="Repeat for each remediation item."),
    limitation: list[str] | None = typer.Option(None, "--limitation", help="Repeat for each limitation."),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
    report_root: Path = typer.Option(Path("reports"), "--report-root"),
) -> None:
    """Create a Markdown and JSON report draft from saved finding and evidence records."""
    from prometheus import cli as _cli

    console = _cli.console
    database = _cli.Database(database_path)
    try:
        inputs = ReportInputs(
            threat_model=threat_model,
            preconditions=tuple(precondition or ()),
            roles=tuple(role or ()),
            test_account_labels=tuple(test_account_label or ()),
            expected_outcomes=tuple(expected_outcome or ()),
            severity_recommendation=severity,
            severity_rationale=severity_rationale,
            remediation=tuple(remediation or ()),
            limitations=tuple(limitation or ()),
        )
        report = _report_service_for(database, report_root).create_draft(finding_id, inputs=inputs)
    except (ReportError, ValueError, OSError) as exc:
        console.print(f"[red]Report draft failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        database.close()
    console.print(f"{report.document.draft_status}: {report.document.report_id}")
    console.print(f"Markdown: {report.markdown_path}")
    console.print(f"JSON: {report.json_path}")
    if report.document.readiness.missing_fields:
        console.print("Readiness blockers:")
        for item in report.document.readiness.missing_fields:
            console.print(f"- {item}")


def report_check(
    report_id: str = typer.Option(..., "--report-id"),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Recheck report freshness, evidence, and readiness against canonical records."""
    from prometheus import cli as _cli

    console = _cli.console
    database = _cli.Database(database_path)
    try:
        result = _report_service_for(database).check(report_id)
    except (ReportError, ValueError, OSError) as exc:
        console.print(f"[red]Report check failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        database.close()
    console.print_json(result.model_dump_json(indent=2))


def report_signoff(
    report_id: str = typer.Option(..., "--report-id"),
    operator: str = typer.Option(..., "--operator"),
    rationale: str = typer.Option(..., "--rationale"),
    duplicate_review: str = typer.Option(..., "--duplicate-review"),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Collect interactive review confirmations before marking a report ready."""
    from prometheus import cli as _cli

    console = _cli.console
    database = _cli.Database(database_path)
    try:
        service = _report_service_for(database)
        current = service.check(report_id)
        if not current.content_current or not current.ready_for_signoff:
            missing = ", ".join(current.missing_fields) or "report content is stale"
            raise ReportError(f"report is not ready for operator review: {missing}")
        scope_confirmed = _cli._confirm_report_signoff(
            "I checked the target against the active program scope and rules of engagement."
        )
        reproducibility_confirmed = _cli._confirm_report_signoff(
            "I reviewed the exact approved request, observed result, and reproduction steps."
        )
        duplicate_reviewed = _cli._confirm_report_signoff(
            "I performed a reasonable duplicate check and recorded its outcome."
        )
        redaction_reviewed = _cli._confirm_report_signoff(
            "I reviewed the report for secrets and unnecessary personal data."
        )
        if not all((scope_confirmed, reproducibility_confirmed, duplicate_reviewed, redaction_reviewed)):
            raise ReportError("operator sign-off cancelled because a required review confirmation was declined")
        signoff = service.signoff(
            report_id,
            operator_identity_label=operator,
            rationale=rationale,
            duplicate_review_note=duplicate_review,
            scope_confirmed=scope_confirmed,
            reproducibility_confirmed=reproducibility_confirmed,
            duplicate_reviewed=duplicate_reviewed,
            redaction_reviewed=redaction_reviewed,
        )
    except (ReportError, ValueError, OSError) as exc:
        console.print(f"[red]Report sign-off blocked:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        database.close()
    console.print(f"Report signed off locally at {signoff.signed_at.isoformat()}.")
    console.print("No external platform was contacted.")


def report_export(
    report_id: str = typer.Option(..., "--report-id"),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
    recover: bool = typer.Option(
        False,
        "--recover",
        help="Reconcile exact signed output after interruption; never overwrite existing files.",
    ),
) -> None:
    """Export a signed-off report to local Markdown and JSON files."""
    from prometheus import cli as _cli

    console = _cli.console
    database = _cli.Database(database_path)
    try:
        result = _report_service_for(database).export(report_id, recover=recover)
    except (ReportError, ValueError, OSError) as exc:
        console.print(f"[red]Report export blocked:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        database.close()
    if recover:
        console.print("Recovered local report export; nothing was submitted.")
    else:
        console.print("Local report export complete; nothing was submitted.")
    console.print(f"Markdown: {result.markdown_path}")
    console.print(f"JSON: {result.json_path}")


def action_synthesize(
    run_id: str = typer.Option(..., "--run-id", help="Active assessment run ID."),
    program_file: Path = typer.Option(
        ..., "--program", exists=True, dir_okay=False, readable=True, help="Frozen program YAML profile."
    ),
    goal: str = typer.Option(
        "Identify authorization boundaries, business logic flaws, and input handling weaknesses.",
        "--goal",
        help="Security hypothesis focus for the local model.",
    ),
    operator: str = typer.Option("local-operator", "--operator", help="Operator label recorded in audit events."),
    data_root: Path = typer.Option(Path("recon_data"), "--data-root", help="Directory containing saved raw artifacts."),
    execute: bool = typer.Option(
        False,
        "--execute",
        help="Prompt interactively to approve and dispatch each valid custom probe.",
    ),
    database_path: Path = typer.Option(
        Path("state/prometheus.sqlite3"), "--database", help="SQLite state database path."
    ),
) -> None:
    """Ask the configured local model to synthesize Tier 2 custom probes for operator approval."""
    from prometheus import cli as _cli
    from prometheus.intelligence.target import TargetIntelligenceBuilder
    from prometheus.payload_synthesis import PayloadSynthesizer

    console = _cli.console
    app_config = _cli.load_app_config()
    try:
        snapshot = create_run_snapshot(_cli.load_program_config(program_file))
        database = _cli.Database(database_path)
        ollama = _cli.OllamaClient(app_config.ollama)
        try:
            database.require_active_assessment(run_id, snapshot)
            dossier = TargetIntelligenceBuilder(
                database,
                data_root=data_root,
                pii_patterns=app_config.redaction.pii_patterns,
            ).build(run_id)
            synthesizer = PayloadSynthesizer(
                ollama,
                app_config,
                pii_patterns=app_config.redaction.pii_patterns,
            )
            plan = synthesizer.synthesize(snapshot, dossier, focus_goal=goal)
            console.print(
                f"Model: {plan.model_used} | accepted={len(plan.accepted)} | rejected={len(plan.rejected_reasons)}"
            )
            for reason in plan.rejected_reasons:
                console.print(f"  [yellow]Rejected locally:[/yellow] {reason}")
            if not plan.accepted:
                console.print("No safe Tier 2 probe proposals passed preflight.")
                return
            for idx, proposal in enumerate(plan.accepted, start=1):
                preview = synthesizer.propose_to_workflow(database, snapshot, run_id, proposal)
                console.print(f"\nProposal {idx}: action_id={preview.action_id}")
                _print_action_preview(preview)
                if not execute:
                    continue
                if not _cli._confirm_active_action(
                    f"Approve and send Tier 2 custom probe {idx} ({preview.method} {preview.normalized_url})?"
                ):
                    _workflow_for(database, validator=_validator_for_id(preview.validator_id)).defer(
                        preview.action_id,
                        operator_identity_label=operator,
                        rationale="Operator declined Tier 2 probe confirmation.",
                    )
                    console.print(f"Probe {idx} deferred.")
                    continue
                wf = _workflow_for(database, validator=_validator_for_id(preview.validator_id))
                approval_id = wf.approve(
                    preview.action_id,
                    operator_identity_label=operator,
                    rationale=f"Interactive Tier 2 approval: {proposal.purpose}",
                )
                result = wf.execute(
                    preview.action_id,
                    approval_id,
                    snapshot=snapshot,
                    operator_identity_label=operator,
                )
                console.print(
                    f"Executed probe {idx}: status={result.status} http={result.response_status} "
                    f"evidence={','.join(result.evidence_ids)}"
                )
        finally:
            ollama.close()
            database.close()
    except (WorkflowError, OllamaError, ValueError, OSError, httpx.HTTPError) as exc:
        console.print(f"[red]Tier 2 synthesis failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc


def register_action_report_commands(
    action_app: typer.Typer,
    workflow_app: typer.Typer,
    report_app: typer.Typer,
) -> None:
    action_app.command("preview")(action_preview)
    action_app.command("show")(action_show)
    action_app.command("list")(action_list)
    action_app.command("approve")(action_approve)
    action_app.command("reject")(action_reject)
    action_app.command("defer")(action_defer)
    action_app.command("edit")(action_edit)
    action_app.command("execute")(action_execute)
    action_app.command("synthesize")(action_synthesize)
    workflow_app.command("stop")(workflow_stop)
    report_app.command("draft")(report_draft)
    report_app.command("check")(report_check)
    report_app.command("signoff")(report_signoff)
    report_app.command("export")(report_export)
