# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime

import pytest

from prometheus.config import load_program_config
from prometheus.database import Database
from prometheus.evidence import EvidenceLedger, EvidenceRecord
from prometheus.findings import (
    FindingAsset,
    FindingClaim,
    FindingConfidence,
    FindingLedger,
    FindingRecord,
    FindingTestEvent,
    OperatorConfirmation,
)
from prometheus.policy import PolicyEngine
from prometheus.reports import ReportError, ReportInputs, ReportService
from prometheus.scope import create_run_snapshot
from prometheus.workflow_models import ActionPreview


def _report_fixture(tmp_path, *, verified: bool = True):
    program = load_program_config("config/programs/example-program.yaml")
    execution_policy = program.execution_policy.model_copy(
        update={
            "vulnerability_validation": program.execution_policy.vulnerability_validation.model_copy(
                update={"xss_safe_poc": True}
            ),
        }
    )
    activity = program.activity.model_copy(
        update={
            "permitted_classes": (*program.activity.permitted_classes, "active_validation"),
        }
    )
    program = program.model_copy(update={"execution_policy": execution_policy, "activity": activity})
    snapshot = create_run_snapshot(program)
    database = Database(tmp_path / "reports.sqlite3")
    run_id = database.create_run(snapshot)
    request_id = "synthetic-policy-authorized-request"
    action_id = "synthetic-action"
    now = datetime.now(UTC).isoformat()
    preview = ActionPreview(
        action_id=action_id,
        finding_id="synthetic-finding",
        run_id=run_id,
        scope_hash=snapshot.scope_hash,
        method="GET",
        normalized_url="https://app.example.test/profile?q=SAFE_MARKER_42",
        headers=(("Accept", "text/plain"),),
        purpose="Create a synthetic report fixture.",
        expected_impact="Observe inert marker rendering only.",
        risk="No live target traffic; fixture only.",
        evidence_plan=("Record the synthetic response.",),
        stop_conditions=("Stop if any non-fixture data is observed.",),
    )
    preview_json = preview.model_dump_json()
    decision = PolicyEngine(snapshot).evaluate(
        tool_name=preview.validator_id,
        action_class=preview.action_class,
        target_url=preview.normalized_url,
        method=preview.method,
        request_budget_cost=preview.request_budget_cost,
        parameters={"action_hash": preview.action_hash},
    )
    database.record_policy_decision(
        run_id,
        snapshot.scope_hash,
        decision,
        tool_version=preview.tool_version,
        tool_schema_hash=preview.tool_schema_hash,
    )
    body = b"SAFE_MARKER_42 was returned as inert text."
    with database.transaction() as connection:
        connection.execute(
            """INSERT INTO workflow_actions(
                 action_id, finding_id, run_id, scope_hash, action_hash, policy_decision_id, status,
                 preview_json, created_at, updated_at
               ) VALUES (?, 'synthetic-finding', ?, ?, ?, ?, 'completed', ?, ?, ?)""",
            (action_id, run_id, snapshot.scope_hash, preview.action_hash, decision.decision_id, preview_json, now, now),
        )
        connection.execute(
            """INSERT INTO requests(
                 request_id, run_id, scope_hash, method, url, normalized_url, hostname,
                 status_code, scope_decision, started_at, policy_decision_id, response_bytes,
                 response_hash, response_headers_json
               ) VALUES (?, ?, ?, 'GET', ?, ?, 'app.example.test', 200, 'allowed', ?, ?, ?, ?, ?)""",
            (
                request_id,
                run_id,
                snapshot.scope_hash,
                preview.normalized_url,
                preview.normalized_url,
                now,
                decision.decision_id,
                len(body),
                hashlib.sha256(body).hexdigest(),
                json.dumps({"content-type": "text/plain"}),
            ),
        )

    request_evidence = EvidenceRecord(
        run_id=run_id,
        scope_hash=snapshot.scope_hash,
        kind="http_request",
        epistemic_state="attempted",
        source_reference="Policy-authorized synthetic GET request.",
        source_url=preview.normalized_url,
        request_id=request_id,
        capture_method="synthetic_fixture",
        content_hash=hashlib.sha256(
            json.dumps(
                {"method": "GET", "url": preview.normalized_url},
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest(),
    )
    response_evidence = EvidenceRecord(
        run_id=run_id,
        scope_hash=snapshot.scope_hash,
        kind="http_response",
        epistemic_state="observed",
        source_reference="Synthetic HTTP 200 response.",
        source_url=preview.normalized_url,
        request_id=request_id,
        capture_method="synthetic_fixture",
        content_hash=hashlib.sha256(body).hexdigest(),
        excerpt=body.decode("utf-8"),
    )
    verified_evidence = EvidenceRecord(
        run_id=run_id,
        scope_hash=snapshot.scope_hash,
        kind="operator_note",
        epistemic_state="verified" if verified else "observed",
        source_reference="Synthetic operator confirmation of the controlled fixture.",
        capture_method="synthetic_fixture",
        content_hash=hashlib.sha256(b"synthetic verification note").hexdigest(),
        operator_identity_label="synthetic-operator" if verified else None,
    )
    ledger = EvidenceLedger(database)
    for record in (request_evidence, response_evidence, verified_evidence):
        ledger.add(record)
    evidence_ids = tuple(item.evidence_id for item in (request_evidence, response_evidence, verified_evidence))
    if verified:
        finding_status = "verified"
        claim_state = "verified"
        history = (
            FindingTestEvent(
                status="verified",
                evidence_ids=evidence_ids,
                operator_identity_label="synthetic-operator",
                note="One authorized fixture request was reviewed and reproduced.",
            ),
        )
        confirmation = OperatorConfirmation(
            operator_identity_label="synthetic-operator",
            rationale="Verified only in the synthetic report fixture.",
        )
    else:
        finding_status = "candidate"
        claim_state = "inferred"
        history = ()
        confirmation = None
    finding = FindingRecord(
        finding_id="synthetic-finding",
        run_id=run_id,
        program_id=program.program_id,
        scope_hash=snapshot.scope_hash,
        title="Inert marker rendering behavior",
        vulnerability_type="XSS",
        asset=FindingAsset(host="app.example.test", method="GET", path="/profile", parameters=("q",)),
        status=finding_status,
        confidence=FindingConfidence(
            label="medium" if verified else "low",
            score=0.75 if verified else 0.25,
            rationale="Synthetic test data; not a live target assessment.",
        ),
        claims=(
            FindingClaim(
                claim_id="C-1",
                text="The test response included the supplied inert marker as text.",
                evidence_ids=(verified_evidence.evidence_id if verified else response_evidence.evidence_id,),
                epistemic_state=claim_state,
            ),
        ),
        evidence_ids=evidence_ids,
        summary="A controlled marker was observed in the synthetic response fixture.",
        impact_summary="No script execution or user impact is established by this synthetic fixture.",
        demonstrated_impact=verified,
        severity_suggestion="medium" if verified else "unrated",
        severity_rationale=(
            "Tentative fixture recommendation; map against the live program taxonomy."
            if verified
            else "Pending evidence and program severity taxonomy."
        ),
        remediation=("Encode untrusted output for its response context.",),
        missing_evidence=() if verified else ("An operator-reviewed verification event.",),
        test_history=history,
        skill_id="xss",
        skill_version="0.1.0",
        skill_hash="b" * 64,
        operator_confirmation=confirmation,
    )
    FindingLedger(database).add(finding)
    return database, run_id, finding, request_evidence, response_evidence, verified_evidence


def _complete_inputs() -> ReportInputs:
    return ReportInputs(
        threat_model="An unauthenticated visitor may view the public profile response.",
        preconditions=("The operator uses the approved inert marker SAFE_MARKER_42.",),
        roles=("Unauthenticated visitor",),
        test_account_labels=("Not applicable; no account was used.",),
        expected_outcomes=("The response should encode the marker as inert text.",),
        severity_recommendation="low",
        severity_rationale="Tentative low impact because only inert text was observed; confirm program taxonomy.",
        remediation=("Keep context-appropriate output encoding in place.",),
        limitations=("This synthetic fixture does not demonstrate script execution.",),
    )


def test_report_draft_has_required_sections_evidence_links_and_redaction(tmp_path) -> None:
    database, _run_id, finding, request_evidence, response_evidence, verified_evidence = _report_fixture(tmp_path)
    try:
        service = ReportService(database, report_root=tmp_path / "reports")
        inputs = _complete_inputs().model_copy(
            update={
                "threat_model": "Bearer token=synthetic-report-secret; "
                "contact researcher@example.test reviewed the fixture.",
            }
        )
        result = service.create_draft(finding.finding_id, inputs=inputs)
        markdown = result.markdown_path.read_text(encoding="utf-8")
        json_payload = json.loads(result.json_path.read_text(encoding="utf-8"))

        assert result.document.draft_status == "DRAFT - AWAITING OPERATOR SIGN-OFF"
        assert "Program and affected target" in markdown
        assert "Preconditions, roles, and test accounts" in markdown
        assert "Reproduction steps" in markdown
        assert "Demonstrated impact" in markdown
        assert "Theoretical impact (not demonstrated)" in markdown
        assert "Class: XSS" in markdown
        assert "Component:" in markdown
        assert "Request header: `accept: text/plain`" in markdown
        request_record = next(
            item for item in result.document.evidence if item.evidence_id == request_evidence.evidence_id
        )
        assert request_record.execution_id
        assert request_record.tool_server == "prometheus"
        assert request_record.tool_name == "inert_marker_xss_v1"
        assert request_record.tool_version == "prometheus-builtin/0.1"
        assert len(request_record.tool_schema_hash or "") == 64
        assert request_record.execution_status == "completed"
        assert "Severity recommendation" in markdown
        assert "Scope and authorization" in markdown
        assert "Missing-information checklist" in markdown
        assert "synthetic-report-secret" not in markdown
        assert "researcher@example.test" not in markdown
        assert "REDACTED" in markdown
        assert "[REDACTED]" in result.document.inputs.threat_model
        assert "[REDACTED_PII]" in result.document.inputs.threat_model
        assert {request_evidence.evidence_id, response_evidence.evidence_id, verified_evidence.evidence_id} <= set(
            json_payload["evidence_ids"]
        )
        assert all(
            evidence_id in set(json_payload["evidence_ids"])
            for claim in json_payload["claims"]
            for evidence_id in claim["evidence_ids"]
        )
        assert result.document.demonstrated_impact.startswith("Demonstrated:")
        assert result.document.readiness.ready_for_signoff
    finally:
        database.close()


def test_report_includes_mcp_execution_provenance_for_tool_output_evidence(tmp_path) -> None:
    database, run_id, finding, *_ = _report_fixture(tmp_path)
    try:
        with database.transaction() as connection:
            run = connection.execute("SELECT snapshot_json FROM runs WHERE run_id=?", (run_id,)).fetchone()
        snapshot_json = json.loads(run["snapshot_json"])
        from prometheus.config import ProgramConfig
        from prometheus.scope import RunScopeSnapshot

        program = ProgramConfig.model_validate(snapshot_json["program"])
        snapshot = RunScopeSnapshot(
            program,
            snapshot_json["scope_hash"],
            datetime.fromisoformat(snapshot_json["snapshot_created_at"]),
        )
        raw_output = b'{"finding":"synthetic tool output"}'
        output_hash = hashlib.sha256(raw_output).hexdigest()
        artifact_id, _ = database.save_artifact(
            run_id=run_id,
            scope_hash=snapshot.scope_hash,
            request_id=None,
            content_hash=output_hash,
            storage_path=f"{program.program_id}/{run_id}/raw/mcp-output.json",
            media_type="application/json",
            size_bytes=len(raw_output),
            source_url="https://mcp.invalid/sample/inspect",
            normalized_url="https://mcp.invalid/sample/inspect",
            parent_artifact_id=None,
            discovery_method="synthetic_fixture",
            depth=0,
        )
        tool_evidence = EvidenceRecord(
            run_id=run_id,
            scope_hash=snapshot.scope_hash,
            kind="tool_output",
            epistemic_state="observed",
            source_reference="Synthetic MCP output fixture.",
            source_artifact_id=artifact_id,
            artifact_hash=output_hash,
            tool_name="sample/inspect",
            tool_version="1.2.3",
            capture_method="synthetic_fixture",
            content_hash=output_hash,
            excerpt=raw_output.decode("utf-8"),
        )
        EvidenceLedger(database).add(tool_evidence, source_bytes=raw_output)

        schema_hash = "d" * 64
        decision = PolicyEngine(snapshot).evaluate(
            tool_name="passive_recon",
            action_class="passive_collection",
            request_budget_cost=0,
            parameters={"fixture": "mcp-report-provenance"},
        )
        database.record_policy_decision(
            run_id,
            snapshot.scope_hash,
            decision,
            tool_version="1.2.3",
            tool_schema_hash=schema_hash,
        )
        with database.transaction() as connection:
            connection.execute(
                """INSERT INTO mcp_tool_executions(
                     execution_id, decision_id, run_id, scope_hash, server_name, server_version,
                     tool_name, tool_schema_hash, input_hash, input_preview_json, status,
                     output_hash, artifact_id, evidence_id, started_at, finished_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '{}', 'completed', ?, ?, ?, ?, ?)""",
                (
                    decision.execution_id,
                    decision.decision_id,
                    run_id,
                    snapshot.scope_hash,
                    "sample",
                    "1.2.3",
                    "inspect",
                    schema_hash,
                    decision.proposal_hash,
                    output_hash,
                    artifact_id,
                    tool_evidence.evidence_id,
                    datetime.now(UTC).isoformat(),
                    datetime.now(UTC).isoformat(),
                ),
            )
            updated_finding = finding.model_copy(
                update={
                    "evidence_ids": (*finding.evidence_ids, tool_evidence.evidence_id),
                }
            )
            connection.execute(
                "UPDATE findings SET record_json=? WHERE finding_id=?",
                (updated_finding.model_dump_json(), finding.finding_id),
            )

        result = ReportService(database, report_root=tmp_path / "reports").create_draft(
            finding.finding_id, inputs=_complete_inputs()
        )
        reported = next(item for item in result.document.evidence if item.evidence_id == tool_evidence.evidence_id)
        assert reported.execution_id == decision.execution_id
        assert reported.policy_decision_id == decision.decision_id
        assert reported.tool_server == "sample"
        assert reported.tool_name == "inspect"
        assert reported.tool_version == "1.2.3"
        assert reported.tool_schema_hash == schema_hash
        assert reported.execution_status == "completed"
        markdown = result.markdown_path.read_text(encoding="utf-8")
        assert f"MCP execution: `{decision.execution_id}`" in markdown
        assert f"schema `{schema_hash}`" in markdown
    finally:
        database.close()


def test_incomplete_candidate_is_labeled_not_ready_with_missing_fields(tmp_path) -> None:
    database, _run_id, finding, *_ = _report_fixture(tmp_path, verified=False)
    try:
        result = ReportService(database, report_root=tmp_path / "reports").create_draft(
            finding.finding_id, inputs=ReportInputs()
        )
        markdown = result.markdown_path.read_text(encoding="utf-8")
        assert result.document.draft_status == "DRAFT - NOT READY TO SUBMIT"
        assert "DRAFT - NOT READY TO SUBMIT" in markdown
        assert any("operator-verified finding" in item for item in result.document.readiness.missing_fields)
        assert "threat model" in result.document.readiness.missing_fields
        assert any("expected outcome" in item for item in result.document.readiness.missing_fields)
        assert "hypothesis (epistemic state: inferred)" in markdown
        with pytest.raises(ReportError, match="not ready"):
            ReportService(database, report_root=tmp_path / "reports").signoff(
                result.document.report_id,
                operator_identity_label="synthetic-operator",
                rationale="Cannot sign an incomplete candidate.",
                duplicate_review_note="Not reviewed.",
                scope_confirmed=True,
                reproducibility_confirmed=True,
                duplicate_reviewed=True,
                redaction_reviewed=True,
            )
    finally:
        database.close()


def test_readiness_requires_request_and_matching_response_evidence(tmp_path) -> None:
    database, _run_id, finding, request_evidence, _response_evidence, verified_evidence = _report_fixture(tmp_path)
    try:
        event = finding.test_history[0].model_copy(
            update={
                "evidence_ids": (request_evidence.evidence_id, verified_evidence.evidence_id),
            }
        )
        incomplete = finding.model_copy(update={"test_history": (event,)})
        with database.transaction() as connection:
            connection.execute(
                "UPDATE findings SET record_json=? WHERE finding_id=?",
                (incomplete.model_dump_json(), finding.finding_id),
            )

        result = ReportService(database, report_root=tmp_path / "reports").create_draft(
            finding.finding_id, inputs=_complete_inputs()
        )
        assert not result.document.readiness.reproducible
        assert "policy-authorized reproducible request and response evidence" in (
            result.document.readiness.missing_fields
        )
    finally:
        database.close()


def test_readiness_blocks_response_evidence_with_mismatched_request_hash(tmp_path) -> None:
    database, _run_id, finding, _request_evidence, response_evidence, *_ = _report_fixture(tmp_path)
    try:
        mismatched = response_evidence.model_copy(update={"content_hash": "c" * 64})
        with database.transaction() as connection:
            connection.execute(
                "UPDATE evidence SET record_json=? WHERE evidence_id=?",
                (mismatched.model_dump_json(), response_evidence.evidence_id),
            )

        result = ReportService(database, report_root=tmp_path / "reports").create_draft(
            finding.finding_id, inputs=_complete_inputs()
        )
        assert not result.document.readiness.reproducible
        assert "policy-authorized reproducible request and response evidence" in (
            result.document.readiness.missing_fields
        )
    finally:
        database.close()


def test_signoff_requires_all_operator_checks_and_export_is_local(tmp_path) -> None:
    database, _run_id, finding, *_ = _report_fixture(tmp_path)
    report_root = tmp_path / "reports"
    service = ReportService(database, report_root=report_root)
    try:
        draft = service.create_draft(finding.finding_id, inputs=_complete_inputs())
        with pytest.raises(ReportError, match="scope confirmation"):
            service.signoff(
                draft.document.report_id,
                operator_identity_label="synthetic-operator",
                rationale="Fixture sign-off.",
                duplicate_review_note="No matching synthetic report was found.",
                scope_confirmed=False,
                reproducibility_confirmed=True,
                duplicate_reviewed=True,
                redaction_reviewed=True,
            )
        with pytest.raises(ReportError, match="not signed off"):
            service.export(draft.document.report_id)

        service.signoff(
            draft.document.report_id,
            operator_identity_label="synthetic-operator",
            rationale="Scope, evidence, and redactions were reviewed in this fixture.",
            duplicate_review_note="Checked the synthetic fixture set; no duplicate was found.",
            scope_confirmed=True,
            reproducibility_confirmed=True,
            duplicate_reviewed=True,
            redaction_reviewed=True,
        )
        check = service.check(draft.document.report_id)
        assert check.status == "ready"
        assert check.ready_for_signoff
        exported = service.export(draft.document.report_id)
        assert exported.markdown_path.is_file()
        assert exported.json_path.is_file()
        assert "DRAFT - READY FOR OPERATOR EXPORT (NOT SUBMITTED)" in (
            exported.markdown_path.read_text(encoding="utf-8")
        )
        assert service.check(draft.document.report_id).status == "exported"
        with pytest.raises(ReportError, match="already exists"):
            service.export(draft.document.report_id)
    finally:
        database.close()


def test_report_becomes_stale_when_canonical_finding_changes(tmp_path) -> None:
    database, _run_id, finding, *_ = _report_fixture(tmp_path)
    try:
        service = ReportService(database, report_root=tmp_path / "reports")
        draft = service.create_draft(finding.finding_id, inputs=_complete_inputs())
        service.signoff(
            draft.document.report_id,
            operator_identity_label="synthetic-operator",
            rationale="Reviewed the synthetic report before source change.",
            duplicate_review_note="No duplicate in the synthetic fixture set.",
            scope_confirmed=True,
            reproducibility_confirmed=True,
            duplicate_reviewed=True,
            redaction_reviewed=True,
        )
        changed = finding.model_copy(update={"summary": "Changed after report generation."})
        with database.transaction() as connection:
            connection.execute(
                "UPDATE findings SET record_json=?, updated_at=? WHERE finding_id=?",
                (changed.model_dump_json(), datetime.now(UTC).isoformat(), finding.finding_id),
            )
        check = service.check(draft.document.report_id)
        assert check.status == "stale"
        assert not check.content_current
        assert not check.signed_off
        with pytest.raises(ReportError, match="stale"):
            service.export(draft.document.report_id)
    finally:
        database.close()
