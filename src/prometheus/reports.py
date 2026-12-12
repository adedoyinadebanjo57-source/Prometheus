# SPDX-License-Identifier: AGPL-3.0-only
"""Evidence-bound report drafting, readiness checks, operator sign-off, and local export."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from prometheus.config import ProgramConfig
from prometheus.database import Database
from prometheus.evidence import EvidenceRecord
from prometheus.findings import FindingRecord
from prometheus.knowledge_base.models import KnowledgeCitation
from prometheus.models import AnalysisRecord
from prometheus.policy import PolicyEngine
from prometheus.redaction import redact_phone_numbers, redact_sensitive_text
from prometheus.report_models import (
    ReportCheck,
    ReportClaim,
    ReportDocument,
    ReportDraftResult,
    ReportError,
    ReportEvidence,
    ReportExport,
    ReportInputs,
    ReportReadiness,
    ReportSignoff,
    ReportStep,
)
from prometheus.report_render import _path_part, render_markdown
from prometheus.scope import RunScopeSnapshot, ScopeViolation
from prometheus.workflow_models import ActionPreview

_EMAIL = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)
_BEARER_TOKEN = re.compile(r"(?i)\bBearer\s+(?!\[REDACTED\])[^\s,;]+")
_SECRET_REMAINDER = re.compile(
    r"(?i)(?:\bBearer\s+[A-Za-z0-9._~+/=-]{8,}|\b(?:api[_-]?key|access[_-]?token|"
    r"password|passwd|client[_-]?secret)\s*[:=]\s*[^\s,;]+)"
)


class ReportService:
    """Build, recheck, sign off and export local evidence-linked reports.

    Source or content-hash changes make a draft stale; export never submits it
    to a remote bounty platform.
    """

    def __init__(
        self,
        database: Database,
        *,
        report_root: str | Path = "reports",
        pii_patterns: tuple[str, ...] = (),
    ) -> None:
        self.database = database
        self.report_root = Path(report_root)
        self.pii_patterns = pii_patterns

    def create_draft(self, finding_id: str, *, inputs: ReportInputs) -> ReportDraftResult:
        report_id = str(uuid.uuid4())
        generated_at = datetime.now(UTC)
        document = self._build_document(finding_id, inputs, report_id, generated_at)
        directory = self._report_directory(document)
        directory.mkdir(parents=True, exist_ok=False)
        markdown_path = directory / "draft.md"
        json_path = directory / "draft.json"
        markdown = render_markdown(document)
        json_text = document.model_dump_json(indent=2) + "\n"
        created: list[Path] = []
        try:
            self._write_new_file(markdown_path, markdown)
            created.append(markdown_path)
            self._write_new_file(json_path, json_text)
            created.append(json_path)
            now = generated_at.isoformat()
            with self.database.transaction() as connection:
                connection.execute(
                    """INSERT INTO reports(
                         report_id, finding_id, run_id, scope_hash, status, content_hash,
                         report_json, readiness_json, signoff_json, output_directory,
                         created_at, updated_at
                       ) VALUES (?, ?, ?, ?, 'draft', ?, ?, ?, NULL, ?, ?, ?)""",
                    (
                        report_id,
                        finding_id,
                        document.run_id,
                        document.scope_hash,
                        document.content_hash,
                        document.model_dump_json(),
                        document.readiness.model_dump_json(),
                        str(directory.resolve()),
                        now,
                        now,
                    ),
                )
        except BaseException:
            for path in reversed(created):
                path.unlink(missing_ok=True)
            try:
                directory.rmdir()
            except OSError:
                pass
            raise
        return ReportDraftResult(document=document, markdown_path=markdown_path, json_path=json_path)

    def check(self, report_id: str) -> ReportCheck:
        """Rebuild a draft from canonical records and mark changed content stale."""
        with self.database.transaction() as connection:
            row = connection.execute("SELECT * FROM reports WHERE report_id=?", (report_id,)).fetchone()
        if row is None:
            raise ReportError("report does not exist")
        try:
            stored = ReportDocument.model_validate_json(row["report_json"])
            if (stored.report_id, stored.finding_id, stored.run_id, stored.scope_hash) != (
                row["report_id"],
                row["finding_id"],
                row["run_id"],
                row["scope_hash"],
            ):
                raise ReportError("report identity does not match its canonical ledger record")
            current = self._build_document(
                stored.finding_id,
                inputs=stored.inputs,
                report_id=stored.report_id,
                generated_at=stored.generated_at,
            )
        except Exception as exc:
            raise ReportError("report or canonical source records are invalid") from exc
        content_current = current.content_hash == row["content_hash"] == stored.content_hash
        status = row["status"]
        if not content_current and status != "stale":
            status = "stale"
            with self.database.transaction() as connection:
                connection.execute(
                    "UPDATE reports SET status='stale', updated_at=? WHERE report_id=?",
                    (datetime.now(UTC).isoformat(), report_id),
                )
        signed_off = bool(row["signoff_json"] and content_current and status in {"ready", "exported"})
        if signed_off:
            try:
                signoff = ReportSignoff.model_validate_json(row["signoff_json"])
                signed_off = signoff.report_hash == row["content_hash"] and signoff.report_id == report_id
            except ValueError:
                signed_off = False
        return ReportCheck(
            report_id=report_id,
            status=status,
            content_current=content_current,
            ready_for_signoff=content_current and current.readiness.ready_for_signoff,
            missing_fields=current.readiness.missing_fields,
            signed_off=signed_off,
        )

    def signoff(
        self,
        report_id: str,
        *,
        operator_identity_label: str,
        rationale: str,
        duplicate_review_note: str,
        scope_confirmed: bool,
        reproducibility_confirmed: bool,
        duplicate_reviewed: bool,
        redaction_reviewed: bool,
    ) -> ReportSignoff:
        with self.database.transaction():
            check = self.check(report_id)
            if not check.content_current:
                raise ReportError("report is stale; create a fresh draft before sign-off")
            if not check.ready_for_signoff:
                missing = ", ".join(check.missing_fields)
                raise ReportError(f"report is not ready for sign-off: {missing}")
            if scope_confirmed is not True:
                raise ReportError("scope confirmation is required")
            if reproducibility_confirmed is not True:
                raise ReportError("reproducibility confirmation is required")
            if duplicate_reviewed is not True:
                raise ReportError("duplicate review confirmation is required")
            if redaction_reviewed is not True:
                raise ReportError("redaction review confirmation is required")
            operator = self._sanitize(operator_identity_label, 120)
            safe_rationale = self._sanitize(rationale, 2000)
            duplicate_note = self._sanitize(duplicate_review_note, 1000)
            if not operator or not safe_rationale or not duplicate_note:
                raise ReportError("operator, rationale, and duplicate review note are required")
            with self.database.transaction() as connection:
                row = connection.execute(
                    "SELECT status, content_hash, report_json, signoff_json FROM reports WHERE report_id=?",
                    (report_id,),
                ).fetchone()
                if row is None:
                    raise ReportError("report does not exist")
                if row["status"] != "draft":
                    raise ReportError("report is not in draft state")
                document = ReportDocument.model_validate_json(row["report_json"])
                signoff = ReportSignoff(
                    report_id=report_id,
                    report_hash=row["content_hash"],
                    operator_identity_label=operator,
                    rationale=safe_rationale,
                    duplicate_review_note=duplicate_note,
                    scope_confirmed=scope_confirmed,
                    reproducibility_confirmed=reproducibility_confirmed,
                    duplicate_reviewed=duplicate_reviewed,
                    redaction_reviewed=redaction_reviewed,
                )
                if document.content_hash != row["content_hash"]:
                    raise ReportError("report content changed before sign-off")
                now = signoff.signed_at.isoformat()
                connection.execute(
                    "UPDATE reports SET status='ready', signoff_json=?, updated_at=? WHERE report_id=?",
                    (signoff.model_dump_json(), now, report_id),
                )
            return signoff

    def export(self, report_id: str, *, recover: bool = False) -> ReportExport:
        """Export locally, or explicitly reconcile an interrupted signed export.

        Recovery accepts only exact expected output; it never replaces partial
        or conflicting files and cannot grant sign-off. Existing matching files
        remain untouched even if creation of a missing file subsequently fails.
        """
        created: list[Path] = []
        try:
            with self.database.transaction():
                check = self.check(report_id)
                if not check.content_current:
                    raise ReportError("report is stale and cannot be exported")
                if not check.signed_off:
                    raise ReportError("report is not signed off; export is blocked")
                with self.database.transaction() as connection:
                    row = connection.execute("SELECT * FROM reports WHERE report_id=?", (report_id,)).fetchone()
                if row is None:
                    raise ReportError("report does not exist")
                if row["status"] == "exported" and not recover:
                    raise ReportError("report export already exists and will not be overwritten")
                if row["status"] not in {"ready", "exported"} or not row["signoff_json"]:
                    raise ReportError("report is not signed off; export is blocked")
                document = ReportDocument.model_validate_json(row["report_json"])
                signoff = ReportSignoff.model_validate_json(row["signoff_json"])
                if signoff.report_hash != document.content_hash or document.content_hash != row["content_hash"]:
                    raise ReportError("report sign-off does not match its current content")
                ready_document = document.model_copy(
                    update={"draft_status": "DRAFT - READY FOR OPERATOR EXPORT (NOT SUBMITTED)"}
                )
                markdown = render_markdown(ready_document, signoff=signoff)
                json_payload = {
                    "report": json.loads(ready_document.model_dump_json()),
                    "operator_signoff": json.loads(signoff.model_dump_json()),
                }
                json_text = json.dumps(json_payload, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
                directory = Path(row["output_directory"])
                markdown_path = directory / "report.md"
                json_path = directory / "report.json"
                outputs = ((markdown_path, markdown), (json_path, json_text))
                if recover:
                    present = tuple(self._existing_export_matches(path, text) for path, text in outputs)
                    if row["status"] == "exported":
                        if not all(present):
                            raise ReportError(
                                "committed export has missing output; existing files were preserved. "
                                "Review the saved export and create a fresh draft if needed."
                            )
                        return ReportExport(report_id=report_id, markdown_path=markdown_path, json_path=json_path)
                    if not any(present):
                        raise ReportError("no saved export output to recover; use export without --recover")
                elif markdown_path.exists() or json_path.exists():
                    raise ReportError(
                        "report export already exists and will not be overwritten; "
                        "inspect saved output and use --recover for an interrupted signed export"
                    )
                else:
                    present = (False, False)
                for (path, text), exists in zip(outputs, present, strict=True):
                    if not exists:
                        self._write_new_file(path, text)
                        created.append(path)
                if recover:
                    # Recheck reused files after writing the missing output. A
                    # mismatch must not commit an export or delete reused data.
                    if not all(self._existing_export_matches(path, text) for path, text in outputs):
                        raise ReportError("export output disappeared during recovery; existing files were preserved")
                with self.database.transaction() as connection:
                    changed = connection.execute(
                        """UPDATE reports SET status='exported', exported_at=?, updated_at=?
                           WHERE report_id=? AND status='ready' AND content_hash=?""",
                        (
                            datetime.now(UTC).isoformat(),
                            datetime.now(UTC).isoformat(),
                            report_id,
                            row["content_hash"],
                        ),
                    ).rowcount
                    if changed != 1:
                        raise ReportError("report changed during export; generated files were removed")
                return ReportExport(report_id=report_id, markdown_path=markdown_path, json_path=json_path)

        except BaseException:
            for path in reversed(created):
                path.unlink(missing_ok=True)
            raise

    def _build_document(
        self,
        finding_id: str,
        inputs: ReportInputs,
        report_id: str,
        generated_at: datetime,
    ) -> ReportDocument:
        with self.database.transaction() as connection:
            row = connection.execute(
                """SELECT f.run_id, f.scope_hash, f.record_json, r.program_id, r.snapshot_json
                   FROM findings AS f JOIN runs AS r
                     ON r.run_id=f.run_id AND r.scope_hash=f.scope_hash
                   WHERE f.finding_id=?""",
                (finding_id,),
            ).fetchone()
            if row is None:
                raise ReportError("finding or its immutable run snapshot does not exist")
            finding = FindingRecord.model_validate_json(row["record_json"])
            if (
                finding.program_id != row["program_id"]
                or finding.finding_id != finding_id
                or finding.run_id != row["run_id"]
                or finding.scope_hash != row["scope_hash"]
            ):
                raise ReportError("finding identity does not match its canonical run and scope")
            snapshot_json = json.loads(row["snapshot_json"])
            program = ProgramConfig.model_validate(snapshot_json["program"])
            scope_hash = str(snapshot_json["scope_hash"])
            snapshot_created = datetime.fromisoformat(snapshot_json["snapshot_created_at"])
            snapshot = RunScopeSnapshot(program, scope_hash, snapshot_created)
            placeholders = ",".join("?" for _ in finding.evidence_ids)
            evidence_rows = connection.execute(
                f"""SELECT evidence_id,run_id,scope_hash,request_id,artifact_id,artifact_hash,record_json FROM evidence
                   WHERE run_id=? AND scope_hash=? AND evidence_id IN ({placeholders})
                   ORDER BY created_at, evidence_id""",
                (finding.run_id, finding.scope_hash, *finding.evidence_ids),
            ).fetchall()
            evidence_records = [EvidenceRecord.model_validate_json(item["record_json"]) for item in evidence_rows]
            for stored, record in zip(evidence_rows, evidence_records, strict=True):
                if (
                    record.evidence_id,
                    record.run_id,
                    record.scope_hash,
                    record.request_id,
                    record.source_artifact_id,
                    record.artifact_hash,
                ) != (
                    stored["evidence_id"],
                    stored["run_id"],
                    stored["scope_hash"],
                    stored["request_id"],
                    stored["artifact_id"],
                    stored["artifact_hash"],
                ):
                    raise ReportError("evidence identity does not match its canonical ledger record")
            evidence_by_id = {item.evidence_id: item for item in evidence_records}
            if set(evidence_by_id) != set(finding.evidence_ids):
                raise ReportError("finding references evidence absent from its run or scope")
            knowledge_references: tuple[KnowledgeCitation, ...] = ()
            if finding.source_analysis_id:
                analysis_row = connection.execute(
                    """SELECT result_json FROM analysis_results
                       WHERE analysis_id=? AND run_id=? AND scope_hash=?""",
                    (finding.source_analysis_id, finding.run_id, finding.scope_hash),
                ).fetchone()
                if analysis_row is not None:
                    analysis_record = AnalysisRecord.model_validate_json(analysis_row["result_json"])
                    if analysis_record.analysis_id != finding.source_analysis_id:
                        raise ReportError("finding analysis reference does not match its canonical record")
                    knowledge_references = analysis_record.knowledge_citations
            request_ids = tuple(dict.fromkeys(item.request_id for item in evidence_records if item.request_id))
            requests: dict[str, dict] = {}
            if request_ids:
                placeholders = ",".join("?" for _ in request_ids)
                request_rows = connection.execute(
                    f"""SELECT q.request_id, q.method, q.normalized_url, q.status_code,
                               q.response_hash,
                               q.scope_decision, q.approval_id,
                               w.action_id AS workflow_action_id,
                               w.action_hash AS workflow_action_hash,
                               w.finding_id AS action_finding_id,
                               w.status AS action_status, w.preview_json AS workflow_preview_json,
                               q.policy_decision_id, p.execution_id,
                               p.run_id AS policy_run_id, p.scope_hash AS policy_scope_hash,
                               p.policy_hash AS policy_hash, p.allowed AS policy_allowed,
                               p.tool_name AS policy_tool_name,
                               p.tool_version AS policy_tool_version,
                               p.tool_schema_hash AS policy_tool_schema_hash,
                               p.normalized_target AS policy_target, p.method AS policy_method,
                               p.proposal_hash AS policy_proposal_hash
                        FROM requests AS q
                        LEFT JOIN workflow_actions AS w
                          ON w.policy_decision_id=q.policy_decision_id
                        LEFT JOIN policy_decisions AS p
                          ON p.decision_id=q.policy_decision_id
                        WHERE q.run_id=? AND q.scope_hash=? AND q.request_id IN ({placeholders})""",
                    (finding.run_id, finding.scope_hash, *request_ids),
                ).fetchall()
                requests = {item["request_id"]: dict(item) for item in request_rows}
            artifact_ids = tuple(
                dict.fromkeys(item.source_artifact_id for item in evidence_records if item.source_artifact_id)
            )
            evidence_tool_executions: dict[str, dict] = {}
            if artifact_ids:
                placeholders = ",".join("?" for _ in artifact_ids)
                execution_rows = connection.execute(
                    f"""SELECT e.execution_id, e.decision_id, e.server_name, e.server_version,
                               e.tool_name, e.tool_schema_hash, e.status, e.artifact_id,
                               e.evidence_id
                        FROM mcp_tool_executions AS e
                        WHERE e.run_id=? AND e.scope_hash=?
                          AND e.artifact_id IN ({placeholders})""",
                    (finding.run_id, finding.scope_hash, *artifact_ids),
                ).fetchall()
                for execution in execution_rows:
                    if execution["evidence_id"]:
                        evidence_tool_executions[execution["evidence_id"]] = dict(execution)
                    if execution["artifact_id"]:
                        evidence_tool_executions[execution["artifact_id"]] = dict(execution)

        if finding.scope_hash != scope_hash:
            raise ReportError("finding scope hash does not match its immutable run snapshot")
        safe_inputs = self._sanitize_inputs(inputs)
        in_scope, affected_target = self._affected_target(snapshot, finding)
        steps, has_policy_authorized_reproduction = self._reproduction_steps(
            finding, evidence_by_id, requests, safe_inputs, snapshot
        )
        claims_mapped = all(set(claim.evidence_ids) <= set(evidence_by_id) for claim in finding.claims)
        operator_verified = (
            finding.status == "verified"
            and finding.operator_confirmation is not None
            and any(claim.epistemic_state == "verified" for claim in finding.claims)
            and any(item.epistemic_state == "verified" and item.kind != "model_output" for item in evidence_records)
            and any(event.status == "verified" for event in finding.test_history)
        )
        redaction_passed = not any(
            item.redaction_status == "restricted_unredacted" for item in evidence_records
        ) and not any(
            _SECRET_REMAINDER.search(value)
            for value in self._report_source_texts(finding, evidence_records, safe_inputs, knowledge_references)
        )
        blockers: list[str] = []
        if not in_scope:
            blockers.append("affected target is outside or cannot be confirmed in the recorded program scope")
        if not has_policy_authorized_reproduction:
            blockers.append("policy-authorized reproducible request and response evidence")
        if not operator_verified:
            blockers.append("operator-verified finding with verified evidence")
        if not claims_mapped:
            blockers.append("all claims mapped to evidence in this run")
        if not redaction_passed:
            blockers.append("restricted unredacted evidence must be excluded or remediated")
        if not safe_inputs.threat_model:
            blockers.append("threat model")
        if not safe_inputs.preconditions:
            blockers.append("preconditions")
        if not safe_inputs.roles:
            blockers.append("roles")
        if not safe_inputs.test_account_labels:
            blockers.append("test account labels (use an explicit not-applicable label when none were used)")
        if not steps:
            blockers.append("numbered reproducible steps")
        if not safe_inputs.expected_outcomes or any(step.expected_outcome == "Not recorded." for step in steps):
            blockers.append("expected outcome for each reproduction step")
        severity = safe_inputs.severity_recommendation or (
            None if finding.severity_suggestion == "unrated" else finding.severity_suggestion
        )
        severity_rationale = safe_inputs.severity_rationale or finding.severity_rationale
        if severity is None:
            blockers.append("severity recommendation")
        if not severity_rationale or severity_rationale == "Pending evidence and program severity taxonomy.":
            blockers.append("severity rationale")
        remediation = safe_inputs.remediation or tuple(self._sanitize(item, 1000) for item in finding.remediation)
        if not remediation:
            blockers.append("remediation guidance")
        readiness = ReportReadiness(
            ready_for_signoff=not blockers,
            missing_fields=tuple(dict.fromkeys(blockers)),
            scope_in_scope=in_scope,
            reproducible=has_policy_authorized_reproduction,
            operator_verified=operator_verified,
            claims_mapped=claims_mapped,
            redaction_passed=redaction_passed,
        )
        report_status = (
            "DRAFT - AWAITING OPERATOR SIGN-OFF" if readiness.ready_for_signoff else "DRAFT - NOT READY TO SUBMIT"
        )
        all_evidence_ids = tuple(dict.fromkeys(finding.evidence_ids))
        report_evidence = tuple(
            self._report_evidence(
                item,
                requests.get(item.request_id or ""),
                evidence_tool_executions.get(item.evidence_id)
                or evidence_tool_executions.get(item.source_artifact_id or ""),
            )
            for item in evidence_records
        )
        demonstrated = (
            "Demonstrated: " + self._sanitize(finding.impact_summary, 2000)
            if finding.demonstrated_impact
            else "Demonstrated: Not demonstrated."
        )
        theoretical = None if finding.demonstrated_impact else self._sanitize(finding.impact_summary, 2000)
        limitations = tuple(
            dict.fromkeys(
                tuple(self._sanitize(item, 1000) for item in finding.missing_evidence) + safe_inputs.limitations
            )
        )
        missing_information = readiness.missing_fields + limitations
        note = (
            f"Program authorization reference: {self._sanitize(program.authorization_reference, 200)}. "
            f"The recorded profile was reviewed on {program.reviewed_at.isoformat()}. "
            f"The finding target was checked against the run's immutable scope hash {scope_hash}."
        )
        return ReportDocument(
            report_id=report_id,
            finding_id=finding.finding_id,
            run_id=finding.run_id,
            program_id=program.program_id,
            scope_hash=scope_hash,
            generated_at=generated_at,
            draft_status=report_status,
            title=self._sanitize(finding.title, 300),
            vulnerability_class=self._sanitize(finding.vulnerability_type, 200),
            component=self._sanitize(
                f"{finding.asset.path}; parameters: {', '.join(finding.asset.parameters) or 'not recorded'}",
                1500,
            ),
            program_name=self._sanitize(program.program_name, 300),
            affected_target=affected_target,
            location=self._sanitize(
                f"{finding.asset.method or 'HTTP'} {affected_target}; "
                f"parameters: {', '.join(finding.asset.parameters) or 'not recorded'}",
                1500,
            ),
            summary=self._sanitize(finding.summary, 4000),
            threat_model=safe_inputs.threat_model or "Not recorded.",
            preconditions=safe_inputs.preconditions,
            roles=safe_inputs.roles,
            test_account_labels=safe_inputs.test_account_labels,
            reproduction_steps=steps,
            demonstrated_impact=demonstrated,
            theoretical_impact=theoretical,
            evidence=report_evidence,
            evidence_ids=all_evidence_ids,
            claims=tuple(
                ReportClaim(
                    claim_id=claim.claim_id,
                    text=self._sanitize(claim.text, 2000),
                    epistemic_state=claim.epistemic_state,
                    evidence_ids=claim.evidence_ids,
                )
                for claim in finding.claims
            ),
            severity_recommendation=severity or "Unrated; recommendation pending.",
            severity_rationale=self._sanitize(severity_rationale or "Not recorded.", 2000),
            severity_taxonomy_note=(
                "The local program profile has no structured severity taxonomy; recommendation is tentative."
            ),
            remediation=remediation,
            scope_authorization_note=self._sanitize(note, 1000),
            limitations=limitations,
            missing_information=missing_information,
            inputs=safe_inputs,
            readiness=readiness,
            knowledge_references=tuple(
                citation.model_copy(
                    update={
                        "source_name": self._sanitize(citation.source_name, 255),
                        "source_path": self._sanitize(citation.source_path, 4096),
                        "attribution": self._sanitize(citation.attribution, 500),
                        "license_note": self._sanitize(citation.license_note, 1000),
                        "excerpt": self._sanitize(citation.excerpt, 3000),
                    }
                )
                for citation in knowledge_references
            ),
        )

    def _reproduction_steps(
        self,
        finding: FindingRecord,
        evidence_by_id: dict[str, EvidenceRecord],
        requests: dict[str, dict],
        inputs: ReportInputs,
        snapshot: RunScopeSnapshot,
    ) -> tuple[tuple[ReportStep, ...], bool]:
        steps: list[ReportStep] = []
        policy_authorized_repro = False
        for event in finding.test_history:
            event_evidence = [evidence_by_id[item] for item in event.evidence_ids if item in evidence_by_id]
            request_ids = tuple(dict.fromkeys(item.request_id for item in event_evidence if item.request_id))
            for request_id in request_ids:
                request = requests.get(request_id)
                if request is None:
                    continue
                response_evidence = next(
                    (item for item in event_evidence if item.request_id == request_id and item.kind == "http_response"),
                    None,
                )
                request_evidence = next(
                    (item for item in event_evidence if item.request_id == request_id and item.kind == "http_request"),
                    None,
                )
                preview_matches = self._policy_preview_matches(request, finding, snapshot)
                request_hash_matches = bool(
                    request_evidence
                    and request_evidence.content_hash
                    == hashlib.sha256(
                        json.dumps(
                            {"method": request["method"], "url": request["normalized_url"]},
                            sort_keys=True,
                            separators=(",", ":"),
                        ).encode("utf-8")
                    ).hexdigest()
                )
                response_hash_matches = bool(
                    response_evidence
                    and request["response_hash"]
                    and response_evidence.content_hash == request["response_hash"]
                )
                policy_authorized = bool(
                    request["scope_decision"] == "allowed"
                    and request["action_status"] == "completed"
                    and request["policy_decision_id"]
                    and request["execution_id"]
                    and request["policy_allowed"] == 1
                    and request["policy_run_id"] == finding.run_id
                    and request["policy_scope_hash"] == finding.scope_hash
                    and request["policy_hash"] == snapshot.policy_hash
                    and preview_matches
                )
                if (
                    event.status == "verified"
                    and policy_authorized
                    and request["status_code"] is not None
                    and request_evidence
                    and response_evidence
                    and request_hash_matches
                    and response_hash_matches
                ):
                    policy_authorized_repro = True
                number = len(steps) + 1
                expected = (
                    self._sanitize(inputs.expected_outcomes[number - 1], 1000)
                    if len(inputs.expected_outcomes) >= number
                    else "Not recorded."
                )
                if request["status_code"] is None:
                    observed = "No HTTP response status was recorded."
                else:
                    observed = f"HTTP {request['status_code']} response was recorded."
                if response_evidence and response_evidence.excerpt:
                    observed += " Excerpt: " + self._sanitize(response_evidence.excerpt, 700)
                action = (
                    f"Send the policy-authorized {request['method']} request to "
                    f"{self._sanitize(request['normalized_url'], 1500)}."
                    if policy_authorized
                    else f"Recorded {request['method']} request to {self._sanitize(request['normalized_url'], 1500)}; "
                    "policy-decision evidence is incomplete."
                )
                request_details: tuple[str, ...] = ()
                if policy_authorized and request.get("workflow_preview_json"):
                    preview = ActionPreview.from_record_json(request["workflow_preview_json"])
                    request_details = tuple(self._sanitize(f"{name}: {value}", 500) for name, value in preview.headers)
                step_ids = tuple(item.evidence_id for item in event_evidence if item.request_id == request_id)
                steps.append(
                    ReportStep(
                        number=number,
                        action=self._sanitize(action, 2000),
                        request_details=request_details,
                        expected_outcome=expected,
                        observed_outcome=self._sanitize(observed, 2000),
                        evidence_ids=step_ids,
                    )
                )
            if not request_ids:
                steps.append(
                    ReportStep(
                        number=len(steps) + 1,
                        action=self._sanitize(event.note, 2000),
                        expected_outcome=(
                            self._sanitize(inputs.expected_outcomes[len(steps)], 1000)
                            if len(inputs.expected_outcomes) > len(steps)
                            else "Not recorded."
                        ),
                        observed_outcome="The test event is recorded, but no request-linked response is available.",
                        evidence_ids=event.evidence_ids,
                    )
                )
        return tuple(steps), policy_authorized_repro

    @staticmethod
    def _policy_preview_matches(request: dict, finding: FindingRecord, snapshot: RunScopeSnapshot) -> bool:
        if not request.get("workflow_preview_json"):
            return False
        try:
            preview = ActionPreview.from_record_json(request["workflow_preview_json"])
        except ValueError:
            return False
        decision = PolicyEngine(snapshot).evaluate(
            tool_name=preview.validator_id,
            action_class=preview.action_class,
            target_url=preview.normalized_url,
            method=preview.method,
            request_budget_cost=preview.request_budget_cost,
            parameters={"action_hash": preview.action_hash},
        )
        return bool(
            decision.allowed
            and preview.action_hash == request["workflow_action_hash"]
            and preview.action_id == request["workflow_action_id"]
            and preview.finding_id == finding.finding_id
            and preview.run_id == finding.run_id
            and preview.scope_hash == finding.scope_hash
            and preview.method == request["method"]
            and preview.normalized_url == request["normalized_url"]
            and request["action_finding_id"] == finding.finding_id
            and request["policy_tool_name"] == preview.validator_id
            and request["policy_tool_version"] == preview.tool_version
            and request["policy_tool_schema_hash"] == preview.tool_schema_hash
            and request["policy_target"] == preview.normalized_url
            and request["policy_method"] == preview.method
            and request["policy_proposal_hash"] == decision.proposal_hash
        )

    def _report_evidence(self, evidence, request: dict | None, tool_execution: dict | None = None) -> ReportEvidence:
        if evidence.redaction_status == "restricted_unredacted":
            excerpt = None
            status: Literal["not_required", "redacted", "restricted_unredacted"] = "restricted_unredacted"
        else:
            original = evidence.excerpt
            excerpt = self._sanitize(original, 700) if original else None
            status = "redacted" if original and excerpt != original else evidence.redaction_status
        return ReportEvidence(
            evidence_id=evidence.evidence_id,
            kind=evidence.kind,
            epistemic_state=evidence.epistemic_state,
            source_reference=self._sanitize(evidence.source_reference, 1000),
            source_url=self._sanitize(evidence.source_url, 2000) if evidence.source_url else None,
            request_id=evidence.request_id,
            request_method=request["method"] if request else None,
            request_url=self._sanitize(request["normalized_url"], 2000) if request else None,
            response_status=request["status_code"] if request else None,
            approval_id=request["approval_id"] if request else None,
            policy_decision_id=(
                request["policy_decision_id"] if request else tool_execution["decision_id"] if tool_execution else None
            ),
            execution_id=(
                tool_execution["execution_id"] if tool_execution else request["execution_id"] if request else None
            ),
            tool_server=(
                self._sanitize(tool_execution["server_name"], 120)
                if tool_execution
                else "prometheus"
                if request and request["policy_tool_name"]
                else None
            ),
            tool_name=(
                self._sanitize(tool_execution["tool_name"], 160)
                if tool_execution
                else self._sanitize(request["policy_tool_name"], 160)
                if request and request["policy_tool_name"]
                else None
            ),
            tool_version=(
                self._sanitize(tool_execution["server_version"], 120)
                if tool_execution and tool_execution["server_version"]
                else self._sanitize(request["policy_tool_version"], 120)
                if request and request["policy_tool_version"]
                else None
            ),
            tool_schema_hash=(
                tool_execution["tool_schema_hash"]
                if tool_execution
                else request["policy_tool_schema_hash"]
                if request
                else None
            ),
            execution_status=(
                tool_execution["status"] if tool_execution else request["action_status"] if request else None
            ),
            excerpt=excerpt,
            redaction_status=status,
        )

    def _affected_target(self, snapshot: RunScopeSnapshot, finding: FindingRecord) -> tuple[bool, str]:
        asset_host = finding.asset.host
        try:
            host_parts = urlsplit("//" + asset_host)
            if (
                not host_parts.hostname
                or host_parts.username
                or host_parts.password
                or host_parts.path
                or host_parts.query
                or host_parts.fragment
            ):
                return False, "Target could not be normalized against the recorded scope."
            path = urlsplit(finding.asset.path).path or "/"
            schemes = snapshot.program.scope.permitted_schemes
            ports = snapshot.program.scope.permitted_ports
            candidates: list[str] = []
            for scheme in schemes:
                selected_ports = ports or ((443,) if scheme == "https" else (80,))
                for port in selected_ports:
                    default_port = 443 if scheme == "https" else 80
                    authority = asset_host if port == default_port else f"{asset_host}:{port}"
                    candidates.append(f"{scheme}://{authority}{path}")
            for candidate in candidates:
                try:
                    normalized = snapshot.check_url(candidate)
                except ScopeViolation:
                    continue
                return True, self._sanitize(normalized.url, 2000)
        except (TypeError, ValueError):
            pass
        candidate_scheme = snapshot.program.scope.permitted_schemes[0]
        return False, self._sanitize(f"{candidate_scheme}://{asset_host}{finding.asset.path}", 2000)

    def _sanitize_inputs(self, inputs: ReportInputs) -> ReportInputs:
        return ReportInputs(
            threat_model=self._sanitize(inputs.threat_model, 2000),
            preconditions=tuple(self._sanitize(item, 1000) for item in inputs.preconditions),
            roles=tuple(self._sanitize(item, 500) for item in inputs.roles),
            test_account_labels=tuple(self._sanitize(item, 500) for item in inputs.test_account_labels),
            expected_outcomes=tuple(self._sanitize(item, 1000) for item in inputs.expected_outcomes),
            severity_recommendation=inputs.severity_recommendation,
            severity_rationale=self._sanitize(inputs.severity_rationale, 2000),
            remediation=tuple(self._sanitize(item, 1000) for item in inputs.remediation),
            limitations=tuple(self._sanitize(item, 1000) for item in inputs.limitations),
        )

    def _sanitize(self, value: str, maximum: int) -> str:
        sanitized = redact_sensitive_text(value.strip(), pii_patterns=self.pii_patterns)
        sanitized = _BEARER_TOKEN.sub("Bearer [REDACTED]", sanitized)
        sanitized = _EMAIL.sub("[REDACTED_PII]", sanitized)
        sanitized = redact_phone_numbers(sanitized)
        return sanitized[:maximum]

    def _report_source_texts(
        self,
        finding,
        evidence_records,
        inputs: ReportInputs,
        knowledge_references: tuple[KnowledgeCitation, ...] = (),
    ) -> tuple[str, ...]:
        values = [
            self._sanitize(finding.title, 300),
            self._sanitize(finding.summary, 4000),
            self._sanitize(finding.impact_summary, 2000),
            self._sanitize(finding.severity_rationale, 2000),
            inputs.threat_model,
            inputs.severity_rationale,
            *inputs.preconditions,
            *inputs.roles,
            *inputs.test_account_labels,
            *inputs.expected_outcomes,
            *inputs.remediation,
            *inputs.limitations,
        ]
        values.extend(self._sanitize(claim.text, 2000) for claim in finding.claims)
        values.extend(self._sanitize(evidence.excerpt, 700) for evidence in evidence_records if evidence.excerpt)
        for citation in knowledge_references:
            values.extend(
                (
                    self._sanitize(citation.source_name, 255),
                    self._sanitize(citation.source_path, 4096),
                    self._sanitize(citation.attribution, 500),
                    self._sanitize(citation.license_note, 1000),
                    self._sanitize(citation.excerpt, 3000),
                )
            )
        return tuple(values)

    def _report_directory(self, document: ReportDocument) -> Path:
        return (
            self.report_root
            / _path_part(document.program_id)
            / _path_part(document.run_id)
            / _path_part(document.finding_id)
            / document.report_id
        )

    @staticmethod
    def _existing_export_matches(path: Path, text: str) -> bool:
        """Check a bounded regular file against the exact expected export bytes."""
        try:
            original = path.lstat()
        except FileNotFoundError:
            return False
        conflict = (
            f"existing export file {path.name} is not the expected signed output; preserved. "
            "Review it and create a fresh draft; recovery never overwrites existing files."
        )
        if not stat.S_ISREG(original.st_mode):
            raise ReportError(conflict)
        expected = text.encode("utf-8")

        def open_without_links(name: str, flags: int) -> int:
            # POSIX no-follow/non-blocking flags close the lstat/open gap for
            # symlinks and FIFOs. fstat remains a second identity/type check.
            return os.open(name, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))

        # Check identity before reading; never import arbitrary large output.
        with open(path, "rb", opener=open_without_links) as handle:
            opened = os.fstat(handle.fileno())
            if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (
                original.st_dev,
                original.st_ino,
            ):
                raise ReportError(conflict)
            if handle.read(len(expected) + 1) != expected:
                raise ReportError(conflict)
        return True

    @staticmethod
    def _write_new_file(path: Path, text: str) -> None:
        handle = path.open("x", encoding="utf-8", newline="\n")
        try:
            with handle:
                handle.write(text)
        except BaseException:
            # Exclusive creation succeeded, so this helper owns a partial file.
            # Include buffered flush/close failures; close before Windows unlink.
            path.unlink(missing_ok=True)
            raise
