# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import hashlib
import json

import pytest
from pydantic import ValidationError

from prometheus.config import load_program_config
from prometheus.database import Database
from prometheus.evidence import EvidenceLedger, EvidenceRecord
from prometheus.findings import (
    FindingAsset,
    FindingClaim,
    FindingConfidence,
    FindingLedger,
    FindingLedgerError,
    FindingRecord,
    FindingTestEvent,
    OperatorConfirmation,
    create_candidate_finding,
)
from prometheus.models import AnalysisOutput, AnalysisRecord, Claim
from prometheus.scope import create_run_snapshot


def _analysis(run_id: str, scope_hash: str, artifact_id: str) -> AnalysisRecord:
    output = AnalysisOutput(
        candidate_detected=True,
        outcome="CANDIDATE",
        title="Possible object authorization gap",
        vulnerability_type="IDOR_BOLA",
        summary="A synthetic handler accepts an object identifier without showing its policy check.",
        confidence_label="low",
        confidence_score=0.2,
        confidence_rationale="The source range is suggestive but is not a verification test.",
        claims=(
            Claim(
                claim_id="C-1",
                text="A profile identifier reaches the handler; the authorization helper is not shown.",
                chunk_ids=("chunk-1",),
                epistemic_state="inferred",
            ),
        ),
        missing_evidence=("Authorized comparison using researcher-controlled test accounts",),
    )
    return AnalysisRecord(
        analysis_id="analysis-1",
        run_id=run_id,
        scope_hash=scope_hash,
        source_artifact_id=artifact_id,
        source_chunk_ids=("chunk-1",),
        indicator_signal_ids=("api_route", "object_identifier"),
        model_role="primary",
        model_name="qwen3.5:4b",
        ollama_version="0.9.0-test",
        latency_ms=10,
        prompt_tokens=50,
        completion_tokens=25,
        prompt_version="phase4-skill-analysis-v1",
        prompt_hash="b" * 64,
        status="candidate",
        skill_id="idor",
        skill_version="0.1.0",
        skill_hash="c" * 64,
        output=output,
    )


def _setup(tmp_path):
    body = b"GET /api/profile?user_id=7\nowner_id is not checked in this function"
    program = load_program_config("config/programs/example-program.yaml")
    snapshot = create_run_snapshot(program)
    database = Database(tmp_path / "findings.sqlite3")
    run_id = database.create_run(snapshot)
    artifact_id, _ = database.save_artifact(
        run_id=run_id,
        scope_hash=snapshot.scope_hash,
        request_id=None,
        content_hash=hashlib.sha256(body).hexdigest(),
        storage_path=f"{program.program_id}/{run_id}/raw/source.raw",
        media_type="text/plain",
        size_bytes=len(body),
        source_url="https://app.example.test/api/profile?user_id=7",
        normalized_url="https://app.example.test/api/profile?user_id=7",
        parent_artifact_id=None,
        discovery_method="synthetic_fixture",
        depth=0,
    )
    analysis = _analysis(run_id, snapshot.scope_hash, artifact_id)
    database.save_analysis_result(
        analysis_id=analysis.analysis_id,
        run_id=run_id,
        scope_hash=snapshot.scope_hash,
        source_artifact_id=artifact_id,
        model_role=analysis.model_role,
        model_name=analysis.model_name,
        prompt_version=analysis.prompt_version,
        prompt_hash=analysis.prompt_hash,
        status=analysis.status,
        result_json=analysis.model_dump_json(),
        source_chunk_ids=analysis.source_chunk_ids,
        indicator_signals=[],
        skill_id=analysis.skill_id,
        skill_version=analysis.skill_version,
        skill_hash=analysis.skill_hash,
    )
    evidence = EvidenceRecord(
        run_id=run_id,
        scope_hash=snapshot.scope_hash,
        kind="source_range",
        epistemic_state="observed",
        source_reference="chunk-1",
        source_artifact_id=artifact_id,
        artifact_hash=hashlib.sha256(body).hexdigest(),
        start_byte=0,
        end_byte=len(body),
        start_line=1,
        end_line=2,
        capture_method="synthetic_fixture",
        content_hash=hashlib.sha256(body).hexdigest(),
        redaction_status="not_required",
    )
    EvidenceLedger(database).add(evidence, source_bytes=body)
    return database, run_id, snapshot.scope_hash, program.program_id, artifact_id, analysis, evidence


def test_candidate_finding_links_claim_to_existing_evidence_and_skill(tmp_path) -> None:
    database, run_id, scope_hash, program_id, artifact_id, analysis, evidence = _setup(tmp_path)
    try:
        finding = create_candidate_finding(
            analysis,
            program_id=program_id,
            asset=FindingAsset(host="app.example.test", method="GET", path="/api/profile", parameters=("user_id",)),
            evidence_by_chunk={"chunk-1": evidence.evidence_id},
        )
        assert finding.status == "candidate"
        assert finding.skill_hash == "c" * 64
        assert finding.claims[0].evidence_ids == (evidence.evidence_id,)
        FindingLedger(database).add(finding)
        with database.transaction() as connection:
            row = connection.execute(
                "SELECT status, skill_id, skill_version, skill_hash, source_analysis_id, record_json "
                "FROM findings WHERE finding_id=?",
                (finding.finding_id,),
            ).fetchone()
        assert row["status"] == "candidate"
        assert row["skill_id"] == "idor"
        assert row["skill_version"] == "0.1.0"
        assert row["skill_hash"] == "c" * 64
        assert row["source_analysis_id"] == analysis.analysis_id
        assert evidence.evidence_id in json.loads(row["record_json"])["evidence_ids"]
    finally:
        database.close()


def test_candidate_conversion_requires_every_claim_to_map_to_evidence(tmp_path) -> None:
    database, _, _, program_id, _, analysis, _ = _setup(tmp_path)
    try:
        with pytest.raises(FindingLedgerError, match="evidence"):
            create_candidate_finding(
                analysis,
                program_id=program_id,
                asset=FindingAsset(host="app.example.test", method="GET", path="/api/profile"),
                evidence_by_chunk={},
            )
    finally:
        database.close()


def test_finding_rejects_missing_evidence_and_model_assigned_verification() -> None:
    with pytest.raises(ValidationError):
        FindingRecord.model_validate(
            {
                "finding_id": "finding-1",
                "run_id": "run-1",
                "program_id": "example-program",
                "scope_hash": "a" * 64,
                "title": "Unverified",
                "vulnerability_type": "IDOR_BOLA",
                "status": "verified",
                "skill_id": "idor",
                "skill_version": "0.1.0",
                "skill_hash": "c" * 64,
                "asset": {"host": "app.example.test", "path": "/api/profile"},
                "confidence": {"label": "high", "score": 0.99, "rationale": "Model said so."},
                "claims": [
                    {
                        "claim_id": "C-1",
                        "text": "verified",
                        "evidence_ids": ["missing"],
                        "epistemic_state": "verified",
                    }
                ],
                "evidence_ids": ["missing"],
                "summary": "No operator confirmation or verified evidence exists.",
            }
        )


def test_finding_ledger_rejects_unknown_evidence_ids(tmp_path) -> None:
    database, _, _, program_id, _, analysis, _ = _setup(tmp_path)
    try:
        finding = create_candidate_finding(
            analysis,
            program_id=program_id,
            asset=FindingAsset(host="app.example.test", method="GET", path="/api/profile"),
            evidence_by_chunk={"chunk-1": "evidence-does-not-exist"},
        )
        with pytest.raises(FindingLedgerError, match="not present"):
            FindingLedger(database).add(finding)
    finally:
        database.close()


def test_finding_ledger_rejects_evidence_that_points_to_another_source_chunk(tmp_path) -> None:
    database, _, _, program_id, _, analysis, evidence = _setup(tmp_path)
    try:
        mismatched = evidence.model_copy(update={"source_reference": "chunk-other"})
        with database.transaction() as connection:
            connection.execute(
                "UPDATE evidence SET record_json=? WHERE evidence_id=?",
                (mismatched.model_dump_json(), evidence.evidence_id),
            )
        finding = create_candidate_finding(
            analysis,
            program_id=program_id,
            asset=FindingAsset(host="app.example.test", method="GET", path="/api/profile"),
            evidence_by_chunk={"chunk-1": evidence.evidence_id},
        )
        with pytest.raises(FindingLedgerError, match="exact source chunk"):
            FindingLedger(database).add(finding)
    finally:
        database.close()


def test_finding_ledger_rejects_claim_edits_that_break_analysis_provenance(tmp_path) -> None:
    database, _, _, program_id, _, analysis, evidence = _setup(tmp_path)
    try:
        finding = create_candidate_finding(
            analysis,
            program_id=program_id,
            asset=FindingAsset(host="app.example.test", method="GET", path="/api/profile"),
            evidence_by_chunk={"chunk-1": evidence.evidence_id},
        )
        changed_claim = finding.claims[0].model_copy(update={"epistemic_state": "observed"})
        changed = finding.model_copy(update={"claims": (changed_claim,)})
        with pytest.raises(FindingLedgerError, match="changes its source analysis claim"):
            FindingLedger(database).add(changed)
    finally:
        database.close()


def test_prd_autonomous_finding_lifecycle_is_supported(tmp_path) -> None:
    database, _, _, program_id, _, analysis, evidence = _setup(tmp_path)
    try:
        finding = create_candidate_finding(
            analysis,
            program_id=program_id,
            asset=FindingAsset(host="app.example.test", method="GET", path="/api/profile"),
            evidence_by_chunk={"chunk-1": evidence.evidence_id},
        )
        ledger = FindingLedger(database)
        ledger.add(finding)

        attempted_evidence = EvidenceRecord(
            run_id=finding.run_id,
            scope_hash=finding.scope_hash,
            kind="operator_note",
            epistemic_state="attempted",
            source_reference="Synthetic policy-authorized test attempt",
            capture_method="owned_fixture",
            content_hash=hashlib.sha256(b"attempted").hexdigest(),
        )
        EvidenceLedger(database).add(attempted_evidence)
        ledger.transition(finding.finding_id, "needs_review")
        ledger.transition(finding.finding_id, "test_planned")
        ledger.transition(finding.finding_id, "policy_check")
        ledger.transition(finding.finding_id, "policy_authorized")
        ledger.transition(finding.finding_id, "test_executing")
        ledger.transition(
            finding.finding_id,
            "test_attempted",
            test_event=FindingTestEvent(
                status="test_attempted",
                evidence_ids=(attempted_evidence.evidence_id,),
                operator_identity_label="synthetic-operator",
                note="One policy-authorized owned-fixture request was attempted.",
            ),
        )

        row = database.transaction()
        with row as connection:
            current = connection.execute(
                "SELECT status FROM findings WHERE finding_id=?",
                (finding.finding_id,),
            ).fetchone()[0]
        assert current == "test_attempted"
    finally:
        database.close()


def test_operator_verification_requires_test_attempt_evidence(tmp_path) -> None:
    database, _, _, program_id, _, analysis, evidence = _setup(tmp_path)
    try:
        finding = create_candidate_finding(
            analysis,
            program_id=program_id,
            asset=FindingAsset(host="app.example.test", method="GET", path="/api/profile"),
            evidence_by_chunk={"chunk-1": evidence.evidence_id},
        )
        ledger = FindingLedger(database)
        ledger.add(finding)

        attempted = EvidenceRecord(
            run_id=finding.run_id,
            scope_hash=finding.scope_hash,
            kind="operator_note",
            epistemic_state="attempted",
            source_reference="Owned fixture test attempt",
            capture_method="owned_fixture",
            content_hash=hashlib.sha256(b"attempted").hexdigest(),
        )
        EvidenceLedger(database).add(attempted)
        ledger.transition(finding.finding_id, "needs_review")
        ledger.transition(finding.finding_id, "test_proposed")
        ledger.transition(
            finding.finding_id,
            "test_attempted",
            test_event=FindingTestEvent(
                status="test_attempted",
                evidence_ids=(attempted.evidence_id,),
                operator_identity_label="synthetic-operator",
                note="One bounded attempt was recorded.",
            ),
        )

        verified = EvidenceRecord(
            run_id=finding.run_id,
            scope_hash=finding.scope_hash,
            kind="operator_note",
            epistemic_state="verified",
            source_reference="Operator-reviewed reproduction",
            capture_method="operator_verification",
            content_hash=hashlib.sha256(b"verified").hexdigest(),
            operator_identity_label="synthetic-operator",
        )
        EvidenceLedger(database).add(verified)
        result = ledger.verify(
            finding.finding_id,
            operator_identity_label="synthetic-operator",
            rationale="The operator reproduced demonstrated impact in the owned fixture.",
            evidence_ids=(attempted.evidence_id, verified.evidence_id),
        )
        assert result.status == "verified"
        assert result.demonstrated_impact is True
        assert all(claim.epistemic_state == "verified" for claim in result.claims)
    finally:
        database.close()


def test_verified_finding_requires_operator_confirmation_and_verified_evidence() -> None:
    evidence_id = "evidence-verified"
    finding = FindingRecord(
        run_id="run-verified",
        program_id="example-program",
        scope_hash="a" * 64,
        title="Verified synthetic behavior",
        vulnerability_type="XSS",
        asset=FindingAsset(host="app.example.test", path="/profile"),
        status="verified",
        confidence=FindingConfidence(label="medium", score=0.7, rationale="Operator-confirmed fixture."),
        claims=(
            FindingClaim(
                claim_id="C-1",
                text="The harmless marker was rendered as active content in the test fixture.",
                evidence_ids=(evidence_id,),
                epistemic_state="verified",
            ),
        ),
        evidence_ids=(evidence_id,),
        summary="Synthetic evidence only.",
        impact_summary="Impact was demonstrated in the isolated fixture.",
        demonstrated_impact=True,
        test_history=(
            FindingTestEvent(
                status="verified",
                evidence_ids=(evidence_id,),
                operator_identity_label="local-researcher",
                note="Confirmed against an isolated synthetic fixture.",
            ),
        ),
        skill_id="xss",
        skill_version="0.1.0",
        skill_hash="c" * 64,
        operator_confirmation=OperatorConfirmation(
            operator_identity_label="local-researcher",
            rationale="Reviewed the synthetic test evidence.",
        ),
    )
    assert finding.status == "verified"
