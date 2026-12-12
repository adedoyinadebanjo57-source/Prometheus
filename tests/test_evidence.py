# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import hashlib

import pytest

from prometheus.config import load_program_config
from prometheus.database import Database
from prometheus.evidence import (
    EvidenceLedger,
    EvidenceLedgerError,
    EvidenceRecord,
    validate_exact_source_range,
)
from prometheus.scope import create_run_snapshot


def _setup_artifact(tmp_path):
    text = "first line\nsecond line\nthird line"
    body = text.encode("utf-8")
    program = load_program_config("config/programs/example-program.yaml")
    snapshot = create_run_snapshot(program)
    database = Database(tmp_path / "evidence.sqlite3")
    run_id = database.create_run(snapshot)
    artifact_id, _ = database.save_artifact(
        run_id=run_id,
        scope_hash=snapshot.scope_hash,
        request_id=None,
        content_hash=hashlib.sha256(body).hexdigest(),
        storage_path=f"{program.program_id}/{run_id}/raw/source.raw",
        media_type="text/plain",
        size_bytes=len(body),
        source_url="https://app.example.test/source.txt",
        normalized_url="https://app.example.test/source.txt",
        parent_artifact_id=None,
        discovery_method="synthetic_fixture",
        depth=0,
    )
    return database, run_id, snapshot.scope_hash, artifact_id, body


def _evidence(run_id: str, scope_hash: str, artifact_id: str, body: bytes) -> EvidenceRecord:
    return EvidenceRecord(
        run_id=run_id,
        scope_hash=scope_hash,
        kind="source_range",
        epistemic_state="observed",
        source_reference="chunk:synthetic-second-line",
        source_artifact_id=artifact_id,
        artifact_hash=hashlib.sha256(body).hexdigest(),
        start_byte=11,
        end_byte=22,
        start_line=2,
        end_line=2,
        capture_method="synthetic_fixture",
        content_hash=hashlib.sha256(body[11:22]).hexdigest(),
        redaction_status="not_required",
    )


def test_evidence_ledger_persists_exact_source_ranges(tmp_path) -> None:
    database, run_id, scope_hash, artifact_id, body = _setup_artifact(tmp_path)
    try:
        evidence = _evidence(run_id, scope_hash, artifact_id, body)
        EvidenceLedger(database).add(evidence, source_bytes=body)
        with database.transaction() as connection:
            row = connection.execute(
                "SELECT kind, epistemic_state, artifact_hash, start_byte, end_byte, record_json "
                "FROM evidence WHERE evidence_id=?",
                (evidence.evidence_id,),
            ).fetchone()
        assert row["kind"] == "source_range"
        assert row["epistemic_state"] == "observed"
        assert row["artifact_hash"] == hashlib.sha256(body).hexdigest()
        assert (row["start_byte"], row["end_byte"]) == (11, 22)
        assert "synthetic-second-line" in row["record_json"]
    finally:
        database.close()


@pytest.mark.parametrize("with_bytes", [False, True])
def test_source_file_evidence_cannot_misstate_its_content_hash(tmp_path, with_bytes):
    database, run, scope, artifact, body = _setup_artifact(tmp_path)
    try:
        evidence = EvidenceRecord(
            run_id=run,
            scope_hash=scope,
            kind="source_file",
            epistemic_state="observed",
            source_reference="Synthetic complete source",
            source_artifact_id=artifact,
            artifact_hash=hashlib.sha256(body).hexdigest(),
            content_hash="0" * 64,
            capture_method="synthetic_fixture",
        )
        with pytest.raises(EvidenceLedgerError, match="content hash"):
            EvidenceLedger(database).add(evidence, source_bytes=body if with_bytes else None)
        assert database._connection.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == 0
    finally:
        database.close()


def test_ledger_rejects_an_unvalidated_source_range_missing_a_bound(tmp_path):
    database, run, scope, artifact, body = _setup_artifact(tmp_path)
    try:
        evidence = _evidence(run, scope, artifact, body).model_copy(update={"end_line": None})
        with pytest.raises(EvidenceLedgerError, match="bounds"):
            EvidenceLedger(database).add(evidence, source_bytes=body)
    finally:
        database.close()


def test_evidence_ledger_rejects_inexact_range_and_mismatched_hash(tmp_path) -> None:
    database, run_id, scope_hash, artifact_id, body = _setup_artifact(tmp_path)
    try:
        ledger = EvidenceLedger(database)
        wrong_line = _evidence(run_id, scope_hash, artifact_id, body).model_copy(update={"start_line": 1})
        with pytest.raises(EvidenceLedgerError, match="line range"):
            ledger.add(wrong_line, source_bytes=body)

        wrong_hash = _evidence(run_id, scope_hash, artifact_id, body).model_copy(update={"artifact_hash": "f" * 64})
        with pytest.raises(EvidenceLedgerError, match="hash"):
            ledger.add(wrong_hash, source_bytes=body)
    finally:
        database.close()


def test_verified_evidence_requires_operator_identity_and_no_model_only_proof() -> None:
    base = {
        "run_id": "run-1",
        "scope_hash": "a" * 64,
        "kind": "operator_note",
        "source_reference": "operator supplied verification note",
        "capture_method": "manual_review",
        "epistemic_state": "verified",
    }
    with pytest.raises(ValueError):
        EvidenceRecord(**base)
    with pytest.raises(ValueError):
        EvidenceRecord(
            **{
                **base,
                "kind": "model_output",
                "operator_identity_label": "researcher",
            }
        )


def test_exact_range_validator_handles_multibyte_utf8_and_rejects_partial_character() -> None:
    body = "first\né\nthird".encode()
    validate_exact_source_range(body, source_encoding="utf-8", start_byte=6, end_byte=8, start_line=2, end_line=2)
    with pytest.raises(EvidenceLedgerError, match="character boundaries"):
        validate_exact_source_range(body, source_encoding="utf-8", start_byte=6, end_byte=7, start_line=2, end_line=2)
