# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import hashlib
import socket
from pathlib import Path

import pytest
import yaml

from prometheus.caido import CaidoImportError, import_har
from prometheus.cli import app
from prometheus.config import load_app_config, load_program_config
from prometheus.database import Database
from prometheus.evidence import EvidenceLedger, EvidenceRecord
from prometheus.findings import (
    FindingAsset,
    FindingClaim,
    FindingConfidence,
    FindingLedger,
    FindingRecord,
)
from prometheus.scope import create_run_snapshot
from prometheus.storage import ArtifactStore

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "phase8_caido_har.json"


def test_har_import_is_local_read_only_and_preserves_caido_provenance(tmp_path, monkeypatch) -> None:
    def no_network(*_args, **_kwargs):
        raise AssertionError("HAR import must never perform network lookups")

    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    source_bytes = FIXTURE.read_bytes()
    database = Database(tmp_path / "state.sqlite3")
    snapshot = create_run_snapshot(load_program_config(ROOT / "config/programs/example-program.yaml"))
    try:
        result = import_har(
            database,
            FIXTURE,
            snapshot,
            data_root=tmp_path / "evidence",
        )
        assert result.entry_count == 4
        assert result.in_scope_count == 3
        assert result.out_of_scope_count == 1
        assert result.invalid_count == 0
        assert result.replay_eligible_count == 1

        with database.transaction() as connection:
            imported = connection.execute(
                """SELECT i.*, a.storage_path FROM caido_imports AS i
                   JOIN artifacts AS a ON a.artifact_id=i.artifact_id
                   WHERE i.import_id=?""",
                (result.import_id,),
            ).fetchone()
            entries = connection.execute(
                "SELECT * FROM caido_entries WHERE import_id=? ORDER BY ordinal", (result.import_id,)
            ).fetchall()
        assert imported["project_id"] == "fixture-project-7"
        assert imported["project_name"] == "Synthetic Fixture"
        assert imported["file_hash"] == hashlib.sha256(source_bytes).hexdigest()
        assert len(entries) == 4
        assert entries[0]["request_id"] == "request-fixture-1"
        assert entries[0]["response_id"] == "response-fixture-1"
        assert entries[0]["source_reference"] == "page-fixture-1"
        assert entries[0]["scope_decision"] == "in_scope"
        assert entries[0]["replay_eligible"] == 1
        assert entries[1]["scope_decision"] == "out_of_scope"
        assert entries[1]["replay_eligible"] == 0
        assert entries[2]["replay_eligible"] == 0
        assert "synthetic-secret" not in entries[2]["replay_headers_json"]
        assert "fixture-secret" not in entries[3]["url"]
        assert entries[3]["replay_eligible"] == 0

        raw = ArtifactStore(tmp_path / "evidence", snapshot.program.program_id, result.run_id).read(
            imported["storage_path"]
        )
        assert raw == source_bytes
        assert b"synthetic-secret" in raw  # Raw import remains intact and local.
    finally:
        database.close()


@pytest.mark.parametrize(
    ("payload", "maximum_entries", "message"),
    [
        (b"not-json", 10, "valid UTF-8 JSON"),
        (b'{"log":{"version":"1.1","entries":[]}}', 10, "HAR 1.2"),
        (b'{"log":{"version":"1.2","entries":[{},{},{}]}}', 2, "entry limit"),
    ],
)
def test_har_import_rejects_malformed_or_over_limit_input(
    tmp_path, payload: bytes, maximum_entries: int, message: str
) -> None:
    source = tmp_path / "input.har"
    source.write_bytes(payload)
    database = Database(tmp_path / "state.sqlite3")
    snapshot = create_run_snapshot(load_program_config(ROOT / "config/programs/example-program.yaml"))
    try:
        with pytest.raises(CaidoImportError, match=message):
            import_har(
                database,
                source,
                snapshot,
                data_root=tmp_path / "evidence",
                maximum_entries=maximum_entries,
            )
        with database.transaction() as connection:
            assert connection.execute("SELECT COUNT(*) FROM caido_imports").fetchone()[0] == 0
    finally:
        database.close()


def test_caido_replay_is_disabled_by_default() -> None:
    from prometheus.config import CaidoConfig

    assert CaidoConfig().replay_enabled is False


def test_replay_preview_cli_fails_closed_when_disabled(tmp_path, monkeypatch) -> None:
    from typer.testing import CliRunner

    settings = load_app_config()
    disabled = settings.caido.model_copy(update={"replay_enabled": False})
    monkeypatch.setattr("prometheus.cli.load_app_config", lambda: settings.model_copy(update={"caido": disabled}))
    result = CliRunner().invoke(
        app,
        [
            "caido",
            "replay-preview",
            "--import-id",
            "missing-import",
            "--entry-ordinal",
            "0",
            "--finding-id",
            "missing-finding",
            "--program",
            str(ROOT / "config/programs/example-program.yaml"),
            "--database",
            str(tmp_path / "must-not-open.sqlite3"),
        ],
    )
    assert result.exit_code == 2
    assert "Caido replay is disabled" in result.output
    assert not (tmp_path / "must-not-open.sqlite3").exists()


def test_har_import_cli_uses_selected_file_and_reports_read_only_result(tmp_path) -> None:
    from typer.testing import CliRunner

    database_path = tmp_path / "cli-import.sqlite3"
    data_root = tmp_path / "cli-evidence"
    result = CliRunner().invoke(
        app,
        [
            "caido",
            "import-har",
            "--file",
            str(FIXTURE),
            "--program",
            str(ROOT / "config/programs/example-program.yaml"),
            "--database",
            str(database_path),
            "--data-root",
            str(data_root),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "No target request was made" in result.output
    assert "out of scope: 1" in result.output
    database = Database(database_path)
    try:
        with database.transaction() as connection:
            assert connection.execute("SELECT COUNT(*) FROM caido_imports").fetchone()[0] == 1
            assert connection.execute("SELECT COUNT(*) FROM caido_entries").fetchone()[0] == 4
            assert connection.execute("SELECT COUNT(*) FROM requests").fetchone()[0] == 0
    finally:
        database.close()


def test_har_import_can_attach_to_existing_matching_run_and_rejects_scope_mismatch(tmp_path) -> None:
    database = Database(tmp_path / "state.sqlite3")
    profile = load_program_config(ROOT / "config/programs/example-program.yaml")
    snapshot = create_run_snapshot(profile)
    run_id = database.create_run(snapshot)
    try:
        result = import_har(database, FIXTURE, snapshot, data_root=tmp_path / "evidence", run_id=run_id)
        assert result.run_id == run_id
        different_program = profile.model_copy(update={"program_id": "other-example-program"})
        other_snapshot = create_run_snapshot(different_program)
        with pytest.raises(CaidoImportError, match="does not match"):
            import_har(
                database,
                FIXTURE,
                other_snapshot,
                data_root=tmp_path / "other-evidence",
                run_id=run_id,
            )
    finally:
        database.close()


def test_replay_preview_creates_policy_action_without_sending_request(tmp_path) -> None:
    from typer.testing import CliRunner

    program = load_program_config(ROOT / "config/programs/example-program.yaml")
    active_program = program.model_copy(
        update={
            "activity": program.activity.model_copy(
                update={"permitted_classes": ("passive_collection", "active_validation")}
            ),
            "execution_policy": program.execution_policy.model_copy(
                update={
                    "vulnerability_validation": program.execution_policy.vulnerability_validation.model_copy(
                        update={"xss_safe_poc": True}
                    ),
                }
            ),
        }
    )
    program_file = tmp_path / "active-example.yaml"
    program_file.write_text(yaml.safe_dump(active_program.model_dump(mode="json")), encoding="utf-8")
    snapshot = create_run_snapshot(active_program)
    database_path = tmp_path / "phase8.sqlite3"
    database = Database(database_path)
    run_id = database.create_run(snapshot)
    evidence_bytes = b"synthetic phase 8 source note"
    evidence = EvidenceRecord(
        run_id=run_id,
        scope_hash=snapshot.scope_hash,
        kind="operator_note",
        epistemic_state="observed",
        source_reference="synthetic Caido replay preview fixture",
        capture_method="synthetic_fixture",
        content_hash=hashlib.sha256(evidence_bytes).hexdigest(),
    )
    EvidenceLedger(database).add(evidence)
    finding = FindingRecord(
        run_id=run_id,
        program_id=active_program.program_id,
        scope_hash=snapshot.scope_hash,
        title="Synthetic XSS candidate",
        vulnerability_type="XSS",
        asset=FindingAsset(host="app.example.test", path="/search", parameters=("q",)),
        status="candidate",
        confidence=FindingConfidence(label="low", score=0.2, rationale="Synthetic test only."),
        claims=(
            FindingClaim(
                claim_id="C-1",
                text="A synthetic inert marker may be reflected.",
                evidence_ids=(evidence.evidence_id,),
                epistemic_state="inferred",
            ),
        ),
        evidence_ids=(evidence.evidence_id,),
        summary="Synthetic workflow fixture.",
        impact_summary="No impact is demonstrated.",
        skill_id="xss",
        skill_version="0.1.0",
        skill_hash="a" * 64,
    )
    FindingLedger(database).add(finding)
    imported = import_har(database, FIXTURE, snapshot, data_root=tmp_path / "evidence", run_id=run_id)
    database.close()

    result = CliRunner().invoke(
        app,
        [
            "caido",
            "replay-preview",
            "--import-id",
            imported.import_id,
            "--entry-ordinal",
            "0",
            "--finding-id",
            finding.finding_id,
            "--program",
            str(program_file),
            "--database",
            str(database_path),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "No target request was made" in result.output
    denied = CliRunner().invoke(
        app,
        [
            "caido",
            "replay-preview",
            "--import-id",
            imported.import_id,
            "--entry-ordinal",
            "1",
            "--finding-id",
            finding.finding_id,
            "--program",
            str(program_file),
            "--database",
            str(database_path),
        ],
    )
    assert denied.exit_code == 2
    assert "outside the active scope" in denied.output
    database = Database(database_path)
    try:
        with database.transaction() as connection:
            assert connection.execute("SELECT COUNT(*) FROM requests").fetchone()[0] == 0
            actions = connection.execute(
                "SELECT status, preview_json FROM workflow_actions WHERE finding_id=?",
                (finding.finding_id,),
            ).fetchall()
        assert len(actions) == 1
        assert actions[0]["status"] == "approved"
        assert "INERT_MARKER_FIXTURE" in actions[0]["preview_json"]
    finally:
        database.close()
