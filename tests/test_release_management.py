# SPDX-License-Identifier: AGPL-3.0-only
"""Phase 11 release-data lifecycle checks using synthetic local records only."""

import hashlib
import json

import pytest

from prometheus.config import load_program_config
from prometheus.database import Database
from prometheus.release_management import ReleaseError, ReleaseManager
from prometheus.scope import create_run_snapshot
from prometheus.storage import ArtifactStore


def _fixture(tmp_path):
    database = Database(tmp_path / "main.sqlite3")
    snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
    run_id = database.create_run(snapshot)
    root = tmp_path / "artifacts"
    raw = b"synthetic local evidence"
    relative, digest = ArtifactStore(root, snapshot.program.program_id, run_id).save_raw(raw, "text/plain")
    database.save_artifact(
        run_id=run_id,
        scope_hash=snapshot.scope_hash,
        request_id=None,
        content_hash=digest,
        storage_path=relative,
        media_type="text/plain",
        size_bytes=len(raw),
        source_url="https://app.example.test/fixture",
        normalized_url="https://app.example.test/fixture",
        parent_artifact_id=None,
        discovery_method="synthetic_fixture",
        depth=0,
    )
    return database, snapshot, run_id, root, raw


def test_release_export_backup_restore_and_delete_are_complete(tmp_path):
    db, snapshot, run_id, root, raw = _fixture(tmp_path)
    manager = ReleaseManager(db, root)
    export = tmp_path / "run_export"
    backup = tmp_path / "full_backup"
    try:
        summary = manager.inspect_run(run_id)
        assert summary["status"] == "created" and summary["artifacts"] == 1
        manager.export_run(run_id, export)
        manifest = json.loads((export / "manifest.json").read_text())
        assert manifest["run_id"] == run_id
        assert (
            export
            / "artifacts"
            / snapshot.program.program_id
            / run_id
            / "raw"
            / f"{hashlib.sha256(raw).hexdigest()}.raw"
        ).read_bytes() == raw
        manager.backup_all(backup)
        ReleaseManager.restore_all(
            backup,
            tmp_path / "restored.sqlite3",
            tmp_path / "restored_artifacts",
        )
        with Database(tmp_path / "restored.sqlite3") as restored:
            assert ReleaseManager(restored, tmp_path / "restored_artifacts").inspect_run(run_id)["artifacts"] == 1
        manager.delete_run(run_id, confirmed_run_id=run_id)
        with pytest.raises(ReleaseError, match="not found"):
            manager.inspect_run(run_id)
        assert not (root / snapshot.program.program_id / run_id).exists()
    finally:
        db.close()


def test_restore_reads_pre_rename_backup_without_exposing_an_old_command(tmp_path):
    db, _snapshot, run_id, root, _raw = _fixture(tmp_path)
    backup = tmp_path / "former_backup"
    try:
        ReleaseManager(db, root).backup_all(backup)
        manifest_path = backup / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["format"] = "recon-agent-database-backup-v1"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        ReleaseManager.restore_all(backup, tmp_path / "restored.sqlite3", tmp_path / "restored")
        with Database(tmp_path / "restored.sqlite3") as restored:
            assert ReleaseManager(restored, tmp_path / "restored").inspect_run(run_id)["artifacts"] == 1
    finally:
        db.close()


def test_release_delete_needs_exact_confirmation_and_stopped_run(tmp_path):
    db, snapshot, run_id, root, raw = _fixture(tmp_path)
    manager = ReleaseManager(db, root)
    try:
        with pytest.raises(ReleaseError, match="confirmation"):
            manager.delete_run(run_id, confirmed_run_id="wrong")
        db.activate_assessment(
            run_id,
            snapshot,
            operator_identity_label="synthetic-operator",
            confirmed_scope_hash=snapshot.scope_hash,
            confirmed_policy_hash=snapshot.policy_hash,
        )
        with pytest.raises(ReleaseError, match="active"):
            manager.delete_run(run_id, confirmed_run_id=run_id)
        assert manager.inspect_run(run_id)["artifacts"] == 1
    finally:
        db.close()


def test_release_export_rejects_tampered_artifact_and_restore_rejects_tampered_backup(tmp_path):
    db, snapshot, run_id, root, raw = _fixture(tmp_path)
    manager = ReleaseManager(db, root)
    try:
        backup = tmp_path / "backup"
        manager.backup_all(backup)
        (
            backup
            / "artifacts"
            / snapshot.program.program_id
            / run_id
            / "raw"
            / f"{hashlib.sha256(raw).hexdigest()}.raw"
        ).write_bytes(b"tampered")
        with pytest.raises(ReleaseError, match="hash"):
            ReleaseManager.restore_all(backup, tmp_path / "restored.sqlite3", tmp_path / "restored")
        assert not (tmp_path / "restored.sqlite3").exists()
        artifact = root / snapshot.program.program_id / run_id / "raw" / f"{hashlib.sha256(raw).hexdigest()}.raw"
        artifact.write_bytes(b"tampered")
        with pytest.raises(ReleaseError, match="hash"):
            manager.export_run(run_id, tmp_path / "export")
    finally:
        db.close()


def test_release_cli_requires_explicit_run_confirmation(tmp_path):
    from typer.testing import CliRunner

    from prometheus.cli import app

    db, snapshot, run_id, root, _raw = _fixture(tmp_path)
    db.close()
    runner = CliRunner()
    base = ["--run-id", run_id, "--database", str(tmp_path / "main.sqlite3")]
    data = ["--data-root", str(root)]
    inspection = runner.invoke(app, ["assessment", "inspect", *base])
    assert inspection.exit_code == 0 and run_id in inspection.output
    destination = tmp_path / "cli_export"
    denied = runner.invoke(app, ["assessment", "export", *base, *data, "--destination", str(destination)])
    assert denied.exit_code != 0 and not destination.exists()
    permitted = runner.invoke(
        app, ["assessment", "export", *base, *data, "--destination", str(destination), "--confirm-run-id", run_id]
    )
    assert permitted.exit_code == 0 and (destination / "manifest.json").exists()
    denied_delete = runner.invoke(app, ["assessment", "delete", *base, *data, "--confirm-run-id", "wrong"])
    assert denied_delete.exit_code != 0
    allowed_delete = runner.invoke(app, ["assessment", "delete", *base, *data, "--confirm-run-id", run_id])
    assert allowed_delete.exit_code == 0
    with Database(tmp_path / "main.sqlite3") as verify:
        assert verify._connection.execute("SELECT 1 FROM runs WHERE run_id=?", (run_id,)).fetchone() is None


def test_release_backup_restore_cli_never_overwrites_existing_paths(tmp_path):
    from typer.testing import CliRunner

    from prometheus.cli import app

    db, _snapshot, run_id, root, _raw = _fixture(tmp_path)
    db.close()
    runner = CliRunner()
    backup = tmp_path / "backup"
    options = ["--database", str(tmp_path / "main.sqlite3"), "--data-root", str(root)]
    denied = runner.invoke(app, ["assessment", "backup", "--destination", str(backup), *options])
    assert denied.exit_code != 0 and not backup.exists()
    saved = runner.invoke(app, ["assessment", "backup", "--destination", str(backup), *options, "--confirm"])
    assert saved.exit_code == 0 and (backup / "metadata.sqlite3").exists()
    new_database = tmp_path / "restored.sqlite3"
    new_root = tmp_path / "restored_artifacts"
    restore_options = ["--bundle", str(backup), "--database", str(new_database), "--data-root", str(new_root)]
    denied_restore = runner.invoke(app, ["assessment", "restore", *restore_options])
    assert denied_restore.exit_code != 0 and not new_database.exists()
    restored = runner.invoke(app, ["assessment", "restore", *restore_options, "--confirm"])
    assert restored.exit_code == 0 and new_database.exists()
    second = runner.invoke(app, ["assessment", "restore", *restore_options, "--confirm"])
    assert second.exit_code != 0
    with Database(new_database) as verify:
        assert ReleaseManager(verify, new_root).inspect_run(run_id)["artifacts"] == 1
