# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path

import pytest

from prometheus.autonomous import AutonomousRunner
from prometheus.config import load_program_config
from prometheus.database import Database
from prometheus.scope import create_run_snapshot
from prometheus.sqli import seed_input_candidates
from prometheus.storage import ArtifactStore


def test_custom_evidence_root_is_explicit_and_missing_files_never_fall_back(tmp_path, monkeypatch):
    program = load_program_config("config/programs/example-program.yaml")
    policy = program.execution_policy.model_copy(
        update={
            "vulnerability_validation": program.execution_policy.vulnerability_validation.model_copy(
                update={"xss_safe_poc": True}
            )
        }
    )
    program = program.model_copy(update={"execution_policy": policy})
    snapshot = create_run_snapshot(program)
    with Database(tmp_path / "fixture.sqlite3") as database:
        run_id = database.create_run(snapshot)
        database.activate_assessment(
            run_id,
            snapshot,
            operator_identity_label="fixture",
            confirmed_scope_hash=snapshot.scope_hash,
            confirmed_policy_hash=snapshot.policy_hash,
        )
        content = b"<html><body>Owned fixture; no input surfaces.</body></html>"
        root = tmp_path / "custom-evidence"
        store = ArtifactStore(root, program.program_id, run_id)
        relative, digest = store.save_raw(content, "text/html")
        database.save_artifact(
            run_id=run_id,
            scope_hash=snapshot.scope_hash,
            request_id=None,
            content_hash=digest,
            storage_path=relative,
            media_type="text/html",
            size_bytes=len(content),
            source_url="https://app.example.test/",
            normalized_url="https://app.example.test/",
            parent_artifact_id=None,
            discovery_method="fixture",
            depth=0,
        )
        # Reproduce the old omission entirely below tmp_path, never in real recon_data.
        unrelated = tmp_path / "unrelated-cwd"
        unrelated.mkdir()
        monkeypatch.chdir(unrelated)
        assert AutonomousRunner(database, snapshot).data_root == "recon_data"
        with pytest.raises(FileNotFoundError):
            seed_input_candidates(database, snapshot, run_id)
        assert seed_input_candidates(database, snapshot, run_id, data_root=root) == ()
        assert AutonomousRunner(database, snapshot, data_root=root).run(run_id).attempted == 0
        # A missing selected-root file is an error even if the default root has a copy.
        default = ArtifactStore(Path("recon_data"), program.program_id, run_id)
        default.save_raw(content, "text/html")
        (root / relative).unlink()
        with pytest.raises(FileNotFoundError):
            seed_input_candidates(database, snapshot, run_id, data_root=root)
