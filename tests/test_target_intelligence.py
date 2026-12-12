# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import hashlib
import json

from typer.testing import CliRunner

from prometheus.cli import app
from prometheus.config import load_app_config, load_program_config
from prometheus.intelligence.target import TargetDossier, TargetIntelligenceBuilder
from prometheus.storage import ArtifactStore
from tests.test_workflow import _setup


def test_target_intelligence_correlates_flows_anomalies_and_redacts_secrets(tmp_path) -> None:
    database, snapshot, run_id, _finding_id = _setup(tmp_path)
    data_root = tmp_path / "recon_data"
    try:
        store = ArtifactStore(data_root, snapshot.program.program_id, run_id)
        json_body = json.dumps(
            {
                "user": {"account_id": 10042, "email": "alice@example.test"},
                "token": "Bearer secret-do-not-expose-1234567890",
            }
        ).encode("utf-8")
        rel_path, content_hash = store.save_raw(json_body, "application/json")
        database.save_artifact(
            run_id=run_id,
            scope_hash=snapshot.scope_hash,
            request_id=None,
            content_hash=content_hash,
            storage_path=rel_path,
            media_type="application/json",
            size_bytes=len(json_body),
            source_url="https://app.example.test/api/v1/profile",
            normalized_url="https://app.example.test/api/v1/profile",
            parent_artifact_id=None,
            discovery_method="crawl",
            depth=1,
        )
        database.save_endpoint(
            run_id=run_id,
            scope_hash=snapshot.scope_hash,
            source_artifact_id=None,
            source_url="https://app.example.test/app.js",
            url="https://app.example.test/api/v1/orders?account_id=1&redirect_uri=https://app.example.test/",
            path="/api/v1/orders",
            method="GET",
            parameter_names=("account_id", "redirect_uri"),
            discovery_method="js_route",
            confidence="medium",
        )
        database.save_endpoint(
            run_id=run_id,
            scope_hash=snapshot.scope_hash,
            source_artifact_id=None,
            source_url="https://app.example.test/",
            url="https://app.example.test/api/v1/admin/export",
            path="/api/v1/admin/export",
            method="GET",
            parameter_names=(),
            discovery_method="crawl",
            confidence="high",
        )
        with database.transaction() as conn:
            conn.execute(
                """INSERT INTO requests(
                     request_id, run_id, scope_hash, method, url, normalized_url, hostname,
                     status_code, scope_decision, decision_reason, started_at, elapsed_ms,
                     response_bytes, response_hash, response_headers_json
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    "req-1",
                    run_id,
                    snapshot.scope_hash,
                    "GET",
                    "https://app.example.test/api/v1/profile",
                    "https://app.example.test/api/v1/profile",
                    "app.example.test",
                    200,
                    "allowed",
                    "in scope",
                    "2026-12-09T10:00:00+00:00",
                    25,
                    len(json_body),
                    content_hash,
                    json.dumps({"access-control-allow-origin": "*", "content-type": "application/json"}),
                ),
            )
            conn.execute(
                """INSERT INTO requests(
                     request_id, run_id, scope_hash, method, url, normalized_url, hostname,
                     status_code, scope_decision, decision_reason, started_at, elapsed_ms,
                     response_bytes, response_hash, response_headers_json
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    "req-2",
                    run_id,
                    snapshot.scope_hash,
                    "GET",
                    "https://app.example.test/api/v1/admin/export",
                    "https://app.example.test/api/v1/admin/export",
                    "app.example.test",
                    403,
                    "allowed",
                    "in scope",
                    "2026-12-09T10:00:02+00:00",
                    18,
                    64,
                    hashlib.sha256(b"forbidden").hexdigest(),
                    json.dumps({"content-type": "application/json"}),
                ),
            )

        builder = TargetIntelligenceBuilder(
            database,
            data_root=data_root,
            intelligence_root=tmp_path / "intel",
        )
        dossier = builder.build(run_id)
        assert dossier.endpoint_count >= 2
        assert any(flow.parameter_name == "account_id" for flow in dossier.identifier_flows)
        kinds = {item.kind for item in dossier.anomalies}
        assert "mixed_auth_status_prefix" in kinds
        assert "high_value_sink" in kinds
        assert "cors_wildcard_aca_origin" in kinds

        compact = dossier.to_prompt_context(max_chars=1100)
        serialized = json.dumps(compact, separators=(",", ":"))
        assert len(serialized) <= 1100
        assert "secret-do-not-expose" not in serialized

        saved = builder.save(dossier)
        loaded = builder.load(run_id)
        assert isinstance(loaded, TargetDossier)
        assert loaded.run_id == run_id
        assert saved.is_file()
    finally:
        database.close()


def test_recon_dossier_cli_and_lab_preset_and_specialist_role(tmp_path) -> None:
    program = load_program_config("config/programs/authorized-caido-lab.example.yaml")
    assert program.execution_policy.tools.custom_payload_validation is True
    assert "active_validation" in program.activity.permitted_classes

    app_cfg = load_app_config()
    with_specialist = app_cfg.model_copy(
        update={
            "models": app_cfg.models.model_copy(
                update={"chat": app_cfg.models.chat.model_copy(update={"specialist": "whiterabbitneo:8b"})}
            )
        }
    )
    assert with_specialist.models.chat.specialist == "whiterabbitneo:8b"

    database, _snapshot, run_id, _finding = _setup(tmp_path)
    db_path = tmp_path / "workflow.sqlite3"
    database.close()

    runner = CliRunner()
    result = runner.invoke(
        app,
        [
            "recon",
            "dossier",
            "--run-id",
            run_id,
            "--data-root",
            str(tmp_path / "recon_data"),
            "--database",
            str(db_path),
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    assert run_id in result.output
