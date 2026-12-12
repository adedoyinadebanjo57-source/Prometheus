# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from prometheus.config import load_program_config
from prometheus.database import Database
from prometheus.policy import PolicyEngine
from prometheus.scope import create_run_snapshot


def test_existing_database_is_copied_to_prometheus_name_without_losing_runs(tmp_path) -> None:
    former = tmp_path / "recon_agent.sqlite3"
    current = tmp_path / "prometheus.sqlite3"
    snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
    with Database(former) as database:
        run_id = database.create_run(snapshot)
    with Database(current) as database:
        with database.transaction() as connection:
            row = connection.execute("SELECT run_id FROM runs WHERE run_id=?", (run_id,)).fetchone()
            assert row is not None
    assert former.is_file()
    assert current.is_file()


def test_read_only_results_sees_pre_rename_runs_on_first_launch(tmp_path, monkeypatch) -> None:
    from typer.testing import CliRunner

    from prometheus.cli import app

    monkeypatch.chdir(tmp_path)
    former = tmp_path / "state" / "recon_agent.sqlite3"
    snapshot = create_run_snapshot(
        load_program_config(Path(__file__).resolve().parents[1] / "config/programs/example-program.yaml")
    )
    with Database(former) as database:
        database.create_run(snapshot)
    result = CliRunner().invoke(app, ["results"])
    assert result.exit_code == 0, result.output
    assert (tmp_path / "state" / "prometheus.sqlite3").is_file()


def test_database_initializes_through_policy_decision_tables_and_foreign_keys(tmp_path) -> None:
    database = Database(tmp_path / "state.sqlite3")
    try:
        with database.transaction() as connection:
            table_names = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
            assert {
                "programs",
                "runs",
                "policy_decisions",
                "assessment_events",
                "requests",
                "artifacts",
                "approvals",
                "findings",
                "evidence",
                "artifact_provenance",
                "artifact_variants",
                "endpoints",
                "crawl_events",
                "provider_queries",
                "provider_results",
                "llm_calls",
                "analysis_results",
                "http_cache",
                "workflow_actions",
                "workflow_events",
                "reports",
                "knowledge_sources",
                "knowledge_source_actions",
                "knowledge_ingestion_events",
                "knowledge_indices",
                "knowledge_chunks",
                "knowledge_translations",
                "translation_reviews",
                "translation_quality_runs",
                "knowledge_state",
                "knowledge_evaluations",
                "caido_imports",
                "caido_entries",
                "mcp_tool_executions",
                "mcp_tool_discoveries",
                "request_rate_limits",
            } <= table_names
            assert connection.execute("PRAGMA foreign_keys").fetchone()[0] == 1
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 28
            discovery_columns = {row[1] for row in connection.execute("PRAGMA table_info(mcp_tool_discoveries)")}
            assert "output_schema_json" in discovery_columns
            knowledge_source_columns = {row[1] for row in connection.execute("PRAGMA table_info(knowledge_sources)")}
            assert "subtopics_json" in knowledge_source_columns
            knowledge_chunk_columns = {row[1] for row in connection.execute("PRAGMA table_info(knowledge_chunks)")}
            assert {
                "original_excerpt",
                "language",
                "original_chunk_id",
                "translation_status",
                "translation_provider",
                "translation_model",
                "translation_target_language",
                "translation_glossary_resource",
            } <= knowledge_chunk_columns
            analysis_columns = {row[1] for row in connection.execute("PRAGMA table_info(analysis_results)")}
            assert {"skill_id", "skill_version", "skill_hash"} <= analysis_columns
            connection.execute(
                "INSERT INTO programs(program_id, scope_hash, profile_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                ("test", "a" * 64, "{}", "2026-11-13T00:00:00Z", "2026-11-13T00:00:00Z"),
            )
            connection.execute(
                "INSERT INTO runs(run_id, program_id, scope_hash, snapshot_json, started_at, status) VALUES (?, ?, ?, ?, ?, ?)",
                ("run-1", "test", "a" * 64, "{}", "2026-11-13T00:00:00Z", "created"),
            )
    finally:
        database.close()


def test_schema_18_migration_adds_redacted_mcp_input_preview(tmp_path) -> None:
    path = tmp_path / "schema-18.sqlite3"
    database = Database(path)
    database.close()
    with sqlite3.connect(path) as connection:
        connection.execute("ALTER TABLE mcp_tool_executions DROP COLUMN input_preview_json")
        connection.execute("PRAGMA user_version=18")
    migrated = Database(path)
    try:
        with migrated.transaction() as connection:
            columns = {row[1] for row in connection.execute("PRAGMA table_info(mcp_tool_executions)")}
            version = connection.execute("PRAGMA user_version").fetchone()[0]
        assert "input_preview_json" in columns
        assert version == 28
    finally:
        migrated.close()


def test_schema_19_migration_creates_mcp_discovery_inventory(tmp_path) -> None:
    path = tmp_path / "schema-19.sqlite3"
    database = Database(path)
    database.close()
    with sqlite3.connect(path) as connection:
        connection.execute("DROP TABLE mcp_tool_discoveries")
        connection.execute("PRAGMA user_version=19")
    migrated = Database(path)
    try:
        with migrated.transaction() as connection:
            table = connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='mcp_tool_discoveries'"
            ).fetchone()
            version = connection.execute("PRAGMA user_version").fetchone()[0]
        assert table is not None
        assert version == 28
    finally:
        migrated.close()


def test_schema_22_migration_adds_mcp_discovery_output_schema(tmp_path) -> None:
    path = tmp_path / "schema-22.sqlite3"
    database = Database(path)
    database.close()
    with sqlite3.connect(path) as connection:
        columns = {row[1] for row in connection.execute("PRAGMA table_info(mcp_tool_discoveries)")}
        if "output_schema_json" in columns:
            connection.execute("ALTER TABLE mcp_tool_discoveries DROP COLUMN output_schema_json")
        connection.execute("PRAGMA user_version=22")
    migrated = Database(path)
    try:
        with migrated.transaction() as connection:
            columns = {row[1] for row in connection.execute("PRAGMA table_info(mcp_tool_discoveries)")}
            version = connection.execute("PRAGMA user_version").fetchone()[0]
        assert "output_schema_json" in columns
        assert version == 28
    finally:
        migrated.close()


def test_schema_24_migration_adds_passage_taxonomy_columns(tmp_path) -> None:
    path = tmp_path / "schema-24.sqlite3"
    database = Database(path)
    database.close()
    with sqlite3.connect(path) as connection:
        for column in ("domain", "subtopics_json", "content_kind", "classification_status"):
            connection.execute(f"ALTER TABLE knowledge_chunks DROP COLUMN {column}")
        connection.execute(
            """INSERT INTO knowledge_indices(
                 index_id, index_version, manifest_hash, embedding_model, vector_store,
                 collection_name, dimensions, chunk_count, status, created_at
               ) VALUES ('old', 'old-version', ?, 'bge-m3:latest', 'qdrant_local',
                         'old-collection', 2, 1, 'active', '2026-01-01T00:00:00Z')""",
            ("a" * 64,),
        )
        connection.execute(
            "INSERT INTO knowledge_state(state_key, state_value, updated_at) "
            "VALUES ('active_index_id', 'old', '2026-01-01T00:00:00Z')"
        )
        connection.execute("PRAGMA user_version=24")
    migrated = Database(path)
    try:
        with migrated.transaction() as connection:
            columns = {row[1] for row in connection.execute("PRAGMA table_info(knowledge_chunks)")}
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            active = connection.execute(
                "SELECT state_value FROM knowledge_state WHERE state_key='active_index_id'"
            ).fetchone()
        assert {"domain", "subtopics_json", "content_kind", "classification_status"} <= columns
        assert version == 28
        assert active is None
    finally:
        migrated.close()


def test_database_transaction_rolls_back_on_error(tmp_path) -> None:
    database = Database(tmp_path / "state.sqlite3")
    try:
        with pytest.raises(RuntimeError):
            with database.transaction() as connection:
                connection.execute(
                    "INSERT INTO programs(program_id, scope_hash, profile_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                    ("test", "b" * 64, "{}", "2026-11-13T00:00:00Z", "2026-11-13T00:00:00Z"),
                )
                raise RuntimeError("force rollback")
        with database.transaction() as connection:
            assert connection.execute("SELECT COUNT(*) FROM programs").fetchone()[0] == 0
    finally:
        database.close()


def test_policy_decisions_are_persisted_only_for_the_frozen_run_policy(tmp_path) -> None:
    database = Database(tmp_path / "policy.sqlite3")
    snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
    run_id = database.create_run(snapshot)
    allowed = PolicyEngine(snapshot).evaluate(
        tool_name="passive_recon",
        action_class="passive_collection",
        parameters={"depth": 1},
    )
    denied = PolicyEngine(snapshot).evaluate(
        tool_name="caido_mcp/caido_replay",
        action_class="active_validation",
        target_url="https://app.example.test/",
        method="GET",
        request_budget_cost=1,
    )
    try:
        database.record_policy_decision(run_id, snapshot.scope_hash, allowed)
        database.record_policy_decision(run_id, snapshot.scope_hash, denied)
        with database.transaction() as connection:
            rows = connection.execute(
                "SELECT allowed, policy_hash, proposal_hash FROM policy_decisions "
                "WHERE run_id=? ORDER BY created_at, allowed",
                (run_id,),
            ).fetchall()
        assert {row["allowed"] for row in rows} == {0, 1}
        assert all(row["policy_hash"] == snapshot.policy_hash for row in rows)

        changed_policy = snapshot.program.execution_policy.model_copy(update={"pause_on_policy_mismatch": False})
        changed_snapshot = create_run_snapshot(snapshot.program.model_copy(update={"execution_policy": changed_policy}))
        mismatched = PolicyEngine(changed_snapshot).evaluate(
            tool_name="passive_recon",
            action_class="passive_collection",
        )
        with pytest.raises(ValueError, match="run-frozen policy"):
            database.record_policy_decision(run_id, snapshot.scope_hash, mismatched)
        with pytest.raises(ValueError, match="existing run and scope"):
            database.record_policy_decision(run_id, "0" * 64, allowed)
    finally:
        database.close()


def test_assessment_activation_requires_exact_scope_and_policy_confirmation(tmp_path) -> None:
    database = Database(tmp_path / "assessment.sqlite3")
    snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
    run_id = database.create_run(snapshot)
    try:
        with pytest.raises(ValueError, match="exact scope and policy hashes"):
            database.activate_assessment(
                run_id,
                snapshot,
                operator_identity_label="synthetic-operator",
                confirmed_scope_hash=snapshot.scope_hash,
                confirmed_policy_hash="0" * 64,
            )
        with database.transaction() as connection:
            assert (
                connection.execute("SELECT status FROM runs WHERE run_id=?", (run_id,)).fetchone()["status"]
                == "created"
            )
            assert (
                connection.execute("SELECT COUNT(*) FROM assessment_events WHERE run_id=?", (run_id,)).fetchone()[0]
                == 0
            )

        database.activate_assessment(
            run_id,
            snapshot,
            operator_identity_label="synthetic-operator",
            confirmed_scope_hash=snapshot.scope_hash,
            confirmed_policy_hash=snapshot.policy_hash,
        )
        database.transition_assessment(
            run_id,
            snapshot,
            transition="pause",
            operator_identity_label="synthetic-operator",
            rationale="Fixture pause.",
        )
        database.transition_assessment(
            run_id,
            snapshot,
            transition="resume",
            operator_identity_label="synthetic-operator",
            rationale="Fixture resume.",
        )
        database.transition_assessment(
            run_id,
            snapshot,
            transition="stop",
            operator_identity_label="synthetic-operator",
            rationale="Fixture complete.",
        )
        with database.transaction() as connection:
            assert (
                connection.execute("SELECT status FROM runs WHERE run_id=?", (run_id,)).fetchone()["status"]
                == "stopped"
            )
            events = [
                row[0]
                for row in connection.execute(
                    "SELECT event_type FROM assessment_events WHERE run_id=? ORDER BY created_at",
                    (run_id,),
                )
            ]
        assert events == ["activated", "paused", "resumed", "stopped"]
        with pytest.raises(ValueError, match="cannot resume"):
            database.transition_assessment(
                run_id,
                snapshot,
                transition="resume",
                operator_identity_label="synthetic-operator",
                rationale="No restart after stop.",
            )
    finally:
        database.close()


def test_database_rejects_orphaned_records(tmp_path) -> None:
    database = Database(tmp_path / "state.sqlite3")
    try:
        with pytest.raises(sqlite3.IntegrityError):
            with database.transaction() as connection:
                connection.execute(
                    "INSERT INTO runs(run_id, program_id, scope_hash, snapshot_json, started_at, status) VALUES (?, ?, ?, ?, ?, ?)",
                    ("orphan", "missing", "c" * 64, "{}", "2026-11-13T00:00:00Z", "created"),
                )
    finally:
        database.close()


def test_database_rejects_records_with_a_different_scope_hash(tmp_path) -> None:
    database = Database(tmp_path / "state.sqlite3")
    try:
        with database.transaction() as connection:
            connection.execute(
                "INSERT INTO programs(program_id, scope_hash, profile_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
                ("test", "a" * 64, "{}", "now", "now"),
            )
            connection.execute(
                "INSERT INTO runs(run_id, program_id, scope_hash, snapshot_json, started_at, status) VALUES (?, ?, ?, ?, ?, ?)",
                ("run-1", "test", "a" * 64, "{}", "now", "created"),
            )
            with pytest.raises(sqlite3.IntegrityError):
                connection.execute(
                    """INSERT INTO requests(
                         request_id, run_id, scope_hash, method, url, normalized_url, hostname,
                         scope_decision, started_at
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        "request-1",
                        "run-1",
                        "b" * 64,
                        "GET",
                        "https://app.example.test/",
                        "https://app.example.test/",
                        "app.example.test",
                        "allowed",
                        "now",
                    ),
                )
    finally:
        database.close()


def test_create_run_persists_the_scope_hash_and_snapshot(tmp_path) -> None:
    program = load_program_config("config/programs/example-program.yaml")
    snapshot = create_run_snapshot(program)
    database = Database(tmp_path / "state.sqlite3")
    try:
        run_id = database.create_run(snapshot)
        with database.transaction() as connection:
            run = connection.execute(
                "SELECT program_id, scope_hash, snapshot_json, status FROM runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
        assert run["program_id"] == program.program_id
        assert run["scope_hash"] == snapshot.scope_hash
        assert run["status"] == "created"
        assert snapshot.scope_hash in run["snapshot_json"]
    finally:
        database.close()


def test_v5_database_migration_adds_skill_evidence_and_workflow_schema(tmp_path) -> None:
    path = tmp_path / "legacy-v5.sqlite3"
    legacy = sqlite3.connect(path)
    legacy.executescript(
        """CREATE TABLE analysis_results (
               analysis_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, scope_hash TEXT NOT NULL,
               source_artifact_id TEXT, model_role TEXT, model_name TEXT,
               prompt_version TEXT NOT NULL, prompt_hash TEXT,
               status TEXT NOT NULL, result_json TEXT, source_chunk_ids_json TEXT NOT NULL,
               indicator_signals_json TEXT NOT NULL, created_at TEXT NOT NULL
           );
           CREATE TABLE findings (
               finding_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, scope_hash TEXT NOT NULL,
               status TEXT NOT NULL, title TEXT NOT NULL, record_json TEXT NOT NULL,
               created_at TEXT NOT NULL, updated_at TEXT NOT NULL
           );
           CREATE TABLE evidence (
               evidence_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, scope_hash TEXT NOT NULL,
               request_id TEXT, artifact_id TEXT,
               epistemic_state TEXT NOT NULL, source_reference TEXT, record_json TEXT NOT NULL,
               created_at TEXT NOT NULL
           );
           PRAGMA user_version=5;"""
    )
    legacy.execute(
        """INSERT INTO analysis_results(
             analysis_id, run_id, scope_hash, prompt_version, status,
             source_chunk_ids_json, indicator_signals_json, created_at
           ) VALUES ('old-analysis', 'old-run', ?, 'phase3', 'candidate', '[]', '[]', 'now')""",
        ("a" * 64,),
    )
    legacy.commit()
    legacy.close()

    database = Database(path)
    try:
        with database.transaction() as connection:
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 28
            result = connection.execute(
                "SELECT status, skill_id, skill_hash FROM analysis_results WHERE analysis_id='old-analysis'"
            ).fetchone()
            evidence_columns = {row[1] for row in connection.execute("PRAGMA table_info(evidence)")}
            finding_columns = {row[1] for row in connection.execute("PRAGMA table_info(findings)")}
        assert result["status"] == "candidate"
        assert result["skill_id"] is None and result["skill_hash"] is None
        assert {"kind", "artifact_hash", "start_byte", "end_byte", "start_line", "end_line"} <= evidence_columns
        assert "excerpt" in evidence_columns
        assert {"source_analysis_id", "skill_id", "skill_version", "skill_hash"} <= finding_columns
    finally:
        database.close()


def test_v6_database_migration_adds_phase_five_approval_fields(tmp_path) -> None:
    path = tmp_path / "legacy-v6.sqlite3"
    legacy = sqlite3.connect(path)
    legacy.executescript(
        """CREATE TABLE requests (
               request_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, scope_hash TEXT NOT NULL,
               method TEXT NOT NULL, url TEXT NOT NULL, normalized_url TEXT NOT NULL,
               hostname TEXT NOT NULL, scope_decision TEXT NOT NULL, started_at TEXT NOT NULL
           );
           CREATE TABLE approvals (
               approval_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, action_hash TEXT NOT NULL,
               scope_hash TEXT NOT NULL, preview_json TEXT NOT NULL, created_at TEXT NOT NULL,
               expires_at TEXT NOT NULL, consumed_at TEXT
           );
           CREATE TABLE evidence (
               evidence_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, scope_hash TEXT NOT NULL,
               epistemic_state TEXT NOT NULL, source_reference TEXT,
               record_json TEXT NOT NULL, created_at TEXT NOT NULL
           );
           PRAGMA user_version=6;"""
    )
    legacy.commit()
    legacy.close()

    database = Database(path)
    try:
        with database.transaction() as connection:
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 28
            request_columns = {row[1] for row in connection.execute("PRAGMA table_info(requests)")}
            approval_columns = {row[1] for row in connection.execute("PRAGMA table_info(approvals)")}
            evidence_columns = {row[1] for row in connection.execute("PRAGMA table_info(evidence)")}
            action_tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert "approval_id" in request_columns
        assert "action_id" in approval_columns
        assert "excerpt" in evidence_columns
        assert {"workflow_actions", "workflow_events"} <= action_tables
    finally:
        database.close()


def test_v7_database_migration_adds_report_records(tmp_path) -> None:
    path = tmp_path / "legacy-v7.sqlite3"
    first = Database(path)
    with first.transaction() as connection:
        connection.execute("DROP TABLE reports")
        connection.execute("PRAGMA user_version=7")
    first.close()

    database = Database(path)
    try:
        with database.transaction() as connection:
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 28
            columns = {row[1] for row in connection.execute("PRAGMA table_info(reports)")}
        assert {
            "report_id",
            "finding_id",
            "run_id",
            "scope_hash",
            "status",
            "content_hash",
            "report_json",
            "readiness_json",
            "signoff_json",
            "output_directory",
            "exported_at",
        } <= columns
    finally:
        database.close()


def test_v8_database_migration_adds_knowledge_library_records(tmp_path) -> None:
    path = tmp_path / "legacy-v8.sqlite3"
    first = Database(path)
    with first.transaction() as connection:
        for table in (
            "knowledge_evaluations",
            "knowledge_state",
            "knowledge_chunks",
            "knowledge_indices",
            "knowledge_sources",
        ):
            connection.execute(f"DROP TABLE {table}")
        connection.execute("PRAGMA user_version=8")
    first.close()

    database = Database(path)
    try:
        with database.transaction() as connection:
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 28
            tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            assert {
                "knowledge_sources",
                "knowledge_indices",
                "knowledge_chunks",
                "knowledge_state",
                "knowledge_evaluations",
                "knowledge_ingestion_events",
            } <= tables
    finally:
        database.close()


def test_v9_database_migration_adds_subtopics_and_ingestion_events(tmp_path) -> None:
    path = tmp_path / "legacy-v9.sqlite3"
    first = Database(path)
    with first.transaction() as connection:
        connection.execute("ALTER TABLE knowledge_sources DROP COLUMN subtopics_json")
        connection.execute("DROP TABLE knowledge_ingestion_events")
        connection.execute("PRAGMA user_version=9")
    first.close()

    database = Database(path)
    try:
        with database.transaction() as connection:
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 28
            columns = {row[1] for row in connection.execute("PRAGMA table_info(knowledge_sources)")}
            tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert "subtopics_json" in columns
        assert "knowledge_ingestion_events" in tables
    finally:
        database.close()


def test_v11_database_migration_adds_caido_import_tables(tmp_path) -> None:
    path = tmp_path / "legacy-v11.sqlite3"
    first = Database(path)
    with first.transaction() as connection:
        connection.execute("DROP TABLE caido_entries")
        connection.execute("DROP TABLE caido_imports")
        connection.execute("PRAGMA user_version=11")
    first.close()

    database = Database(path)
    try:
        with database.transaction() as connection:
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 28
            tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert {"caido_imports", "caido_entries"} <= tables
    finally:
        database.close()
