# SPDX-License-Identifier: AGPL-3.0-only
"""Offline checks for the Phase 9/10 QA scripts."""

import importlib
import runpy
from pathlib import Path
from unittest.mock import Mock

import pytest

QA = Path(__file__).resolve().parents[1] / "tools" / "qa"


def test_importing_monitoring_launcher_has_no_side_effects(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("import attempted to write files or start the backend")

    monkeypatch.setattr(Path, "mkdir", forbidden)
    # Execute only the module body and prohibit the upstream loader.
    load = runpy.run_path
    monkeypatch.setattr(runpy, "run_path", forbidden)
    load(str(QA / "hexstrike_backend_loopback.py"), run_name="qa_import_check")


def test_windows_process_list_patch_removes_process_objects_and_commands():
    from tools.qa.hexstrike_backend_loopback import _compatibility_code

    source = (
        'def __init__(self, base_dir: str = "/tmp/hexstrike_envs"):\n'
        'def __init__(self, base_dir: str = "/tmp/hexstrike_files"):\n'
        'result = execute_command(f"which {tool}", use_cache=True)\n'
        '"active_processes": processes,\n'
    )
    patched = _compatibility_code(source)
    assert '"active_processes": processes,' not in patched
    assert '"active_processes": {str(pid): {"status":' in patched
    assert '"command"' not in patched and '"last_output"' not in patched
    assert "shutil.which(tool)" in patched
    with pytest.raises(SystemExit, match="Process-list compatibility anchor missing"):
        _compatibility_code(source.replace('"active_processes": processes,', '"other": processes,'))


@pytest.mark.parametrize(
    ("method", "path", "allowed"),
    [
        ("GET", "/health", True),
        ("GET", "/api/cache/stats", True),
        ("GET", "/api/telemetry", True),
        ("GET", "/api/error-handling/statistics", True),
        ("GET", "/api/processes/dashboard", True),
        ("GET", "/api/processes/list", True),
        ("POST", "/health", False),
        ("GET", "/unrelated", False),
        ("POST", "/api/telemetry", False),
        ("POST", "/api/processes/dashboard", False),
        ("POST", "/api/processes/list", False),
    ],
)
def test_monitoring_backend_limits_routes(method, path, allowed, monkeypatch):
    monkeypatch.syspath_prepend(str(QA))
    from monitoring_checks import monitoring_only

    app = Mock(return_value=[b"fixture"])
    respond = Mock()
    env = {"REQUEST_METHOD": method, "PATH_INFO": path, "HTTP_HOST": "127.0.0.1:8888", "QUERY_STRING": ""}
    monitoring_only(app)(env, respond)
    assert app.called == allowed
    if not allowed:
        assert respond.call_args.args[0].startswith("403")


def test_monitoring_report_requires_a_valid_result(monkeypatch):
    monkeypatch.syspath_prepend(str(QA))
    checks = importlib.import_module("monitoring_checks")
    valid = {"is_error": False, "result": {"result": {"status": "healthy"}}}
    assert checks.valid_result("server_health", valid)
    assert not checks.valid_result("server_health", dict(valid, truncated=True))
    assert not checks.valid_result("server_health", {"result": {"result": {"error": "unavailable"}}})
    assert not checks.valid_result("get_cache_stats", valid)
    assert not checks.valid_result("get_cache_stats", {"result": {"hits": False, "misses": 0}})
    assert checks.valid_result("get_telemetry", {"result": {"commands_executed": 0}})
    assert checks.valid_result("display_system_metrics", {"result": {"success": True, "metrics": {"cpu_percent": 1}}})
    assert checks.valid_result("error_handling_statistics", {"result": {"success": True, "statistics": {}}})
    assert checks.valid_result("get_live_dashboard", {"result": {"total_processes": 0, "processes": []}})
    assert not checks.valid_result("get_live_dashboard", {"result": {"total_processes": -1, "processes": []}})
    assert checks.valid_result("get_process_dashboard", {"result": {"total_processes": 0, "processes": []}})
    assert not checks.valid_result("get_process_dashboard", {"result": {"total_processes": -1, "processes": []}})
    assert checks.valid_result("list_active_processes", {"result": {"total_count": 0, "processes": []}})
    assert not checks.valid_result("list_active_processes", {"result": {"total_count": -1, "processes": []}})
    assert not checks.valid_result("error_handling_statistics", {"result": {"error": "unavailable"}})


@pytest.mark.parametrize("state", ["active", "paused", "stopped"])
def test_fixture_teardown_retires_only_its_run(tmp_path, monkeypatch, state):
    from prometheus.config import load_program_config
    from prometheus.database import Database
    from prometheus.scope import create_run_snapshot

    monkeypatch.syspath_prepend(str(QA))
    from fixture_cleanup import stop_qa_run

    db = Database(tmp_path / "qa.db")
    snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
    try:
        run, other = (db.create_run(snapshot) for _ in range(2))
        for identifier in (run, other):
            db.activate_assessment(
                identifier,
                snapshot,
                operator_identity_label="fixture",
                confirmed_scope_hash=snapshot.scope_hash,
                confirmed_policy_hash=snapshot.policy_hash,
            )
        if state != "active":
            db.transition_assessment(
                run,
                snapshot,
                transition={"paused": "pause", "stopped": "stop"}[state],
                operator_identity_label="fixture",
                rationale="fixture",
            )
        stop_qa_run(db, run, snapshot)
        with db.transaction() as conn:
            assert dict(conn.execute("SELECT run_id, status FROM runs")) == {run: "stopped", other: "active"}
            assert (
                conn.execute(
                    "SELECT count(*) FROM assessment_events WHERE run_id=? AND event_type='stopped'", (run,)
                ).fetchone()[0]
                == 1
            )
    finally:
        db.close()


def test_owned_loopback_end_to_end_fixture(tmp_path, monkeypatch):
    import json

    from prometheus.autonomous import AutonomousRunner
    from prometheus.config import ProgramConfig
    from prometheus.database import Database
    from prometheus.scope import ScopeViolation, create_run_snapshot
    from prometheus.storage import ArtifactStore

    original_read = ArtifactStore.read

    def read_isolated(store, relative_path):
        assert store.root.is_relative_to(tmp_path.resolve()), "fixture accessed real evidence root"
        return original_read(store, relative_path)

    monkeypatch.setattr(ArtifactStore, "read", read_isolated)

    monkeypatch.syspath_prepend(str(QA))
    owned = importlib.import_module("owned_app_e2e")

    summary = owned.run_fixture(
        database_path=tmp_path / "owned-e2e.sqlite3",
        data_root=tmp_path / "recon_data",
        report_root=tmp_path / "reports",
    )

    assert summary.run_status == "active"
    assert summary.artifacts_saved >= 2
    assert summary.attempted == 1
    assert summary.blocked == 0
    assert summary.report_ready is False
    assert summary.report_draft_status == "draft"
    with Database(tmp_path / "owned-e2e.sqlite3") as database:
        with database.transaction() as connection:
            run = connection.execute("SELECT run_id, snapshot_json FROM runs").fetchone()
            steps = connection.execute(
                "SELECT status, request_id, evidence_ids_json FROM planner_steps WHERE run_id=?",
                (run["run_id"],),
            ).fetchall()
        snapshot = create_run_snapshot(ProgramConfig.model_validate(json.loads(run["snapshot_json"])["program"]))
        assert len(steps) == 1 and steps[0]["status"] == "completed"
        assert steps[0]["request_id"]
        assert len(json.loads(steps[0]["evidence_ids_json"])) == 2
        with pytest.raises(ScopeViolation):
            snapshot.check_url("http://outside.example.test/")
        database.transition_assessment(
            run["run_id"],
            snapshot,
            transition="pause",
            operator_identity_label="fixture",
            rationale="acceptance pause",
        )
        with pytest.raises(ValueError, match="active"):
            AutonomousRunner(database, snapshot, data_root=tmp_path / "recon_data").run(run["run_id"])
        database.transition_assessment(
            run["run_id"],
            snapshot,
            transition="resume",
            operator_identity_label="fixture",
            rationale="acceptance resume",
        )
        assert AutonomousRunner(database, snapshot, data_root=tmp_path / "recon_data").run(run["run_id"]).attempted == 0
        database.transition_assessment(
            run["run_id"],
            snapshot,
            transition="stop",
            operator_identity_label="fixture",
            rationale="acceptance stop",
        )
