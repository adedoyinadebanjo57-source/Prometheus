# SPDX-License-Identifier: AGPL-3.0-only
import sqlite3

import pytest

from prometheus.config import load_program_config
from prometheus.database import Database
from prometheus.scope import create_run_snapshot


def test_inventory_is_persistent_scoped_and_idempotent(tmp_path):
    from prometheus.engagement_ops.state import EngagementStore

    path = tmp_path / "engagement.sqlite3"
    snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
    with Database(path) as database:
        run = database.create_run(snapshot)
        for method, url in (
            ("GET", "https://app.example.test/api?q=one"),
            ("GET", "https://app.example.test/api?q=two"),
            ("POST", "https://app.example.test/api?q=one"),
        ):
            database.save_endpoint(
                run_id=run,
                scope_hash=snapshot.scope_hash,
                source_artifact_id=None,
                source_url=url,
                url=url,
                path="/api",
                method=method,
                parameter_names=("q",),
                discovery_method="fixture",
                confidence="observed",
            )
        store = EngagementStore(database, snapshot)
        first = store.refresh(run)
        second = store.refresh(run)
        assert len(first.endpoints) == len(second.endpoints) == 3
        assert len(first.assets) == 1
        assert first.state_hash == second.state_hash
        assert first.status == "created"
        assert all(item["parameters"] == ["q"] for item in first.endpoints)
        assert all("one" not in item["url"] and "two" not in item["url"] for item in first.endpoints)
        with database.transaction() as connection:
            assert connection.execute("PRAGMA foreign_key_check").fetchall() == []
    with Database(path) as database:
        restored = EngagementStore(database, snapshot).read(run)
        assert restored.state_hash == first.state_hash
        assert restored.endpoints == first.endpoints
        other = database.create_run(snapshot)
        assert not EngagementStore(database, snapshot).read(other).endpoints


def test_additive_migration_keeps_version_27_records(tmp_path):
    from prometheus.engagement_ops.state import EngagementStore

    path = tmp_path / "old.sqlite3"
    snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
    with Database(path) as database:
        run = database.create_run(snapshot)
    with sqlite3.connect(path) as connection:
        connection.execute("DROP TABLE ai_planning_cycles")
        connection.execute("DROP TABLE engagement_inventory")
        connection.execute("PRAGMA user_version=27")
    with Database(path) as database:
        assert EngagementStore(database, snapshot).read(run).status == "created"
        with database.transaction() as connection:
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 28
            assert connection.execute("PRAGMA foreign_key_check").fetchall() == []


def test_foreign_snapshot_cannot_read_or_normalize_state(tmp_path):
    from prometheus.engagement_ops.state import EngagementStore

    original = load_program_config("config/programs/example-program.yaml")
    snapshot = create_run_snapshot(original)
    changed = create_run_snapshot(original.model_copy(update={"program_name": "different"}))
    with Database(tmp_path / "fixture.sqlite3") as database:
        run = database.create_run(snapshot)
        with pytest.raises(ValueError, match="snapshot"):
            EngagementStore(database, changed).refresh(run)


@pytest.mark.parametrize("outcome", ["NO_BUG_FOUND", "INSUFFICIENT_EVIDENCE", "request_failed"])
def test_existing_analysis_outcomes_and_failures_are_unverified_observations(tmp_path, outcome):
    import json

    import httpx

    from prometheus.analysis import AnalysisEngine, AnalysisFailed
    from prometheus.config import load_app_config
    from prometheus.engagement_ops.state import EngagementStore
    from prometheus.ollama import OllamaClient
    from tests.test_analysis import _response_for_prompt, _source

    app = load_app_config()
    snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
    text = "fetch('/api/profile?user_id=7'); // private-analysis-marker"

    def handler(request):
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "fixture"})
        if outcome == "request_failed":
            return httpx.Response(503, json={"error": "private-analysis-error"})
        body = json.loads(request.content)
        payload = json.loads(_response_for_prompt(body["messages"][-1]["content"], candidate=False))
        payload["outcome"] = outcome
        return httpx.Response(200, json={"model": body["model"], "message": {"content": json.dumps(payload)}})

    with Database(tmp_path / "analysis.sqlite3") as database:
        run = database.create_run(snapshot)
        artifact, _ = database.save_artifact(
            run_id=run,
            scope_hash=snapshot.scope_hash,
            request_id=None,
            content_hash=_source(run, snapshot.scope_hash, text).content_hash,
            storage_path="fixture/app.raw",
            media_type="application/javascript",
            size_bytes=len(text),
            source_url="https://app.example.test/app.js",
            normalized_url="https://app.example.test/app.js",
            parent_artifact_id=None,
            discovery_method="fixture",
            depth=0,
        )
        with OllamaClient(app.ollama, _test_transport=httpx.MockTransport(handler)) as client:
            engine = AnalysisEngine(app, client, database=database)
            if outcome == "request_failed":
                with pytest.raises(AnalysisFailed):
                    engine.analyze_source(_source(run, snapshot.scope_hash, text, artifact), text.encode())
            else:
                engine.analyze_source(_source(run, snapshot.scope_hash, text, artifact), text.encode())
        view = EngagementStore(database, snapshot).refresh(run)
        projected = [o for o in view.observations if o["source"].startswith(("analysis_results:", "llm_calls:"))]
        assert projected and all(o["epistemic_state"] == "unverified" for o in projected)
        if outcome == "request_failed":
            assert any(o["status"] == "request_failed" for o in projected)
        else:
            assert any(o.get("outcome") == outcome for o in projected)
        assert not view.findings and not view.actions
        assert "private-analysis" not in json.dumps(projected)
        assert EngagementStore(database, snapshot).refresh(run).state_hash == view.state_hash
