# SPDX-License-Identifier: AGPL-3.0-only
"""Runtime regressions using temporary ledgers and deterministic local transports."""

import asyncio
import json

import httpx
import pytest

from prometheus.config import load_app_config
from prometheus.engagement_ops.loop import EngagementLoop
from prometheus.engagement_ops.state import EngagementStore
from prometheus.ollama import OllamaClient, OllamaError
from tests.test_engagement_loop import LocalPlanner
from tests.test_workflow import _install_mock_client, _setup


def test_invalid_model_output_is_not_copied_into_diagnostic_reason(tmp_path, monkeypatch):
    db, snapshot, run, _ = _setup(tmp_path, individual_action_approval=False)
    _install_mock_client(monkeypatch, lambda _: pytest.fail("schema failure dispatched HTTP"))
    try:
        model = LocalPlanner(lambda p: {**p, "unexpected": "PRIVATE_MODEL_RESPONSE_7c21"})
        result = asyncio.run(EngagementLoop(db, snapshot, model, load_app_config()).run(run))
        view = EngagementStore(db, snapshot).read(run)
        assert result.failed and result.tool_calls == 0
        assert "PRIVATE_MODEL_RESPONSE_7c21" not in result.stop_reason
        assert "PRIVATE_MODEL_RESPONSE_7c21" not in view.cycles[-1]["reason"]
        assert json.loads(view.cycles[-1]["response_metadata_json"])["response_hash"]
    finally:
        db.close()


@pytest.mark.parametrize("exception", [TimeoutError, RuntimeError])
def test_gateway_failure_keeps_exact_execution_link_and_prevents_replay(tmp_path, exception):
    from prometheus.mcp_tools.gateway import MCPToolPolicy, tool_schema_fingerprint
    from tests.test_mcp_gateway import SERVER_VERSION, FakeConnection, FakeConnector, _active_run, _gateway, _server

    name, tool = "hexstrike_mcp", "server_health"
    schema = {"type": "object", "properties": {}, "additionalProperties": False}
    pin = tool_schema_fingerprint(name, SERVER_VERSION, tool, schema, None, {})
    rule = MCPToolPolicy(enabled=True, expected_schema_hash=pin)
    server = _server().model_copy(update={"name": name, "tools": {tool: rule}})
    connection = FakeConnection(pages=[{"tools": [{"name": tool, "input_schema": schema, "annotations": {}}]}])

    async def fail(name, arguments):
        connection.calls.append((name, arguments))
        raise exception("private-tool-output-9271")

    connection.call_tool = fail
    db, snapshot, run = _active_run(tmp_path, allowed_tools=(f"{name}/{tool}",))
    gateway = _gateway(db, snapshot, run, FakeConnector(connection), server)

    async def execute():
        await gateway.connect_all()
        try:
            result = await EngagementLoop(db, snapshot, LocalPlanner(), load_app_config(), gateway=gateway).run(run)
            assert result.failed and result.tool_calls == 1
            with db.transaction() as c:
                execution = c.execute("SELECT * FROM mcp_tool_executions").fetchone()
            view = EngagementStore(db, snapshot).read(run)
            assert execution["status"] == ("timed_out" if exception is TimeoutError else "failed")
            assert view.cycles[-1]["mcp_execution_id"] == execution["execution_id"]
            assert "private-tool-output-9271" not in execution["error_summary"]
            again = await EngagementLoop(db, snapshot, LocalPlanner(), load_app_config(), gateway=gateway).run(run)
            assert not again.failed and len(connection.calls) == 1
        finally:
            await gateway.close()

    try:
        asyncio.run(execute())
    finally:
        db.close()


def test_acceptance_refuses_to_overwrite_historical_output_before_starting_server(tmp_path, monkeypatch):
    from pathlib import Path

    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "tools" / "qa"))
    import engagement_e2e

    output = tmp_path / "historical.json"
    output.write_text('{"historical": true}', encoding="utf-8")
    monkeypatch.setattr(
        engagement_e2e, "ThreadingHTTPServer", lambda *_: pytest.fail("historical output was not checked")
    )
    with pytest.raises(FileExistsError):
        engagement_e2e.run_fixture(output)
    assert output.read_text(encoding="utf-8") == '{"historical": true}'


def test_model_cleanup_failure_is_a_persistent_operator_gap(tmp_path, monkeypatch):
    from tests.test_model_lifecycle import ModelServer

    db, snapshot, run, _ = _setup(tmp_path, individual_action_approval=False)
    _install_mock_client(monkeypatch, lambda _: pytest.fail("review proposal dispatched HTTP"))
    server = ModelServer()
    server.fail_unload = True
    original = server.__call__

    def respond(request):
        response = original(request)
        if request.url.path == "/api/chat":
            return httpx.Response(
                200,
                json={
                    "model": "qwen3.5:4b",
                    "message": {
                        "content": json.dumps(
                            {
                                "decision": "review",
                                "expected_information_gain": "No supported step justified",
                                "uncertainty": "Evidence needs review",
                                "rationale": "Operator review requested",
                            }
                        )
                    },
                },
            )
        return response

    try:
        with OllamaClient(load_app_config().ollama, _test_transport=httpx.MockTransport(respond)) as model:
            with pytest.raises(OllamaError):
                asyncio.run(EngagementLoop(db, snapshot, model, load_app_config()).run(run))
            assert model.lifecycle_metrics["cleanup_failures"] == 1
        assert any(g["source"] == "model_cleanup" for g in EngagementStore(db, snapshot).read(run).gaps)
    finally:
        db.close()


def test_local_stage_events_link_execution_without_response_content(tmp_path, monkeypatch):
    db, snapshot, run, _ = _setup(tmp_path, individual_action_approval=False)
    _install_mock_client(
        monkeypatch,
        lambda _: httpx.Response(200, headers={"content-type": "text/plain"}, text="PRIVATE_RESPONSE_BODY_d35e"),
    )
    events = []
    try:
        result = asyncio.run(
            EngagementLoop(
                db, snapshot, LocalPlanner(), load_app_config(), data_root=tmp_path / "evidence", on_event=events.append
            ).run(run)
        )
        assert not result.failed and result.tool_calls == 1
        assert {e["stage"] for e in events} >= {
            "observe",
            "analyse",
            "propose",
            "validate",
            "execute",
            "record",
            "replan",
        }
        assert all(e["run_id"] == run and e["cycle_id"] for e in events)
        recorded = next(e for e in events if e["stage"] == "record" and e["capability"])
        assert recorded["duration_ms"] >= 0 and recorded["evidence_ids"]
        assert "PRIVATE_RESPONSE_BODY_d35e" not in json.dumps(events)
        view = EngagementStore(db, snapshot).read(run)
        persisted = [e for cycle in view.cycles for e in json.loads(cycle["response_metadata_json"])["events"]]
        assert persisted == events
        from io import StringIO

        from rich.console import Console

        from prometheus.engagement_ops.cli import render_state

        output = StringIO()
        render_state(Console(file=output, width=120), view)
        assert "Findings awaiting operator review: 1" in output.getvalue()
    finally:
        db.close()


def test_available_choice_can_be_deferred_for_operator_review(tmp_path, monkeypatch):
    db, snapshot, run, _ = _setup(tmp_path, individual_action_approval=False)
    _install_mock_client(monkeypatch, lambda _: pytest.fail("review decision dispatched HTTP"))
    model = LocalPlanner(
        lambda _: dict(
            decision="review",
            expected_information_gain="Clarify side effects first",
            uncertainty="Required context is missing",
            rationale="Potential state change requires operator review",
        )
    )
    try:
        result = asyncio.run(EngagementLoop(db, snapshot, model, load_app_config()).run(run))
        assert model.contexts[0]["available_choices"]
        assert not result.failed and result.tool_calls == 0 and result.iterations == 1
        view = EngagementStore(db, snapshot).read(run)
        assert view.cycles[-1]["status"] == "needs_review" and not view.actions
        assert json.loads(view.cycles[-1]["proposal_json"])["decision"] == "review"
    finally:
        db.close()


def test_response_schema_binds_choices_and_preserves_audited_contract(tmp_path):
    import jsonschema

    from prometheus.engagement_ops.journal import PlanningJournal
    from prometheus.engagement_ops.planner import SYSTEM_PROMPT, choices_for, proposal_response_schema
    from prometheus.engagement_ops.state import digest

    db, snapshot, run, _ = _setup(tmp_path, individual_action_approval=False)
    try:
        view = EngagementStore(db, snapshot).refresh(run)
        choices, _ = choices_for(view, snapshot)
        choice = choices[0]
        schema = proposal_response_schema(choices)
        jsonschema.Draft202012Validator.check_schema(schema)
        valid = dict(
            decision="execute",
            choice=choice.number,
            capability=choice.capability,
            hypothesis=choice.hypothesis,
            observation_refs=list(choice.observation_refs),
            arguments=choice.arguments,
            expected_information_gain="Capture the response",
            uncertainty="Impact is unverified",
            rationale="Observe input",
        )
        jsonschema.validate(valid, schema)
        invalids = [
            dict(valid, capability="unregistered/shell"),
            dict(valid, observation_refs=[]),
            dict(valid, decision="review"),
            dict(valid, arguments={"target_url": "https://outside.example.test/"}),
        ]
        for invalid in invalids:
            with pytest.raises(jsonschema.ValidationError):
                jsonschema.validate(invalid, schema)
        for decision in ("stop", "review"):
            no_action = dict(
                valid,
                decision=decision,
                choice=None,
                capability=None,
                hypothesis=None,
                observation_refs=[],
                arguments={},
            )
            jsonschema.validate(no_action, schema)
            jsonschema.validate(no_action, proposal_response_schema([]))
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(valid, proposal_response_schema([]))
        context = {"available_choices": [choice.public()]}
        cycle = PlanningJournal(db, snapshot).begin(run, view.state_hash, "fixture", context, output_schema=schema)
        stored = EngagementStore(db, snapshot).read(run).cycles[-1]
        assert stored["cycle_id"] == cycle and stored["prompt_hash"] == digest((SYSTEM_PROMPT, context, schema))
    finally:
        db.close()


@pytest.mark.parametrize(
    "tool,payload",
    [
        ("server_health", {"status": "healthy"}),
        ("get_cache_stats", {"hits": 0, "misses": 0}),
        ("get_telemetry", {"commands_executed": 0}),
        ("display_system_metrics", {"success": True, "metrics": {}}),
        ("error_handling_statistics", {"success": True, "statistics": {}}),
        ("get_live_dashboard", {"total_processes": 0, "processes": []}),
        ("get_process_dashboard", {"total_processes": 0, "processes": []}),
        ("list_active_processes", {"success": True, "total_count": 0, "active_processes": {}}),
    ],
)
def test_existing_monitoring_contracts_dispatch_parse_persist_and_do_not_repeat(tmp_path, tool, payload):
    from prometheus.mcp_tools.gateway import MCPToolPolicy, tool_schema_fingerprint
    from tests.test_mcp_gateway import SERVER_VERSION, FakeConnection, FakeConnector, _active_run, _gateway, _server

    name = "hexstrike_mcp"
    schema = {"type": "object", "properties": {}, "additionalProperties": False}
    pin = tool_schema_fingerprint(name, SERVER_VERSION, tool, schema, None, {})
    server = _server().model_copy(
        update={
            "name": name,
            "enabled_capability_groups": ("monitoring",),
            "tools": {tool: MCPToolPolicy(enabled=True, expected_schema_hash=pin, capability_group="monitoring")},
        }
    )
    connection = FakeConnection(
        pages=[{"tools": [{"name": tool, "input_schema": schema, "annotations": {}}]}],
        result={"structured_content": payload},
    )
    db, snapshot, run = _active_run(tmp_path, allowed_tools=(f"{name}/{tool}",))
    gateway = _gateway(db, snapshot, run, FakeConnector(connection), server)

    async def execute():
        await gateway.connect_all()
        try:
            first = await EngagementLoop(db, snapshot, LocalPlanner(), load_app_config(), gateway=gateway).run(run)
            assert not first.failed and first.tool_calls == 1
            second = await EngagementLoop(db, snapshot, LocalPlanner(), load_app_config(), gateway=gateway).run(run)
            assert not second.failed and second.tool_calls == 0 and connection.calls == [(tool, {})]
            view = EngagementStore(db, snapshot).read(run)
            assert view.cycles[0]["mcp_execution_id"] and json.loads(view.cycles[0]["evidence_ids_json"])
        finally:
            await gateway.close()

    try:
        asyncio.run(execute())
    finally:
        db.close()


def test_model_timeout_is_recorded_and_session_is_unloaded(tmp_path, monkeypatch):
    from tests.test_model_lifecycle import ModelServer

    db, snapshot, run, _ = _setup(tmp_path, individual_action_approval=False)
    _install_mock_client(monkeypatch, lambda _: pytest.fail("model timeout reached HTTP"))
    server = ModelServer()

    def respond(request):
        if request.url.path == "/api/chat":
            # The server may already have loaded the model when a read times out.
            server.resident = json.loads(request.content)["model"]
            raise httpx.ReadTimeout("PRIVATE_TIMEOUT_INPUT")
        return server(request)

    try:
        with OllamaClient(load_app_config().ollama, _test_transport=httpx.MockTransport(respond)) as model:
            result = asyncio.run(EngagementLoop(db, snapshot, model, load_app_config()).run(run))
            assert result.failed and result.tool_calls == 0 and "within" in result.stop_reason
        view = EngagementStore(db, snapshot).read(run)
        assert view.cycles[-1]["status"] == "failed" and server.resident is None
        events = json.loads(view.cycles[-1]["response_metadata_json"])["events"]
        assert events[-1]["error_category"] == "OllamaUnavailable"
        assert "PRIVATE_TIMEOUT_INPUT" not in json.dumps(events) + result.stop_reason
    finally:
        db.close()


def test_foreign_evidence_rejection_and_database_lock_leave_no_partial_success(tmp_path):
    import hashlib
    import sqlite3

    from prometheus.engagement_ops.journal import PlanningJournal
    from prometheus.evidence import EvidenceLedger, EvidenceRecord

    db, snapshot, run, _ = _setup(tmp_path, individual_action_approval=False)
    try:
        other = db.create_run(snapshot)
        evidence = EvidenceRecord(
            run_id=other,
            scope_hash=snapshot.scope_hash,
            kind="operator_note",
            epistemic_state="observed",
            source_reference="synthetic foreign fixture",
            capture_method="synthetic_fixture",
            content_hash=hashlib.sha256(b"fixture").hexdigest(),
        )
        EvidenceLedger(db).add(evidence)
        journal = PlanningJournal(db, snapshot)
        db._connection.execute("PRAGMA busy_timeout=0")  # Only this temporary fixture connection.
        with sqlite3.connect(db.path, isolation_level=None) as writer:
            writer.execute("BEGIN IMMEDIATE")
            with pytest.raises(sqlite3.OperationalError, match="locked"):
                journal.begin(run, "fixture", "fixture-model", {})
            writer.rollback()
        assert not EngagementStore(db, snapshot).read(run).cycles
        cycle = journal.begin(run, "fixture", "fixture-model", {})
        with pytest.raises(ValueError, match="another engagement"):
            journal.finish(cycle, run, "completed", "fixture", evidence_ids=(evidence.evidence_id,))
        assert EngagementStore(db, snapshot).read(run).cycles[-1]["status"] == "planned"
        journal.finish(cycle, run, "needs_review", "No execution occurred")
    finally:
        db.close()


@pytest.mark.parametrize("category,cost", [("security_headers", 1), ("SQLI", 3)])
def test_existing_native_contracts_are_selected_recorded_and_not_repeated(tmp_path, monkeypatch, category, cost):
    db, snapshot, run, finding = _setup(tmp_path, individual_action_approval=False, sqli=True)
    with db.transaction() as c:
        record = json.loads(c.execute("SELECT record_json FROM findings WHERE finding_id=?", (finding,)).fetchone()[0])
        record["vulnerability_type"] = category
        c.execute("UPDATE findings SET record_json=? WHERE finding_id=?", (json.dumps(record), finding))
    seen = []

    def respond(request):
        seen.append(request)
        return httpx.Response(200, headers={"content-type": "text/plain"}, text="Owned fixed response")

    _install_mock_client(monkeypatch, respond)
    try:
        first = asyncio.run(EngagementLoop(db, snapshot, LocalPlanner(), load_app_config()).run(run))
        assert not first.failed and first.tool_calls == cost and len(seen) == cost
        view = EngagementStore(db, snapshot).read(run)
        assert len(view.actions) == 1 and view.actions[0]["status"] == "completed"
        assert view.cycles[0]["step_id"] and json.loads(view.cycles[0]["evidence_ids_json"])
        assert all(f.status != "verified" for f in view.findings)
        if category == "SQLI":
            assert "No SQL error differential" in view.actions[0]["reason"]
        else:
            assert seen[0].method == "HEAD"
        again = asyncio.run(EngagementLoop(db, snapshot, LocalPlanner(), load_app_config()).run(run))
        assert again.tool_calls == 0 and len(seen) == cost
    finally:
        db.close()
