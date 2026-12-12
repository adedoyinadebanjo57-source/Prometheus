# SPDX-License-Identifier: AGPL-3.0-only
import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest

from prometheus.config import load_app_config
from prometheus.database import Database
from prometheus.engagement_ops.journal import PlanningJournal
from prometheus.engagement_ops.loop import EngagementLoop, LoopLimits
from prometheus.engagement_ops.state import EngagementStore
from tests.test_workflow import _install_mock_client, _setup


class LocalPlanner:
    def __init__(self, transform=None):
        self.contexts = []
        self.transform = transform

    def chat(self, _model, messages, **kwargs):
        assert kwargs["output_schema"] and not kwargs.get("tools")
        context = json.loads(messages[-1]["content"])
        self.contexts.append(context)
        choices = context["available_choices"]
        if choices:
            selected = choices[0]
            output = {
                key: selected[key] for key in ("choice", "capability", "hypothesis", "observation_refs", "arguments")
            }
            output["decision"] = "execute"
        else:
            output = {
                "decision": "stop",
                "choice": None,
                "capability": None,
                "hypothesis": None,
                "observation_refs": [],
                "arguments": {},
            }
        output.update(
            expected_information_gain="Observe a bounded response",
            uncertainty="No impact verified",
            rationale="No further supported action" if not choices else "Inspect the observed input",
        )
        if self.transform:
            output = self.transform(output)
        return SimpleNamespace(content=json.dumps(output))


def test_real_runner_feedback_persists_and_does_not_replay_after_reopening(tmp_path, monkeypatch):
    db, snapshot, run, _ = _setup(tmp_path, individual_action_approval=False)
    seen = []

    def respond(request):
        seen.append(request)
        return httpx.Response(200, headers={"content-type": "text/plain"}, text="Owned inert-marker response")

    _install_mock_client(monkeypatch, respond)
    model = LocalPlanner()
    try:
        result = asyncio.run(
            EngagementLoop(db, snapshot, model, load_app_config(), data_root=tmp_path / "evidence").run(run)
        )
        assert not result.failed and result.tool_calls == 1 and len(seen) == 1
        assert result.iterations == 2
        assert model.contexts[0]["available_choices"] and not model.contexts[1]["available_choices"]
        assert model.contexts[1]["previous_results"]
        view = EngagementStore(db, snapshot).read(run)
        assert len(view.cycles) == 2 and view.cycles[0]["step_id"]
        assert json.loads(view.cycles[0]["evidence_ids_json"])
        assert not any(f.status == "verified" for f in view.findings)
    finally:
        db.close()
    with Database(tmp_path / "workflow.sqlite3") as reopened:
        again = asyncio.run(
            EngagementLoop(reopened, snapshot, LocalPlanner(), load_app_config(), data_root=tmp_path / "evidence").run(
                run
            )
        )
        assert again.tool_calls == 0 and len(seen) == 1


@pytest.mark.parametrize(
    "mutate",
    [
        lambda p: {**p, "capability": "unregistered/shell"},
        lambda p: {**p, "arguments": {"method": "GET", "target_url": "https://outside.example.test/"}},
        lambda p: {**p, "observation_refs": ["evidence:another-engagement"]},
        lambda p: {"nonsense": True},
    ],
)
def test_invalid_model_proposals_never_reach_transport(tmp_path, monkeypatch, mutate):
    db, snapshot, run, _ = _setup(tmp_path, individual_action_approval=False)
    _install_mock_client(monkeypatch, lambda _r: pytest.fail("invalid proposal reached HTTP"))
    try:
        result = asyncio.run(EngagementLoop(db, snapshot, LocalPlanner(mutate), load_app_config()).run(run))
        assert result.failed and result.tool_calls == 0
        assert EngagementStore(db, snapshot).read(run).cycles[-1]["status"] == "failed"
    finally:
        db.close()


def test_pause_during_reasoning_and_stopped_state_prevent_execution(tmp_path, monkeypatch):
    db, snapshot, run, _ = _setup(tmp_path, individual_action_approval=False)
    _install_mock_client(monkeypatch, lambda _r: pytest.fail("paused run reached HTTP"))

    def pause(output):
        db.transition_assessment(
            run, snapshot, transition="pause", operator_identity_label="fixture", rationale="pause"
        )
        return output

    try:
        result = asyncio.run(EngagementLoop(db, snapshot, LocalPlanner(pause), load_app_config()).run(run))
        assert result.failed and result.tool_calls == 0
        db.transition_assessment(run, snapshot, transition="stop", operator_identity_label="fixture", rationale="stop")
        with pytest.raises(ValueError, match="active"):
            asyncio.run(EngagementLoop(db, snapshot, LocalPlanner(), load_app_config()).run(run))
    finally:
        db.close()


def test_interrupted_planning_requires_explicit_paused_recovery(tmp_path):
    db, snapshot, run, _ = _setup(tmp_path, individual_action_approval=False)
    try:
        journal = PlanningJournal(db, snapshot)
        view = EngagementStore(db, snapshot).refresh(run)
        journal.begin(run, view.state_hash, "fixture-model", {"fixture": True})
        with pytest.raises(ValueError, match="Unresolved"):
            asyncio.run(EngagementLoop(db, snapshot, LocalPlanner(), load_app_config()).run(run))
        with pytest.raises(ValueError, match="paused"):
            journal.recover(run)
        db.transition_assessment(
            run, snapshot, transition="pause", operator_identity_label="fixture", rationale="pause"
        )
        assert journal.recover(run) == 1
        assert EngagementStore(db, snapshot).read(run).cycles[-1]["status"] == "needs_review"
        assert journal.recover(run) == 0
    finally:
        db.close()


def test_model_failure_is_recorded_and_approval_required_policy_has_no_choices(tmp_path):
    from prometheus.ollama import OllamaUnavailable

    db, snapshot, run, _ = _setup(tmp_path, individual_action_approval=True)

    class Unavailable:
        def chat(self, *_args, **_kwargs):
            raise OllamaUnavailable("Owned fixture timeout")

    try:
        result = asyncio.run(EngagementLoop(db, snapshot, Unavailable(), load_app_config()).run(run))
        assert result.failed and "timeout" in result.stop_reason and result.tool_calls == 0
        model = LocalPlanner()
        result = asyncio.run(EngagementLoop(db, snapshot, model, load_app_config()).run(run))
        assert not result.failed and result.tool_calls == 0
        assert not model.contexts[0]["available_choices"]
        assert any("needs_operator" in gap for gap in model.contexts[0]["gaps"])
    finally:
        db.close()


def test_reviewed_monitoring_uses_existing_gateway_and_cannot_repeat(tmp_path):
    from prometheus.mcp_tools.gateway import MCPToolPolicy, tool_schema_fingerprint
    from tests.test_mcp_gateway import SERVER_VERSION, FakeConnection, FakeConnector, _active_run, _gateway, _server

    name, tool = "hexstrike_mcp", "server_health"
    schema = {"type": "object", "properties": {}, "additionalProperties": False}
    pin = tool_schema_fingerprint(name, SERVER_VERSION, tool, schema, None, {})
    rule = MCPToolPolicy(enabled=True, expected_schema_hash=pin)
    server = _server().model_copy(update={"name": name, "tools": {tool: rule}})
    connection = FakeConnection(
        pages=[{"tools": [{"name": tool, "input_schema": schema, "annotations": {}}]}],
        result={"structured_content": {"status": "healthy"}},
    )
    db, snapshot, run = _active_run(tmp_path, allowed_tools=(f"{name}/{tool}",))
    gateway = _gateway(db, snapshot, run, FakeConnector(connection), server)

    async def execute():
        await gateway.connect_all()
        try:
            result = await EngagementLoop(db, snapshot, LocalPlanner(), load_app_config(), gateway=gateway).run(run)
            assert not result.failed and result.tool_calls == 1 and result.iterations == 2
        finally:
            await gateway.close()

    try:
        asyncio.run(execute())
        assert connection.calls == [(tool, {})]
        view = EngagementStore(db, snapshot).read(run)
        assert view.cycles[0]["mcp_execution_id"]
        assert json.loads(view.cycles[0]["evidence_ids_json"])
    finally:
        db.close()


def test_unsupported_category_and_transport_failure_are_not_negative_findings(tmp_path, monkeypatch):
    db, snapshot, run, finding_id = _setup(tmp_path, individual_action_approval=False)

    def failure(_request):
        raise httpx.ConnectError("Owned simulated transport failure")

    _install_mock_client(monkeypatch, failure)
    try:
        result = asyncio.run(EngagementLoop(db, snapshot, LocalPlanner(), load_app_config()).run(run))
        assert result.failed
        view = EngagementStore(db, snapshot).read(run)
        assert view.cycles[-1]["status"] == "needs_review"
        assert not any(f.status == "verified" for f in view.findings)
        with db.transaction() as connection:
            row = connection.execute("SELECT record_json FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
            record = json.loads(row[0])
            record.update(vulnerability_type="IDOR_BOLA", status="candidate")
            # A separate untested hypothesis; preserve the failed one and its history.
            record["finding_id"] = "unsupported-owned-hypothesis"
        from prometheus.findings import FindingLedger, FindingRecord

        FindingLedger(db).add(FindingRecord.model_validate(record))
        # Transport failure stopped the assessment. Existing lifecycle must
        # continue to prevent any tool action, rather than an AI overriding it.
        if EngagementStore(db, snapshot).read(run).status != "active":
            return
        model = LocalPlanner()
        result = asyncio.run(EngagementLoop(db, snapshot, model, load_app_config()).run(run))
        assert not any(c["capability"] == "IDOR_BOLA" for c in model.contexts[0]["available_choices"])
        assert any("unsupported" in gap for gap in model.contexts[0]["gaps"])
    finally:
        db.close()


@pytest.mark.parametrize("bad", [0, -1, 21, True, "2"])
def test_planning_iteration_bounds_are_strict(bad):
    with pytest.raises(ValueError):
        LoopLimits(maximum_iterations=bad)


def test_explicit_cancellation_has_no_model_or_tool_call(tmp_path, monkeypatch):
    db, snapshot, run, _ = _setup(tmp_path, individual_action_approval=False)
    _install_mock_client(monkeypatch, lambda _r: pytest.fail("cancelled planning reached transport"))
    model = LocalPlanner()
    try:
        result = asyncio.run(EngagementLoop(db, snapshot, model, load_app_config(), cancelled=lambda: True).run(run))
        assert result.tool_calls == result.iterations == 0 and not model.contexts
        assert "cancelled" in result.stop_reason
    finally:
        db.close()


def test_unsupported_hypothesis_stays_unverified_with_an_explicit_gap(tmp_path, monkeypatch):
    db, snapshot, run, finding_id = _setup(tmp_path, individual_action_approval=False)
    _install_mock_client(monkeypatch, lambda _r: pytest.fail("unsupported category reached transport"))
    try:
        with db.transaction() as connection:
            row = connection.execute("SELECT record_json FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
            record = json.loads(row[0])
            record["vulnerability_type"] = "IDOR_BOLA"
            connection.execute("UPDATE findings SET record_json=? WHERE finding_id=?", (json.dumps(record), finding_id))
        model = LocalPlanner()
        result = asyncio.run(EngagementLoop(db, snapshot, model, load_app_config()).run(run))
        assert not result.failed and result.tool_calls == 0
        assert any("unsupported" in gap for gap in model.contexts[0]["gaps"])
        assert all(f.status != "verified" for f in EngagementStore(db, snapshot).read(run).findings)
    finally:
        db.close()


def test_proposal_notes_are_redacted_before_the_planning_journal(tmp_path, monkeypatch):
    db, snapshot, run, _ = _setup(tmp_path, individual_action_approval=False)
    _install_mock_client(
        monkeypatch, lambda _r: httpx.Response(200, headers={"content-type": "text/plain"}, text="owned")
    )
    model = LocalPlanner(lambda p: {**p, "rationale": "password=fixture-secret-to-redact"})
    try:
        result = asyncio.run(EngagementLoop(db, snapshot, model, load_app_config()).run(run))
        assert not result.failed
        with db.transaction() as connection:
            rows = connection.execute("SELECT proposal_json,reason FROM ai_planning_cycles").fetchall()
        assert rows and all("fixture-secret-to-redact" not in str(tuple(row)) for row in rows)
    finally:
        db.close()


def test_claimed_interruption_recovery_does_not_authorize_replay(tmp_path, monkeypatch):
    from prometheus.engagement_ops.planner import PlannerProposal, choices_for

    db, snapshot, run, _ = _setup(tmp_path, individual_action_approval=False)
    _install_mock_client(monkeypatch, lambda _r: pytest.fail("interrupted action was replayed"))
    try:
        store = EngagementStore(db, snapshot)
        view = store.refresh(run)
        choices, _ = choices_for(view, snapshot)
        selected = choices[0]
        data = {
            key: selected.public()[key]
            for key in ("choice", "capability", "hypothesis", "arguments", "observation_refs")
        }
        proposal = PlannerProposal.model_validate(
            {
                **data,
                "decision": "execute",
                "expected_information_gain": "Observe fixture",
                "uncertainty": "Unknown outcome",
                "rationale": "fixture",
            }
        )
        journal = PlanningJournal(db, snapshot)
        cycle = journal.begin(run, view.state_hash, "fixture", {})
        journal.claim(cycle, run, proposal, selected)
        db.transition_assessment(
            run, snapshot, transition="pause", operator_identity_label="fixture", rationale="interrupted"
        )
        assert journal.recover(run) == 1
        db.transition_assessment(
            run, snapshot, transition="resume", operator_identity_label="fixture", rationale="review recorded"
        )
        result = asyncio.run(EngagementLoop(db, snapshot, LocalPlanner(), load_app_config()).run(run))
        assert result.tool_calls == 0
        assert store.read(run).cycles[0]["action_fingerprint"]
    finally:
        db.close()


def test_equivalent_hypotheses_do_not_repeat_the_same_fixed_transport_check(tmp_path, monkeypatch):
    from prometheus.findings import FindingLedger, FindingRecord

    db, snapshot, run, finding_id = _setup(tmp_path, individual_action_approval=False)
    seen = []

    def respond(request):
        seen.append(request)
        return httpx.Response(200, headers={"content-type": "text/plain"}, text="owned")

    _install_mock_client(monkeypatch, respond)
    try:
        with db.transaction() as connection:
            payload = json.loads(
                connection.execute("SELECT record_json FROM findings WHERE finding_id=?", (finding_id,)).fetchone()[0]
            )
        payload["finding_id"] = "second-owned-hypothesis"
        FindingLedger(db).add(FindingRecord.model_validate(payload))
        result = asyncio.run(EngagementLoop(db, snapshot, LocalPlanner(), load_app_config()).run(run))
        assert not result.failed and result.tool_calls == len(seen) == 1
        view = EngagementStore(db, snapshot).read(run)
        assert any("equivalent operation" in gap["reason"] for gap in view.gaps)
    finally:
        db.close()


def test_sql_batch_checks_cancellation_between_requests_and_small_budget_is_recorded(tmp_path, monkeypatch):
    from prometheus.autonomous import AutonomousRunner

    db, snapshot, run, finding_id = _setup(tmp_path, individual_action_approval=False, sqli=True)
    seen = []

    def respond(request):
        seen.append(request)
        return httpx.Response(200, headers={"content-type": "text/plain"}, text="Owned response")

    _install_mock_client(monkeypatch, respond)
    try:
        with db.transaction() as connection:
            data = json.loads(
                connection.execute("SELECT record_json FROM findings WHERE finding_id=?", (finding_id,)).fetchone()[0]
            )
            data["vulnerability_type"] = "SQLI"
            connection.execute("UPDATE findings SET record_json=? WHERE finding_id=?", (json.dumps(data), finding_id))
        summary = AutonomousRunner(db, snapshot).run(run, maximum_actions=2)
        assert summary.attempted == 0 and not seen
        with db.transaction() as connection:
            assert connection.execute("SELECT status FROM planner_steps").fetchone()[0] == "blocked"
            # The budget case is complete. A new assessment is required for the
            # distinct cancellation scenario; never delete/replay the old step.
        other_path = tmp_path / "cancel"
        other_path.mkdir()
        second, second_snapshot, second_run, second_finding = _setup(
            other_path, individual_action_approval=False, sqli=True
        )
        try:
            with second.transaction() as connection:
                data = json.loads(
                    connection.execute(
                        "SELECT record_json FROM findings WHERE finding_id=?", (second_finding,)
                    ).fetchone()[0]
                )
                data["vulnerability_type"] = "SQLI"
                connection.execute(
                    "UPDATE findings SET record_json=? WHERE finding_id=?", (json.dumps(data), second_finding)
                )
            result = asyncio.run(
                EngagementLoop(
                    second, second_snapshot, LocalPlanner(), load_app_config(), cancelled=lambda: bool(seen)
                ).run(second_run)
            )
            assert result.failed and result.tool_calls == len(seen) == 1
            assert "cancelled" in result.stop_reason
            assert not any(
                f.status == "verified" for f in EngagementStore(second, second_snapshot).read(second_run).findings
            )
        finally:
            second.close()
    finally:
        db.close()


def test_rag_context_is_retrieved_before_one_scoped_reasoning_session(tmp_path, monkeypatch):
    from contextlib import contextmanager

    from tests.test_knowledge_qa import _citation

    db, snapshot, run, _ = _setup(tmp_path, individual_action_approval=False)
    _install_mock_client(
        monkeypatch, lambda _r: httpx.Response(200, headers={"content-type": "text/plain"}, text="owned")
    )
    events = []

    class Managed(LocalPlanner):
        @contextmanager
        def model_session(self, **_kwargs):
            events.append("enter_reasoning")
            try:
                yield
            finally:
                events.append("release_reasoning")

        def chat(self, *args, **kwargs):
            events.append("chat")
            return super().chat(*args, **kwargs)

    def retrieve(query):
        events.append("retrieve")
        assert len(query) <= 2000
        return (_citation(),)

    try:
        model = Managed()
        result = asyncio.run(
            EngagementLoop(db, snapshot, model, load_app_config(), knowledge_retriever=retrieve).run(run)
        )
        assert not result.failed
        assert events == ["enter_reasoning", "retrieve", "chat", "chat", "release_reasoning"]
        for context in model.contexts:
            citation = context["knowledge"][0]
            assert citation["chunk_id"] == _citation().chunk_id
            assert citation["source_hash"] == _citation().source_hash
            assert citation["start_offset"] == 0 and citation["end_offset"] == 40
    finally:
        db.close()


def test_finding_changed_after_model_validation_cannot_change_dispatched_target(tmp_path, monkeypatch):
    db, snapshot, run, finding_id = _setup(tmp_path, individual_action_approval=False)
    _install_mock_client(monkeypatch, lambda _r: pytest.fail("stale finding reached transport"))
    loop = EngagementLoop(db, snapshot, LocalPlanner(), load_app_config())
    claim = loop.journal.claim

    def concurrent_change(*args):
        claim(*args)
        with db.transaction() as connection:
            row = connection.execute("SELECT record_json FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
            data = json.loads(row[0])
            data["asset"]["path"] = "/changed-after-validation"
            connection.execute("UPDATE findings SET record_json=? WHERE finding_id=?", (json.dumps(data), finding_id))

    monkeypatch.setattr(loop.journal, "claim", concurrent_change)
    try:
        result = asyncio.run(loop.run(run))
        assert result.failed and result.tool_calls == 0
        assert "stale" in result.stop_reason
        assert EngagementStore(db, snapshot).read(run).cycles[-1]["status"] == "failed"
    finally:
        db.close()


def test_existing_deterministic_execution_is_not_repeated_for_a_new_hypothesis(tmp_path, monkeypatch):
    from prometheus.autonomous import AutonomousRunner
    from prometheus.findings import FindingLedger, FindingRecord

    db, snapshot, run, finding_id = _setup(tmp_path, individual_action_approval=False)
    seen = []

    def respond(request):
        seen.append(request)
        return httpx.Response(200, headers={"content-type": "text/plain"}, text="owned")

    _install_mock_client(monkeypatch, respond)
    try:
        with db.transaction() as connection:
            payload = json.loads(
                connection.execute("SELECT record_json FROM findings WHERE finding_id=?", (finding_id,)).fetchone()[0]
            )
        assert AutonomousRunner(db, snapshot).run(run, maximum_actions=1).attempted == 1
        payload["finding_id"] = "new-hypothesis-existing-operation"
        FindingLedger(db).add(FindingRecord.model_validate(payload))
        result = asyncio.run(EngagementLoop(db, snapshot, LocalPlanner(), load_app_config()).run(run))
        assert not result.failed and result.tool_calls == 0 and len(seen) == 1
    finally:
        db.close()


def test_missing_source_evidence_is_a_persistent_gap_before_model_or_dispatch(tmp_path):
    db, snapshot, run, _ = _setup(tmp_path, individual_action_approval=False)
    try:
        db.save_artifact(
            run_id=run,
            scope_hash=snapshot.scope_hash,
            request_id=None,
            content_hash="a" * 64,
            storage_path="missing-owned-evidence.raw",
            media_type="text/html",
            size_bytes=1,
            source_url="https://app.example.test/",
            normalized_url="https://app.example.test/",
            parent_artifact_id=None,
            discovery_method="fixture",
            depth=0,
        )
        model = LocalPlanner()
        with pytest.raises(FileNotFoundError):
            asyncio.run(
                EngagementLoop(db, snapshot, model, load_app_config(), data_root=tmp_path / "isolated-evidence").run(
                    run
                )
            )
        assert not model.contexts
        view = EngagementStore(db, snapshot).read(run)
        assert any("Saved evidence could not be read" in gap["reason"] for gap in view.gaps)
        assert not view.cycles and not view.actions
    finally:
        db.close()


def test_foreign_model_check_happens_before_any_rag_embedding(tmp_path):
    from prometheus.ollama import OllamaClient, OllamaError

    db, snapshot, run, _ = _setup(tmp_path, individual_action_approval=False)
    app_config = load_app_config()

    def transport(request):
        assert request.url.path == "/api/ps"
        return httpx.Response(200, json={"models": [{"name": "other-application-model"}]})

    try:
        with OllamaClient(app_config.ollama, _test_transport=httpx.MockTransport(transport)) as client:
            with pytest.raises(OllamaError, match="idle"):
                asyncio.run(
                    EngagementLoop(
                        db,
                        snapshot,
                        client,
                        app_config,
                        knowledge_retriever=lambda _q: pytest.fail("RAG loaded a model before residency check"),
                    ).run(run)
                )
        assert any(
            "Model session/retrieval failed" in gap["reason"] for gap in EngagementStore(db, snapshot).read(run).gaps
        )
    finally:
        db.close()
