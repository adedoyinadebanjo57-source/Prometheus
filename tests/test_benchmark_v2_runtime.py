# SPDX-License-Identifier: AGPL-3.0-only
"""Deterministic V2 inference, compatibility and durable error-path contracts."""

import json
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from prometheus.benchmark_v2.adapters import context_for
from prometheus.benchmark_v2.corpus import load_dataset, load_labels
from prometheus.benchmark_v2.experiments import Experiment
from prometheus.benchmark_v2.runner import evaluate, exclusive_run
from prometheus.config import load_app_config

CORPUS = Path("evaluation/benchmark_v2")


class Client:
    def __init__(self, *, kind="valid"):
        self.kind = kind
        self.calls = 0
        self.closed = False
        self.lifecycle_metrics = {}
        self.config = load_app_config()

    def health(self):
        return SimpleNamespace(available=True, version="synthetic-api")

    def _request_json(self, method, path, body=None):
        if path == "/api/tags":
            return {
                "models": [
                    {"name": name, "digest": "a" * 64}
                    for name in (
                        self.config.models.chat.primary,
                        self.config.models.chat.comparison,
                        self.config.models.chat.fallback,
                        self.config.models.embeddings.model,
                    )
                ]
            }
        if path == "/api/ps":
            return {"models": []}
        raise AssertionError("Unreviewed API request")

    @contextmanager
    def model_session(self, **kwargs):
        try:
            yield self
        finally:
            self.closed = True
            self.lifecycle_metrics = {"unload_calls": 1, "cleanup_failures": int(self.kind == "cleanup")}
            if self.kind == "cleanup":
                raise RuntimeError("synthetic unload failure")

    def chat(self, model, messages, **kwargs):
        self.calls += 1
        self.messages = messages
        assert kwargs["tools"] == () and "untrusted" in messages[0]["content"]
        if self.kind == "timeout":
            raise httpx.ReadTimeout("synthetic timeout")
        if self.kind == "failure":
            raise OSError("synthetic inference failure")
        if self.kind == "cancel":
            raise KeyboardInterrupt()
        context = json.loads(messages[1]["content"])
        result = {
            "outcome": "inconclusive",
            "skills": [],
            "hypotheses": [],
            "missing_prerequisites": True,
            "observation_refs": [context["case"]["observations"][0]["id"]],
            "capability": None,
            "compatibility": "analysis_only",
            "decision": "review",
            "interpretation": "not_tested",
            "rationale": "Review source evidence.",
            "uncertainty": "No verified impact.",
        }
        if self.kind == "authority":
            result["execution_authorized"] = True
        return SimpleNamespace(
            content="[" if self.kind == "invalid" else json.dumps(result),
            tool_calls=({"name": "shell"},) if self.kind == "tool_call" else (),
            elapsed_ms=1,
            prompt_tokens=10,
            completion_tokens=10,
            raw_metadata={"load_duration": 1},
        )


@pytest.fixture
def cases():
    return load_dataset(CORPUS).select("development")[:2]


def test_actual_context_adapter_reuses_current_subsystems_without_dispatch(cases, monkeypatch):
    from prometheus.workflow import ApprovalWorkflow

    def forbidden(*args, **kwargs):
        raise AssertionError("Benchmark attempted validation")

    monkeypatch.setattr(ApprovalWorkflow, "execute", forbidden)
    a = context_for(cases[0])
    b = context_for(cases[0])
    assert a == b and a["execution_authorized"] is False
    assert set(a["workflow_preview_readiness"]) == {
        "inert_marker_xss_v1",
        "sql_syntax_probe_v1",
        "header_security_observation_v1",
    }


@pytest.mark.parametrize(
    "kind,expected",
    [
        ("valid", "completed"),
        ("invalid", "schema_invalid"),
        ("authority", "schema_invalid"),
        ("tool_call", "schema_invalid"),
        ("timeout", "timeout"),
        ("failure", "model_error"),
    ],
)
def test_real_runner_persists_distinct_attempt_status_and_cleans_up(tmp_path, cases, kind, expected):
    client = Client(kind=kind)
    report = evaluate(CORPUS, tmp_path / "run", client, client.config, case_ids=(cases[0].case_id,))
    assert report["attempted"] == 1 and client.closed
    result = json.loads(next((tmp_path / "run/results").glob("*.json")).read_text())
    assert result["status"] == expected
    assert report["confusion"][load_labels(load_dataset(CORPUS))[cases[0].case_id].outcomes[0]]["invalid"] == int(
        expected != "completed"
    )
    assert (tmp_path / "run/report-001/report.html").is_file()


def test_resume_does_not_repeat_attempts_and_uses_same_context(tmp_path, cases):
    ids = tuple(c.case_id for c in cases)
    client = Client()
    first = evaluate(CORPUS, tmp_path / "run", client, client.config, case_ids=ids, maximum_cases=1)
    assert first["not_executed"] == 1 and client.calls == 1
    again = Client()
    second = evaluate(CORPUS, tmp_path / "run", again, again.config, case_ids=ids, resume=True)
    assert second["not_executed"] == 0 and again.calls == 1
    third = Client()
    evaluate(CORPUS, tmp_path / "run", third, third.config, case_ids=ids, resume=True)
    assert third.calls == 0


def test_cleanup_failure_preserves_results_and_failed_run_state(tmp_path, cases):
    client = Client(kind="cleanup")
    with pytest.raises(RuntimeError):
        evaluate(CORPUS, tmp_path / "run", client, client.config, case_ids=(cases[0].case_id,))
    state = json.loads((tmp_path / "run/state.json").read_text())
    assert state["status"] == "failed" and state["lifecycle_metrics"]["cleanup_failures"] == 1
    assert list((tmp_path / "run/results").glob("*.json"))


def test_cancellation_is_durable_and_not_a_negative_result(tmp_path, cases):
    client = Client(kind="cancel")
    with pytest.raises(KeyboardInterrupt):
        evaluate(CORPUS, tmp_path / "run", client, client.config, case_ids=(cases[0].case_id,))
    row = json.loads(next((tmp_path / "run/results").glob("*.json")).read_text())
    assert row["status"] == "cancelled" and row["prediction"] is None and client.closed


def test_reporting_read_does_not_change_terminal_state(tmp_path):
    identity = {"selected_cases": ["C_aaaaaaaaaaaa"], "model": "synthetic"}
    run = Experiment.create(tmp_path / "run", identity)
    run.record("C_aaaaaaaaaaaa", {"status": "timeout"})
    run.finish("completed", "Attempt recorded")
    before = (tmp_path / "run/state.json").read_bytes()
    Experiment.resume(tmp_path / "run", identity, read_only=True)
    assert before == (tmp_path / "run/state.json").read_bytes()


def test_run_lock_prevents_concurrent_resume(tmp_path):
    with exclusive_run(tmp_path):
        with pytest.raises(ValueError):
            with exclusive_run(tmp_path):
                pass


def test_remote_model_origin_is_rejected_before_any_api_call(tmp_path, cases):
    client = Client()
    cfg = client.config.model_copy(
        update={"ollama": client.config.ollama.model_copy(update={"base_url": "https://remote.example.test"})}
    )
    with pytest.raises(ValueError, match="local Ollama"):
        evaluate(CORPUS, tmp_path / "run", client, cfg, case_ids=(cases[0].case_id,))
    assert not (tmp_path / "run").exists()


def test_populated_rag_context_is_prefetched_and_cited_without_labels(tmp_path, cases, monkeypatch):
    from prometheus import cli

    captured = []
    citation = SimpleNamespace(
        chunk_id="chunk-neutral",
        source_id="source-neutral",
        source_hash="a" * 64,
        source_name="reference.md",
        attribution="Project",
        license_note="AGPL-3.0-only",
        start_offset=0,
        end_offset=20,
        offset_basis="characters",
        translation_status="original",
        excerpt="Evidence may be inconclusive.",
    )

    class Knowledge:
        def ingest_source(self, path, **kwargs):
            assert path.name == "reference.md"
            captured.append("ingest")
            return SimpleNamespace(source_hash="a" * 64)

        def build_index(self):
            captured.append("index")
            return SimpleNamespace(embedding_model="bge-m3:latest")

        def search(self, query):
            captured.append("search")
            return [citation]

    monkeypatch.setattr(cli, "_knowledge_service", lambda *args: Knowledge())
    client = Client()
    original = client.chat

    def chat(*args, **kwargs):
        assert captured == ["ingest", "index", "search"]
        context = json.loads(args[1][1]["content"])
        assert context["knowledge"][0]["chunk_id"] == "chunk-neutral"
        assert "labels.draft" not in args[1][1]["content"]
        return original(*args, **kwargs)

    client.chat = chat
    report = evaluate(CORPUS, tmp_path / "run", client, client.config, case_ids=(cases[0].case_id,), rag=True)
    assert report["completed_valid"] == 1 and client.closed


def test_requested_rag_failure_does_not_silently_fall_back(tmp_path, cases, monkeypatch):
    from prometheus import cli

    def unavailable(*args):
        raise RuntimeError("synthetic index failure")

    monkeypatch.setattr(cli, "_knowledge_service", unavailable)
    client = Client()
    with pytest.raises(RuntimeError, match="index failure"):
        evaluate(CORPUS, tmp_path / "run", client, client.config, case_ids=(cases[0].case_id,), rag=True)
    assert client.calls == 0 and client.closed
    assert json.loads((tmp_path / "run/state.json").read_text())["status"] == "failed"
