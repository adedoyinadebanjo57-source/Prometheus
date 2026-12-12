# SPDX-License-Identifier: AGPL-3.0-only
import json

import httpx
import pytest

from prometheus.config import load_app_config
from prometheus.ollama import OllamaClient, OllamaError


class ModelServer:
    """Deterministic resident-model simulator, not a latency estimate."""

    def __init__(self):
        self.resident = None
        self.loads = 0
        self.events = []
        self.fail_unload = False
        self.fail_chat = False

    def __call__(self, request):
        path = request.url.path
        if path == "/api/version":
            return httpx.Response(200, json={"version": "fixture"})
        if path == "/api/ps":
            return httpx.Response(200, json={"models": ([{"name": self.resident}] if self.resident else [])})
        body = json.loads(request.content)
        model = body["model"]
        self.events.append((path, model))
        if path == "/api/generate":
            if self.fail_unload:
                return httpx.Response(500, json={"error": "fixture unload failure"})
            assert self.resident in {None, model}
            self.resident = None
            return httpx.Response(200, json={"done": True})
        assert self.resident in {None, model}, "two models would be resident"
        cold = self.resident is None
        self.loads += int(cold)
        self.resident = model
        if self.fail_chat and path == "/api/chat":
            return httpx.Response(500, json={"error": "fixture chat failure"})
        result = {"model": model, "load_duration": 10_000_000 if cold else 0}
        if path == "/api/embed":
            result["embeddings"] = [[float(len(value)), 1.0] for value in body["input"]]
            assert body["truncate"] is False
        else:
            result["message"] = {"content": "OK"}
        if body["keep_alive"] == 0:
            self.resident = None
        return httpx.Response(200, json=result)


def _client(server):
    return OllamaClient(load_app_config().ollama, _test_transport=httpx.MockTransport(server))


def _chat(client, model="reasoning"):
    return client.chat(model, [{"role": "user", "content": "fixture"}], options={})


def test_batched_single_residency_reduces_loads_and_keeps_embeddings_identical():
    before, after = ModelServer(), ModelServer()
    queries = [f"fixture query {i}" for i in range(8)]
    with _client(before) as client:
        original = []
        for query in queries:
            original.append(client.embed("embedding", query).embeddings)
            _chat(client)
        assert client.lifecycle_metrics["load_duration_ms"] == 160
    with _client(after) as client:
        with client.model_session():
            batched = [client.embed("embedding", query).embeddings for query in queries]
            for _ in queries:
                _chat(client)
        metrics = client.lifecycle_metrics
        assert metrics == dict(
            chat_calls=8,
            embedding_calls=8,
            model_switches=1,
            unload_calls=2,
            cleanup_failures=0,
            load_duration_ms=20,
            elapsed_ms=metrics["elapsed_ms"],
        )
    assert original == batched
    assert before.loads == 16 and after.loads == 2
    assert before.resident is after.resident is None


def test_roles_switch_sequentially_and_exception_releases_last_model():
    server = ModelServer()
    with _client(server) as client:
        with pytest.raises(ValueError, match="fixture"):
            with client.model_session():
                client.embed("embedding", "fixture")
                _chat(client, "primary")
                _chat(client, "fallback")
                raise ValueError("fixture")
        assert server.resident is None
        assert client.lifecycle_metrics["model_switches"] == 2
        assert client.lifecycle_metrics["unload_calls"] == 3


def test_failed_unload_prevents_next_model_loading():
    server = ModelServer()
    with _client(server) as client:
        with pytest.raises(OllamaError):
            with client.model_session():
                client.embed("embedding", "fixture")
                server.fail_unload = True
                _chat(client)
        assert not any(path == "/api/chat" for path, _ in server.events)
        assert client.lifecycle_metrics["cleanup_failures"] == 1


def test_failed_chat_is_cleaned_up_and_original_error_preserved():
    server = ModelServer()
    server.fail_chat = True
    with _client(server) as client:
        with pytest.raises(OllamaError, match="chat failure"):
            with client.model_session():
                _chat(client)
        assert server.resident is None


def test_foreign_residency_and_nested_sessions_fail_closed():
    server = ModelServer()
    with _client(server) as client:
        server.resident = "other-app"
        with pytest.raises(OllamaError, match="idle"):
            with client.model_session():
                pytest.fail("foreign model must not be evicted")
        assert server.resident == "other-app" and server.events == []
        server.resident = None
        with client.model_session():
            with pytest.raises(OllamaError, match="nested"):
                with client.model_session():
                    pass


@pytest.mark.parametrize("ttl", [0, -1, 61, True, "30"])
def test_residency_ttl_is_bounded(ttl):
    with _client(ModelServer()) as client:
        with pytest.raises(ValueError):
            with client.model_session(keep_alive_seconds=ttl):
                pass


def test_old_model_loading_configuration_stays_valid_and_memory_bounds_are_strict():
    from pydantic import ValidationError

    from prometheus.config import ModelLoadingConfig

    original = ModelLoadingConfig.model_validate({"max_simultaneous_models": 1})
    assert original.retrieval_batch_size == 8
    assert original.session_keep_alive_seconds == 30
    for bad in (
        {"max_simultaneous_models": 2},
        {"retrieval_batch_size": 33},
        {"session_keep_alive_seconds": 0},
        {"retrieval_batch_size": True},
    ):
        with pytest.raises(ValidationError):
            ModelLoadingConfig.model_validate(bad)
