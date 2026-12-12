# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import json

import httpx

from prometheus.config import load_app_config
from prometheus.ollama import OllamaClient


def test_configured_ollama_read_timeout_has_actionable_error() -> None:
    import pytest

    from prometheus.config import OllamaConfig
    from prometheus.ollama import OllamaUnavailable

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "0.40.0-test"})
        raise httpx.ReadTimeout("synthetic slow model")

    client = OllamaClient(
        OllamaConfig(timeout_seconds=180.0),
        _test_transport=httpx.MockTransport(handler),
    )
    try:
        with pytest.raises(OllamaUnavailable, match="180"):
            client.chat(
                "qwen3.5:4b",
                [{"role": "user", "content": "synthetic"}],
                options={"temperature": 0.1},
            )
    finally:
        client.close()


def test_ollama_health_model_detection_and_schema_chat_are_mockable() -> None:
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "0.9.0-test"})
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "qwen3.5:4b"}, {"name": "qwen2.5:3b-instruct"}]})
        payload = json.loads(request.content)
        assert payload["stream"] is False
        assert payload["model"] == "qwen3.5:4b"
        assert payload["options"]["temperature"] == 0.1
        assert payload["keep_alive"] == 0
        assert isinstance(payload["format"], dict)
        assert payload["think"] is False
        return httpx.Response(
            200,
            json={
                "model": payload["model"],
                "message": {"role": "assistant", "content": "{}"},
                "prompt_eval_count": 123,
                "eval_count": 31,
                "total_duration": 123000000,
            },
        )

    app = load_app_config()
    client = OllamaClient(app.ollama, _test_transport=httpx.MockTransport(handler))
    try:
        health = client.health()
        installed = client.list_models()
        result = client.chat(
            "qwen3.5:4b",
            [{"role": "user", "content": "synthetic request"}],
            output_schema={"type": "object"},
            options={"temperature": app.analysis.temperature, "num_ctx": app.analysis.context_size},
            think=False,
        )
        assert health.available is True
        assert health.version == "0.9.0-test"
        assert installed == ("qwen3.5:4b", "qwen2.5:3b-instruct")
        assert result.content == "{}"
        assert result.prompt_tokens == 123
        assert result.completion_tokens == 31
        assert result.ollama_version == "0.9.0-test"
        assert [request.url.path for request in calls] == ["/api/version", "/api/tags", "/api/chat"]
    finally:
        client.close()


def test_ollama_tool_call_chat_sends_schemas_and_parses_proposals() -> None:
    observed = []
    tool_schema = {
        "type": "function",
        "function": {
            "name": "mcp__reference__search",
            "description": "Synthetic local lookup",
            "parameters": {"type": "object", "properties": {"query": {"type": "string"}}},
        },
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "0.9.0-test"})
        body = json.loads(request.content)
        observed.append(body)
        assert body["tools"] == [tool_schema]
        assert "format" not in body
        assert "think" not in body
        return httpx.Response(
            200,
            json={
                "model": "qwen3.5:4b",
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [
                        {
                            "type": "function",
                            "function": {
                                "name": "mcp__reference__search",
                                "arguments": {"query": "fixture"},
                            },
                        }
                    ],
                },
            },
        )

    client = OllamaClient(load_app_config().ollama, _test_transport=httpx.MockTransport(handler))
    try:
        result = client.chat(
            "qwen3.5:4b",
            [{"role": "user", "content": "Find a fixture."}],
            options={"temperature": 0.1},
            tools=[tool_schema],
        )
        assert result.content == ""
        assert result.tool_calls[0]["function"]["arguments"] == {"query": "fixture"}
        assert len(observed) == 1
    finally:
        client.close()


def test_ollama_rejects_unsafe_remote_http_endpoint() -> None:
    import pytest
    from pydantic import ValidationError

    from prometheus.config import OllamaConfig

    with pytest.raises(ValidationError):
        OllamaConfig(base_url="http://ollama.example.test:11434")


def test_ollama_batch_embeddings_use_dedicated_api_without_truncation() -> None:
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "0.9.0-test"})
        payload = json.loads(request.content)
        assert request.url.path == "/api/embed"
        assert payload["model"] == "bge-m3:latest"
        assert payload["truncate"] is False
        assert payload["keep_alive"] == 0
        assert payload["input"] == ["synthetic source", "synthetic query"]
        return httpx.Response(
            200,
            json={
                "model": "bge-m3:latest",
                "embeddings": [[0.25, 0.5], [0.75, 1.0]],
                "prompt_eval_count": 8,
                "total_duration": 2000000,
            },
        )

    client = OllamaClient(load_app_config().ollama, _test_transport=httpx.MockTransport(handler))
    try:
        result = client.embed("bge-m3:latest", ("synthetic source", "synthetic query"))
        assert result.model == "bge-m3:latest"
        assert result.embeddings == ((0.25, 0.5), (0.75, 1.0))
        assert result.prompt_tokens == 8
        assert [request.url.path for request in seen] == ["/api/version", "/api/embed"]
    finally:
        client.close()
