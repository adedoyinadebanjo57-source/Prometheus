# SPDX-License-Identifier: AGPL-3.0-only
"""Local Ollama API client for health, model inventory, and schema chat calls."""

from __future__ import annotations

import json
import math
import time
from collections.abc import Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

import httpx

from prometheus.config import OllamaConfig


class OllamaError(RuntimeError):
    pass


class OllamaUnavailable(OllamaError):
    pass


class OllamaRequestError(OllamaError):
    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class OllamaProtocolError(OllamaError):
    pass


@dataclass(frozen=True, slots=True)
class OllamaHealth:
    available: bool
    version: str | None = None
    error: str | None = None


@dataclass(frozen=True, slots=True)
class OllamaChatResult:
    model: str
    content: str
    ollama_version: str
    prompt_tokens: int | None
    completion_tokens: int | None
    elapsed_ms: int
    total_duration_ms: int | None
    raw_metadata: dict[str, Any]
    tool_calls: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True, slots=True)
class OllamaEmbeddingResult:
    model: str
    embeddings: tuple[tuple[float, ...], ...]
    ollama_version: str
    elapsed_ms: int
    total_duration_ms: int | None
    prompt_tokens: int | None
    load_duration_ms: int | None = None


class OllamaClient:
    """Synchronous Ollama client; calls only the configured Ollama API origin."""

    MAX_RESPONSE_BYTES = 4_000_000
    MAX_EMBEDDING_BATCH_SIZE = 128
    MAX_EMBEDDING_INPUT_BYTES = 1_000_000

    def __init__(
        self,
        config: OllamaConfig,
        *,
        timeout_seconds: float | None = None,
        _test_transport: httpx.BaseTransport | None = None,
    ) -> None:
        effective_timeout = config.timeout_seconds if timeout_seconds is None else timeout_seconds
        if not 0 < effective_timeout <= 600:
            raise ValueError("Ollama timeout must be between 0 and 600 seconds")
        self.base_url = config.base_url.rstrip("/")
        self.timeout_seconds = effective_timeout
        self._client = httpx.Client(
            base_url=self.base_url,
            transport=_test_transport,
            timeout=httpx.Timeout(effective_timeout, connect=min(5.0, effective_timeout)),
            follow_redirects=False,
            trust_env=False,
            headers={"accept": "application/json", "user-agent": "prometheus/0.1"},
        )
        self._version: str | None = None
        self._closed = False
        self._session_active = False
        self._resident_model: str | None = None
        self._session_keep_alive = 30
        self._metrics = dict(
            chat_calls=0,
            embedding_calls=0,
            model_switches=0,
            unload_calls=0,
            cleanup_failures=0,
            load_duration_ms=0,
            elapsed_ms=0,
        )

    @property
    def lifecycle_metrics(self) -> dict[str, int]:
        """Aggregate timing/counters only; never prompts, embeddings or credentials."""
        return dict(self._metrics)

    @contextmanager
    def model_session(self, *, keep_alive_seconds: int = 30):
        """Reuse one model at a time in a bounded local operation.

        Refuse pre-existing model residency rather than evict another application.
        A failed unload blocks switching. The short TTL also bounds residency if
        the process is interrupted before normal cleanup. Use a dedicated Ollama
        instance to exclude races with other clients.
        """
        if type(keep_alive_seconds) is not int or not 1 <= keep_alive_seconds <= 60:
            raise ValueError("session keep-alive must be between 1 and 60 seconds")
        if self._session_active:
            raise OllamaProtocolError("nested model sessions are not supported")
        payload = self._request_json("GET", "/api/ps")
        if not isinstance(payload.get("models"), list):
            raise OllamaProtocolError("Ollama residency response has no models list")
        if payload["models"]:
            raise OllamaRequestError("Model session requires an idle Ollama instance; retry after other work finishes")
        self._session_active = True
        self._session_keep_alive = keep_alive_seconds
        failed = False
        try:
            yield self
        except BaseException:
            failed = True
            raise
        finally:
            try:
                self._unload_session_model()
            except OllamaError:
                self._metrics["cleanup_failures"] += 1
                if not failed:
                    raise
            finally:
                self._session_active = False

    def _unload_session_model(self) -> None:
        if self._resident_model is not None:
            self._request_json(
                "POST",
                "/api/generate",
                {
                    "model": self._resident_model,
                    "keep_alive": 0,
                    "stream": False,
                },
            )
            self._metrics["unload_calls"] += 1
            payload = self._request_json("GET", "/api/ps")
            if payload.get("models") != []:
                raise OllamaRequestError("Ollama model unload was not confirmed; refusing another model load")
            self._resident_model = None

    def _keep_alive(self, model: str, requested: int | str) -> int | str:
        if not self._session_active:
            return requested
        if self._resident_model != model:
            if self._resident_model is not None:
                self._unload_session_model()
                self._metrics["model_switches"] += 1
            # Track before sending: even a timed-out inference may load a model.
            self._resident_model = model
        return self._session_keep_alive

    def _measure(self, kind: str, payload: dict, elapsed_ms: int) -> None:
        self._metrics[kind] += 1
        self._metrics["elapsed_ms"] += elapsed_ms
        self._metrics["load_duration_ms"] += _nanoseconds_to_ms(payload.get("load_duration")) or 0

    def health(self) -> OllamaHealth:
        try:
            payload = self._request_json("GET", "/api/version")
            version = payload.get("version")
            if not isinstance(version, str) or not version:
                return OllamaHealth(False, error="Ollama returned no version field")
            self._version = version
            return OllamaHealth(True, version=version)
        except OllamaError as exc:
            return OllamaHealth(False, error=str(exc))

    def list_models(self) -> tuple[str, ...]:
        payload = self._request_json("GET", "/api/tags")
        models = payload.get("models")
        if not isinstance(models, list):
            raise OllamaProtocolError("Ollama /api/tags response has no models list")
        names: list[str] = []
        for item in models:
            if not isinstance(item, dict):
                continue
            name = item.get("name") or item.get("model")
            if isinstance(name, str) and name and name not in names:
                names.append(name)
        return tuple(names)

    def chat(
        self,
        model: str,
        messages: list[dict[str, Any]],
        *,
        output_schema: dict[str, Any] | str | None = None,
        options: Mapping[str, int | float | str | bool],
        keep_alive: int | str = 0,
        tools: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
        think: bool | None = None,
    ) -> OllamaChatResult:
        if not model.strip():
            raise ValueError("model name cannot be empty")
        if not messages or any(not _valid_chat_message(item) for item in messages):
            raise ValueError("chat messages must use supported roles and valid tool-call fields")
        if output_schema is not None and tools:
            raise ValueError("structured format and tool schemas must be requested in separate chat calls")
        if think is not None and type(think) is not bool:
            raise ValueError("think must be a boolean when specified")
        if any(
            not isinstance(tool, dict)
            or tool.get("type") != "function"
            or not isinstance(tool.get("function"), dict)
            or not isinstance(tool["function"].get("name"), str)
            or not isinstance(tool["function"].get("parameters"), dict)
            for tool in tools
        ):
            raise ValueError("tool definitions must use Ollama function schemas")
        if self._version is None:
            health = self.health()
            if not health.available or not health.version:
                raise OllamaUnavailable(health.error or "Ollama health check failed")
        body: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "stream": False,
            "options": dict(options),
            "keep_alive": self._keep_alive(model, keep_alive),
        }
        if output_schema is not None:
            body["format"] = output_schema
        if tools:
            body["tools"] = list(tools)
        if think is not None:
            body["think"] = think
        started = time.perf_counter()
        payload = self._request_json("POST", "/api/chat", body)
        elapsed_ms = max(0, int((time.perf_counter() - started) * 1000))
        self._measure("chat_calls", payload, elapsed_ms)
        message = payload.get("message")
        if not isinstance(message, dict):
            raise OllamaProtocolError("Ollama chat response has no message object")
        content = message.get("content", "")
        tool_calls = message.get("tool_calls", [])
        if not isinstance(content, str):
            raise OllamaProtocolError("Ollama chat message content must be a string")
        if not isinstance(tool_calls, list) or any(not _valid_tool_call(item) for item in tool_calls):
            raise OllamaProtocolError("Ollama chat response contains invalid tool calls")
        return OllamaChatResult(
            model=str(payload.get("model") or model),
            content=content,
            ollama_version=self._version or "unknown",
            prompt_tokens=_optional_int(payload.get("prompt_eval_count")),
            completion_tokens=_optional_int(payload.get("eval_count")),
            elapsed_ms=elapsed_ms,
            total_duration_ms=_nanoseconds_to_ms(payload.get("total_duration")),
            raw_metadata={
                key: payload[key]
                for key in (
                    "created_at",
                    "done",
                    "done_reason",
                    "load_duration",
                    "prompt_eval_duration",
                    "eval_duration",
                    "total_duration",
                )
                if key in payload
            },
            tool_calls=tuple(tool_calls),
        )

    def embed(
        self,
        model: str,
        inputs: str | tuple[str, ...] | list[str],
        *,
        keep_alive: int | str = 0,
    ) -> OllamaEmbeddingResult:
        """Create bounded embeddings through Ollama's dedicated embedding API."""
        if not model.strip():
            raise ValueError("embedding model name cannot be empty")
        normalized = (inputs,) if isinstance(inputs, str) else tuple(inputs)
        if (
            not normalized
            or len(normalized) > self.MAX_EMBEDDING_BATCH_SIZE
            or any(not isinstance(item, str) or not item.strip() for item in normalized)
        ):
            raise ValueError("embedding input must contain 1–128 non-empty strings")
        if sum(len(item.encode("utf-8")) for item in normalized) > self.MAX_EMBEDDING_INPUT_BYTES:
            raise ValueError("embedding batch exceeds the configured byte limit")
        if self._version is None:
            health = self.health()
            if not health.available or not health.version:
                raise OllamaUnavailable(health.error or "Ollama health check failed")
        started = time.perf_counter()
        payload = self._request_json(
            "POST",
            "/api/embed",
            {
                "model": model,
                "input": list(normalized),
                "truncate": False,
                "keep_alive": self._keep_alive(model, keep_alive),
            },
        )
        elapsed_ms = max(0, int((time.perf_counter() - started) * 1000))
        self._measure("embedding_calls", payload, elapsed_ms)
        response_model = payload.get("model")
        if response_model is not None and response_model != model:
            raise OllamaProtocolError("Ollama returned embeddings from a different model")
        raw_vectors = payload.get("embeddings")
        if not isinstance(raw_vectors, list) or len(raw_vectors) != len(normalized):
            raise OllamaProtocolError("Ollama returned an invalid embedding batch")
        vectors: list[tuple[float, ...]] = []
        dimensions: int | None = None
        for raw_vector in raw_vectors:
            if not isinstance(raw_vector, list) or not raw_vector:
                raise OllamaProtocolError("Ollama returned an empty embedding vector")
            if any(type(value) not in {int, float} or not math.isfinite(value) for value in raw_vector):
                raise OllamaProtocolError("Ollama embedding contains an invalid numeric value")
            if dimensions is None:
                dimensions = len(raw_vector)
            if len(raw_vector) != dimensions:
                raise OllamaProtocolError("Ollama embedding dimensions changed within one batch")
            vectors.append(tuple(float(value) for value in raw_vector))
        return OllamaEmbeddingResult(
            model=model,
            embeddings=tuple(vectors),
            ollama_version=self._version or "unknown",
            elapsed_ms=elapsed_ms,
            total_duration_ms=_nanoseconds_to_ms(payload.get("total_duration")),
            prompt_tokens=_optional_int(payload.get("prompt_eval_count")),
            load_duration_ms=_nanoseconds_to_ms(payload.get("load_duration")),
        )

    def _request_json(self, method: str, path: str, body: dict | None = None) -> dict:
        if self._closed:
            raise OllamaUnavailable("Ollama client is closed")
        try:
            with self._client.stream(method, path, json=body) as response:
                if response.status_code < 200 or response.status_code >= 300:
                    error_body = _read_limited(response, min(self.MAX_RESPONSE_BYTES, 8192)).decode(
                        "utf-8", errors="replace"
                    )
                    raise OllamaRequestError(
                        f"Ollama returned HTTP {response.status_code}: {error_body[:500]}",
                        status_code=response.status_code,
                    )
                if "application/json" not in response.headers.get("content-type", "").lower():
                    raise OllamaProtocolError("Ollama returned a non-JSON response")
                raw = _read_limited(response, self.MAX_RESPONSE_BYTES)
        except OllamaError:
            raise
        except httpx.ReadTimeout as exc:
            raise OllamaUnavailable(
                f"Ollama did not return a response within {self.timeout_seconds:g} seconds; "
                "check model loading and available memory"
            ) from exc
        except httpx.HTTPError as exc:
            raise OllamaUnavailable(f"Ollama API request failed: {type(exc).__name__}") from exc
        try:
            payload = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise OllamaProtocolError("Ollama returned malformed JSON") from exc
        if not isinstance(payload, dict):
            raise OllamaProtocolError("Ollama returned a JSON value instead of an object")
        return payload

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._client.close()

    def __enter__(self) -> OllamaClient:
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()


def _read_limited(response: httpx.Response, maximum: int) -> bytes:
    announced = response.headers.get("content-length")
    if announced and announced.isdecimal() and int(announced) > maximum:
        raise OllamaProtocolError(f"Ollama response exceeds {maximum} bytes")
    output = bytearray()
    for chunk in response.iter_bytes():
        output.extend(chunk)
        if len(output) > maximum:
            raise OllamaProtocolError(f"Ollama response exceeds {maximum} bytes")
    return bytes(output)


def _valid_tool_call(value: object) -> bool:
    if not isinstance(value, dict):
        return False
    function = value.get("function")
    return (
        isinstance(function, dict)
        and isinstance(function.get("name"), str)
        and isinstance(function.get("arguments"), dict)
    )


def _valid_chat_message(value: object) -> bool:
    if not isinstance(value, dict) or value.get("role") not in {"system", "user", "assistant", "tool"}:
        return False
    role = value["role"]
    content = value.get("content", "")
    if not isinstance(content, str):
        return False
    if role == "tool" and not isinstance(value.get("tool_name"), str):
        return False
    if role == "assistant" and "tool_calls" in value:
        calls = value["tool_calls"]
        if not isinstance(calls, list) or any(not _valid_tool_call(item) for item in calls):
            return False
    return bool(content) or role == "assistant" and bool(value.get("tool_calls"))


def _optional_int(value) -> int | None:
    return value if type(value) is int and value >= 0 else None


def _nanoseconds_to_ms(value) -> int | None:
    return max(0, int(value // 1_000_000)) if type(value) is int and value >= 0 else None
