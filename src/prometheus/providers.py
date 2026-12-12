# SPDX-License-Identifier: AGPL-3.0-only
"""Explicitly configured passive-search providers with pinned outbound HTTP."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol
from urllib.parse import urlsplit, urlunsplit

import httpx

from prometheus.config import GitHubProviderConfig, SearXNGProviderConfig
from prometheus.database import Database
from prometheus.network import (
    _EXCLUDED_RANGES_EXTENSION,
    _MAX_BYTES_EXTENSION,
    _PINNED_ADDRESSES_EXTENSION,
    _TIMEOUT_EXTENSION,
    PinnedHTTPTransport,
    ResponseTooLarge,
)
from prometheus.scope import RunScopeSnapshot, ScopeViolation, redact_url_for_log, validate_public_addresses

_URL_PATTERN = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)


def _safe_raw_json(payload, *, secret: str | None = None) -> str:
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True)
    raw = _URL_PATTERN.sub(lambda match: redact_url_for_log(match.group(0)), raw)
    return raw.replace(secret, "[REDACTED]") if secret else raw


def _redact_text_urls(value: str | None) -> str | None:
    if value is None:
        return None
    return _URL_PATTERN.sub(lambda match: redact_url_for_log(match.group(0)), value)


def _provider_rate_headers(headers: httpx.Headers) -> dict[str, str]:
    allowed = {
        "x-ratelimit-limit",
        "x-ratelimit-remaining",
        "x-ratelimit-reset",
        "retry-after",
        "ratelimit-limit",
        "ratelimit-remaining",
        "ratelimit-reset",
    }
    return {name.lower(): headers[name] for name in allowed if name in headers}


class SearchProviderDisabled(RuntimeError):
    pass


class MissingProviderCredential(RuntimeError):
    pass


class ProviderRateLimitError(RuntimeError):
    def __init__(self, message: str, response_headers: dict[str, str] | None = None) -> None:
        super().__init__(message)
        self.response_headers = response_headers or {}


class ProviderConfigurationError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class ProviderResult:
    title: str
    url: str | None = None
    snippet: str | None = None
    repository_full_name: str | None = None
    path: str | None = None
    commit_sha: str | None = None
    provenance: dict | None = None


@dataclass(frozen=True, slots=True)
class ProviderBatch:
    total_count: int
    results: tuple[ProviderResult, ...]
    raw_response_json: str
    response_headers: dict[str, str] = field(default_factory=dict)


class SearchProvider(Protocol):
    name: str

    def search(self, query: str) -> ProviderBatch: ...


class ProviderHTTPClient:
    """GET-only provider client with configured-origin checks and DNS pinning."""

    def __init__(
        self,
        base_url: str,
        *,
        resolver: Callable[[str], tuple[str, ...] | list[str]] | None = None,
        _test_transport: httpx.BaseTransport | None = None,
        timeout_seconds: float = 15,
        maximum_response_bytes: int = 2_000_000,
        allow_private_addresses: bool = False,
    ) -> None:
        parsed = urlsplit(base_url)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ProviderConfigurationError("provider endpoint must be an HTTP(S) origin without credentials")
        try:
            selected_port = parsed.port
        except ValueError as exc:
            raise ProviderConfigurationError("provider endpoint has an invalid port") from exc
        if selected_port is not None and not 1 <= selected_port <= 65535:
            raise ProviderConfigurationError("provider endpoint port is invalid")
        if parsed.scheme == "http":
            try:
                loopback = ipaddress.ip_address(parsed.hostname).is_loopback
            except ValueError:
                loopback = parsed.hostname.lower() == "localhost"
            if not loopback:
                raise ProviderConfigurationError("unencrypted provider HTTP is limited to loopback")
        self.base_url = base_url.rstrip("/")
        self._parsed = parsed
        self._resolver = resolver
        self._transport = _test_transport if _test_transport is not None else PinnedHTTPTransport()
        self._client = httpx.Client(
            transport=self._transport, timeout=timeout_seconds, follow_redirects=False, trust_env=False
        )
        self.timeout_seconds = timeout_seconds
        self.maximum_response_bytes = maximum_response_bytes
        self.allow_private_addresses = allow_private_addresses
        self._closed = False

    def get(
        self,
        path: str,
        *,
        params: dict | None = None,
        headers: dict[str, str] | None = None,
        allow_authorization: bool = False,
    ) -> httpx.Response:
        if self._closed:
            raise RuntimeError("provider HTTP client is closed")
        if path.startswith(("http://", "https://")):
            target = urlsplit(path)
            if (target.scheme, target.hostname, target.port) != (
                self._parsed.scheme,
                self._parsed.hostname,
                self._parsed.port,
            ):
                raise ProviderConfigurationError("provider request attempted to leave its configured origin")
            url = path
        else:
            base_path = self._parsed.path.rstrip("/")
            suffix = "/" + path.lstrip("/")
            authority = self._parsed.netloc
            url = urlunsplit((self._parsed.scheme, authority, base_path + suffix, "", ""))
        host = self._parsed.hostname
        if self._resolver is None:
            import socket

            try:
                addresses = tuple(
                    sorted(
                        {row[4][0].split("%", 1)[0] for row in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)}
                    )
                )
            except OSError as exc:
                raise ProviderConfigurationError(f"provider DNS resolution failed: {exc}") from exc
        else:
            addresses = tuple(self._resolver(host))
        try:
            parsed_addresses = [ipaddress.ip_address(address.split("%", 1)[0]) for address in addresses]
        except ValueError as exc:
            raise ProviderConfigurationError("provider DNS returned an invalid address") from exc
        if self._parsed.scheme == "http" and (
            not parsed_addresses or not all(address.is_loopback for address in parsed_addresses)
        ):
            raise ProviderConfigurationError("unencrypted provider HTTP must resolve only to loopback addresses")
        all_global = bool(parsed_addresses) and all(address.is_global for address in parsed_addresses)
        all_local = bool(parsed_addresses) and all(
            not address.is_global and (address.is_private or address.is_loopback or address.is_link_local)
            for address in parsed_addresses
        )
        if not all_global and not (self.allow_private_addresses and all_local):
            raise ProviderConfigurationError("provider DNS returned mixed or unsafe address classes")
        pinned = validate_public_addresses(host, addresses, private_lab=all_local)
        request_headers = dict(headers or {})
        allowed_headers = {"accept", "accept-language", "user-agent", "x-github-api-version"}
        if allow_authorization:
            allowed_headers.add("authorization")
        for name, value in request_headers.items():
            if name.lower() not in allowed_headers:
                raise ProviderConfigurationError(f"provider header {name!r} is not permitted")
            if not isinstance(value, str) or "\r" in value or "\n" in value:
                raise ProviderConfigurationError("provider header values must be strings without line breaks")
        if not allow_authorization and any(name.lower() == "authorization" for name in request_headers):
            raise ProviderConfigurationError("authorization requires explicit selected-provider permission")
        request = httpx.Request(
            "GET",
            url,
            params=params,
            headers=request_headers,
            extensions={
                _PINNED_ADDRESSES_EXTENSION: pinned,
                _TIMEOUT_EXTENSION: self.timeout_seconds,
                _MAX_BYTES_EXTENSION: self.maximum_response_bytes,
                _EXCLUDED_RANGES_EXTENSION: (),
                "prometheus_private_lab": all_local,
                "prometheus_allow_authorization": allow_authorization,
            },
        )
        response = self._client.send(request, follow_redirects=False, stream=True)
        if response.status_code in {301, 302, 303, 307, 308}:
            location = response.headers.get("location", "")
            response.close()
            raise ProviderConfigurationError(f"provider redirects are not followed: {redact_url_for_log(location)}")
        if response.headers.get("content-encoding", "identity").lower() not in {"", "identity"}:
            response.close()
            raise ProviderConfigurationError("compressed provider responses are rejected")
        response.read()
        if len(response.content) > self.maximum_response_bytes:
            response.close()
            raise ResponseTooLarge(f"provider response exceeds {self.maximum_response_bytes} bytes")
        return response

    def close(self) -> None:
        self._closed = True
        self._client.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.close()


class SearXNGProvider:
    name = "searxng"

    def __init__(
        self,
        config: SearXNGProviderConfig,
        http_client: ProviderHTTPClient,
        *,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if not config.enabled or not config.base_url:
            raise SearchProviderDisabled("SearXNG search is disabled until an endpoint is configured")
        if http_client.base_url != config.base_url:
            raise ProviderConfigurationError("SearXNG client origin does not match its configured base_url")
        self.config = config
        self.http_client = http_client
        self.sleep = sleep
        self._rate_limited = False

    @classmethod
    def from_config(cls, config: SearXNGProviderConfig, http_client: ProviderHTTPClient | None):
        if not config.enabled or not config.base_url:
            raise SearchProviderDisabled("SearXNG search is disabled until an endpoint is configured")
        if http_client is None:
            raise ProviderConfigurationError("an explicitly configured provider HTTP client is required")
        return cls(config, http_client)

    def search(self, query: str) -> ProviderBatch:
        if self._rate_limited:
            raise ProviderRateLimitError("SearXNG provider is stopped after a rate-limit response")
        last_error: Exception | None = None
        for attempt in range(self.config.retry_attempts):
            try:
                response = self.http_client.get(
                    "/search",
                    params={"q": query, "format": "json", "categories": "general"},
                    headers={"accept": "application/json", "user-agent": "prometheus/0.1"},
                )
                if response.status_code == 429:
                    self._rate_limited = True
                    raise ProviderRateLimitError(
                        "SearXNG returned HTTP 429; no retry was attempted",
                        _provider_rate_headers(response.headers),
                    )
                if response.status_code == 403:
                    raise ProviderConfigurationError(
                        "SearXNG rejected JSON search; enable the JSON format in the configured instance"
                    )
                if response.status_code >= 500 and attempt + 1 < self.config.retry_attempts:
                    self.sleep(0.25 * (attempt + 1))
                    continue
                if response.status_code >= 400:
                    raise ProviderConfigurationError(f"SearXNG returned HTTP {response.status_code}")
                payload = response.json()
                results = tuple(
                    ProviderResult(
                        title=_redact_text_urls(str(item.get("title") or "")) or "",
                        url=str(item.get("url") or ""),
                        snippet=_redact_text_urls(str(item.get("content") or item.get("snippet") or "")),
                        provenance={
                            "provider": self.name,
                            "engine": item.get("engine"),
                            "category": item.get("category"),
                        },
                    )
                    for item in payload.get("results", [])[: self.config.max_results]
                    if isinstance(item, dict)
                )
                return ProviderBatch(
                    len(payload.get("results", [])),
                    results,
                    _safe_raw_json(payload),
                    _provider_rate_headers(response.headers),
                )
            except ProviderRateLimitError:
                raise
            except (httpx.TransportError, httpx.TimeoutException) as exc:
                last_error = exc
                if attempt + 1 >= self.config.retry_attempts:
                    break
                self.sleep(0.25 * (attempt + 1))
        if last_error:
            raise ProviderConfigurationError(
                f"SearXNG request failed after bounded retries: {last_error}"
            ) from last_error
        raise ProviderConfigurationError("SearXNG request did not produce a response")


class GitHubProvider:
    name = "github"

    def __init__(self, config: GitHubProviderConfig, http_client: ProviderHTTPClient) -> None:
        parsed = urlsplit(http_client.base_url)
        if (
            parsed.scheme != "https"
            or parsed.hostname != "api.github.com"
            or parsed.path not in {"", "/"}
            or parsed.port not in {None, 443}
        ):
            raise ProviderConfigurationError("GitHub provider requires the official HTTPS API origin")
        self.config = config
        self.http_client = http_client
        self._rate_limited = False

    def search_code(self, query: str) -> ProviderBatch:
        if self._rate_limited:
            raise ProviderRateLimitError("GitHub provider is stopped after a rate-limit response")
        if not self.config.enabled:
            raise SearchProviderDisabled("GitHub provider is disabled in configuration")
        auth: dict[str, str] = {}
        selected_queries = [query]
        if not self.config.public_only:
            if not self.config.allow_selected_private_access or not self.config.selected_repositories:
                raise ProviderConfigurationError("private GitHub access requires an explicit repository allowlist")
            token = os.environ.get(self.config.token_env)
            if not token:
                raise MissingProviderCredential(
                    f"set {self.config.token_env} in the environment for explicitly selected repository access"
                )
            auth = {"authorization": f"Bearer {token}"}
            safe_terms = re.sub(r"(?i)(?<!\S)repo:[^\s]+", " ", query).strip()
            if not safe_terms:
                raise ProviderConfigurationError("private repository search requires search terms")
            selected_queries = [f"{safe_terms} repo:{repo}" for repo in self.config.selected_repositories]

        results: list[ProviderResult] = []
        raw_items: list[dict] = []
        total_count = 0
        response_headers: dict[str, str] = {}
        for selected_query in selected_queries:
            response = self.http_client.get(
                "/search/code",
                params={"q": selected_query, "per_page": self.config.max_results},
                headers={
                    "accept": "application/vnd.github+json",
                    "x-github-api-version": "2022-11-28",
                    "user-agent": "prometheus/0.1",
                    **auth,
                },
                allow_authorization=bool(auth),
            )
            response_headers = _provider_rate_headers(response.headers)
            if (
                response.status_code == 429
                or response.headers.get("retry-after")
                or (response.status_code == 403 and response.headers.get("x-ratelimit-remaining") == "0")
            ):
                self._rate_limited = True
                raise ProviderRateLimitError(
                    "GitHub API rate limit exhausted; further requests stopped", response_headers
                )
            if response.status_code >= 400:
                raise ProviderConfigurationError(f"GitHub API returned HTTP {response.status_code}")
            payload = response.json()
            total_count += int(payload.get("total_count", 0))
            for item in payload.get("items", [])[: self.config.max_results]:
                if not isinstance(item, dict):
                    continue
                repo = item.get("repository") or {}
                results.append(
                    ProviderResult(
                        title=f"{repo.get('full_name', 'unknown')}/{item.get('path', item.get('name', 'file'))}",
                        url=item.get("html_url"),
                        snippet=None,
                        repository_full_name=repo.get("full_name"),
                        path=item.get("path"),
                        commit_sha=item.get("sha"),
                        provenance={"provider": self.name, "query": selected_query, "html_url": item.get("html_url")},
                    )
                )
            raw_items.append(payload)
        raw_json = _safe_raw_json(
            raw_items[0] if len(raw_items) == 1 else raw_items,
            secret=next(iter(auth.values()), "").removeprefix("Bearer ") or None,
        )
        return ProviderBatch(total_count, tuple(results[: self.config.max_results]), raw_json, response_headers)

    def search(self, query: str) -> ProviderBatch:
        """Satisfy the shared search-provider interface with code search."""
        return self.search_code(query)


class ProviderIngestionService:
    """Combine configured passive providers without treating results as scope."""

    def __init__(self, database: Database, run_id: str, snapshot: RunScopeSnapshot) -> None:
        self.database = database
        self.run_id = run_id
        self.snapshot = snapshot

    def search(self, provider: SearchProvider, query: str) -> ProviderBatch:
        query_id = self.database.begin_provider_query(self.run_id, self.snapshot.scope_hash, provider.name, query)
        try:
            batch = provider.search(query)
            rows = []
            for result in batch.results:
                if provider.name == "github":
                    decision, reason = (
                        "reference_only",
                        "repository search results are references, never target authorization",
                    )
                else:
                    try:
                        self.snapshot.check_url(result.url or "")
                        decision, reason = "allowed", None
                    except ScopeViolation as exc:
                        decision, reason = "blocked", str(exc)
                rows.append(
                    {
                        "title": _redact_text_urls(result.title) or "",
                        "url": redact_url_for_log(result.url) if result.url else None,
                        "snippet": _redact_text_urls(result.snippet),
                        "repository_full_name": result.repository_full_name,
                        "path": result.path,
                        "commit_sha": result.commit_sha,
                        "scope_decision": decision,
                        "scope_reason": reason,
                        "provenance": result.provenance or {"provider": provider.name},
                    }
                )
            self.database.save_provider_results(query_id, self.run_id, self.snapshot.scope_hash, rows)
            self.database.finish_provider_query(
                query_id,
                status="completed",
                result_count=batch.total_count,
                raw_response_json=batch.raw_response_json,
                response_headers=batch.response_headers,
            )
            return batch
        except ProviderRateLimitError as exc:
            self.database.finish_provider_query(
                query_id, status="rate_limited", response_headers=exc.response_headers, error=str(exc)
            )
            raise
        except Exception as exc:
            self.database.finish_provider_query(query_id, status="failed", error=f"{type(exc).__name__}: {exc}")
            raise
