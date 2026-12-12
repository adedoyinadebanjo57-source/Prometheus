# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import httpx
import pytest
from pydantic import ValidationError

from prometheus.config import (
    GitHubProviderConfig,
    SearXNGProviderConfig,
    load_app_config,
    load_program_config,
)
from prometheus.database import Database
from prometheus.providers import (
    GitHubProvider,
    MissingProviderCredential,
    ProviderConfigurationError,
    ProviderHTTPClient,
    ProviderIngestionService,
    ProviderRateLimitError,
    SearchProviderDisabled,
    SearXNGProvider,
)
from prometheus.scope import create_run_snapshot

PUBLIC_IP = "93.184.216.34"
PROGRAM_PATH = "config/programs/example-program.yaml"


def test_search_provider_is_disabled_until_configured() -> None:
    settings = load_app_config().providers.search
    assert settings.enabled is False
    with pytest.raises(SearchProviderDisabled):
        SearXNGProvider.from_config(settings, http_client=None)


def test_enabled_searxng_search_parses_and_scope_filters_results(tmp_path) -> None:
    settings = SearXNGProviderConfig(
        enabled=True,
        base_url="https://search.example.test",
        max_results=10,
    )
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        return httpx.Response(
            200,
            headers={"content-type": "application/json", "x-ratelimit-limit": "100", "x-ratelimit-remaining": "99"},
            json={
                "query": "app example",
                "results": [
                    {"title": "In scope", "url": "https://app.example.test/login", "content": "login page"},
                    {"title": "Out of scope", "url": "https://outside.example.test/", "content": "other"},
                ],
            },
        )

    client = ProviderHTTPClient(
        settings.base_url,
        resolver=lambda host: [PUBLIC_IP],
        _test_transport=httpx.MockTransport(handler),
    )
    provider = SearXNGProvider(settings, client)
    program = load_program_config(PROGRAM_PATH)
    database = Database(tmp_path / "state.sqlite3")
    try:
        run_id = database.create_run(create_run_snapshot(program))
        service = ProviderIngestionService(database, run_id, create_run_snapshot(program))
        batch = service.search(provider, "app example")
        assert batch.total_count == 2
        assert len(requested) == 1

        with database.transaction() as connection:
            rows = connection.execute(
                "SELECT title, scope_decision, scope_reason FROM provider_results WHERE run_id = ? ORDER BY rank",
                (run_id,),
            ).fetchall()
            query_row = connection.execute(
                "SELECT status, response_headers_json FROM provider_queries WHERE run_id = ?",
                (run_id,),
            ).fetchone()
        assert [(row["title"], row["scope_decision"]) for row in rows] == [
            ("In scope", "allowed"),
            ("Out of scope", "blocked"),
        ]
        assert rows[1]["scope_reason"]
        assert query_row["status"] == "completed"
        assert '"x-ratelimit-remaining": "99"' in query_row["response_headers_json"]
    finally:
        database.close()
        client.close()


def test_searxng_provider_records_rate_limit_without_retry() -> None:
    settings = SearXNGProviderConfig(enabled=True, base_url="https://search.example.test")
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(429, headers={"retry-after": "60"})

    client = ProviderHTTPClient(
        settings.base_url,
        resolver=lambda host: [PUBLIC_IP],
        _test_transport=httpx.MockTransport(handler),
    )
    try:
        provider = SearXNGProvider(settings, client)
        with pytest.raises(ProviderRateLimitError):
            provider.search("query")
        with pytest.raises(ProviderRateLimitError):
            provider.search("query again")
        assert calls == 1
    finally:
        client.close()


def test_github_rate_limit_stops_provider_without_retry() -> None:
    settings = GitHubProviderConfig()
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(403, headers={"x-ratelimit-remaining": "0", "retry-after": "30"})

    client = ProviderHTTPClient(
        settings.api_base_url,
        resolver=lambda host: [PUBLIC_IP],
        _test_transport=httpx.MockTransport(handler),
    )
    try:
        provider = GitHubProvider(settings, client)
        with pytest.raises(ProviderRateLimitError):
            provider.search_code("query")
        with pytest.raises(ProviderRateLimitError):
            provider.search_code("query again")
        assert calls == 1
    finally:
        client.close()


def test_github_provider_rejects_private_dns_answers_before_http() -> None:
    settings = GitHubProviderConfig()
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(200, json={"total_count": 0, "items": []})

    client = ProviderHTTPClient(
        settings.api_base_url,
        resolver=lambda host: ["127.0.0.1"],
        _test_transport=httpx.MockTransport(handler),
    )
    try:
        with pytest.raises(ProviderConfigurationError, match="unsafe"):
            GitHubProvider(settings, client).search_code("query")
        assert calls == 0
    finally:
        client.close()


def test_github_public_code_search_never_uses_available_token(monkeypatch) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "do-not-send")
    settings = GitHubProviderConfig()
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            json={
                "total_count": 1,
                "items": [
                    {
                        "name": "client.js",
                        "path": "src/client.js",
                        "sha": "abc123",
                        "html_url": "https://github.com/example/repo/blob/abc123/src/client.js",
                        "repository": {"full_name": "example/repo"},
                    }
                ],
            },
        )

    client = ProviderHTTPClient(
        settings.api_base_url,
        resolver=lambda host: [PUBLIC_IP],
        _test_transport=httpx.MockTransport(handler),
    )
    try:
        batch = GitHubProvider(settings, client).search_code("fetch api")
        assert batch.results[0].repository_full_name == "example/repo"
        assert batch.results[0].path == "src/client.js"
        assert batch.results[0].commit_sha == "abc123"
        assert "authorization" not in requests[0].headers
        assert "do-not-send" not in batch.raw_response_json
    finally:
        client.close()


def test_private_github_search_requires_explicit_selected_repositories_and_token(monkeypatch) -> None:
    settings = GitHubProviderConfig(
        public_only=False,
        allow_selected_private_access=True,
        selected_repositories=("example/private-repo",),
    )
    calls: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            json={"total_count": 0, "items": []},
        )

    client = ProviderHTTPClient(
        settings.api_base_url,
        resolver=lambda host: [PUBLIC_IP],
        _test_transport=httpx.MockTransport(handler),
    )
    try:
        with pytest.raises(MissingProviderCredential):
            GitHubProvider(settings, client).search_code("config token")
        assert calls == []

        monkeypatch.setenv("GITHUB_TOKEN", "selected-only-token")
        batch = GitHubProvider(settings, client).search_code("config token")
        assert batch.total_count == 0
        assert len(calls) == 1
        assert "repo:example/private-repo" in calls[0].url.params["q"]
        assert calls[0].headers["authorization"] == "Bearer selected-only-token"
    finally:
        client.close()


@pytest.mark.parametrize(
    "values",
    [
        {"enabled": True},
        {"enabled": True, "base_url": "http://search.example.test"},
        {
            "public_only": False,
            "allow_selected_private_access": True,
            "selected_repositories": [],
        },
    ],
)
def test_provider_config_fails_closed_when_ambiguous(values) -> None:
    if "base_url" in values or "enabled" in values:
        with pytest.raises(ValidationError):
            SearXNGProviderConfig.model_validate(values)
    else:
        with pytest.raises(ValidationError):
            GitHubProviderConfig.model_validate(values)
