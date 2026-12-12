# SPDX-License-Identifier: AGPL-3.0-only
"""A learning-page import cannot escape its one-URL, public-HTTPS boundary."""

import httpx
import pytest

from prometheus.knowledge_base.url import KnowledgeURLImportError, fetch_public_page
from prometheus.scope import ScopeViolation

PUBLIC_IP = ("93.184.216.34",)
PAGE = "https://docs.example.test/lesson"


def test_exact_https_html_page_is_fetched_once_with_audit_events() -> None:
    events = []
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            headers={"content-type": "text/html; charset=utf-8"},
            text="<h1>Lesson</h1><p>Check authorization.</p>",
            request=request,
        )
    )
    page = fetch_public_page(
        PAGE,
        observer=events.append,
        resolver=lambda _host: PUBLIC_IP,
        transport=transport,
    )
    assert page.source_url == PAGE
    assert page.extension == ".html"
    assert b"Check authorization" in page.content
    assert any(event.stage == "completed" for event in events)


def test_private_dns_answer_blocks_before_transport() -> None:
    contacted = []
    transport = httpx.MockTransport(lambda request: contacted.append(request) or httpx.Response(200))
    with pytest.raises(ScopeViolation, match="non-public"):
        fetch_public_page(
            PAGE,
            observer=lambda _event: None,
            resolver=lambda _host: ("127.0.0.1",),
            transport=transport,
        )
    assert not contacted


def test_redirect_and_non_https_url_are_rejected() -> None:
    events = []
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            302,
            headers={"location": "https://elsewhere.example.test/"},
            request=request,
        )
    )
    with pytest.raises(KnowledgeURLImportError, match="redirect"):
        fetch_public_page(
            PAGE,
            observer=events.append,
            resolver=lambda _host: PUBLIC_IP,
            transport=transport,
        )
    with pytest.raises(KnowledgeURLImportError, match="HTTPS"):
        fetch_public_page("http://docs.example.test/lesson", observer=events.append)


def test_unsupported_content_type_is_rejected() -> None:
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            headers={"content-type": "application/octet-stream"},
            content=b"binary",
            request=request,
        )
    )
    with pytest.raises(Exception, match="content type|Content type|MIME"):
        fetch_public_page(
            PAGE,
            observer=lambda _event: None,
            resolver=lambda _host: PUBLIC_IP,
            transport=transport,
        )
