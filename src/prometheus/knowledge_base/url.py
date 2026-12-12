# SPDX-License-Identifier: AGPL-3.0-only
"""One-page educational source fetch through the existing scoped HTTP client."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import date
from urllib.parse import urlsplit

import httpx

from prometheus.config import (
    ActivityConfig,
    ExecutionPolicyConfig,
    ExecutionPolicyLimits,
    LimitsConfig,
    ProgramConfig,
    ScopeConfig,
)
from prometheus.network import RequestEvent, ScopeAwareClient
from prometheus.scope import ScopeViolation, create_run_snapshot, normalize_url


class KnowledgeURLImportError(ValueError):
    """An educational URL cannot be safely or faithfully imported."""


@dataclass(frozen=True, slots=True)
class FetchedKnowledgePage:
    source_url: str
    extension: str
    content: bytes


_EXTENSIONS = {
    "text/html": ".html",
    "application/xhtml+xml": ".html",
    "text/plain": ".txt",
    "text/markdown": ".md",
    "application/pdf": ".pdf",
}


def fetch_public_page(
    url: str,
    *,
    observer: Callable[[RequestEvent], None],
    max_bytes: int = 5_000_000,
    resolver: Callable[[str], tuple[str, ...] | list[str]] | None = None,
    transport: httpx.BaseTransport | None = None,
) -> FetchedKnowledgePage:
    """Fetch only the selected public HTTPS page, with no redirect or crawl."""
    normalized = normalize_url(url)
    parsed = urlsplit(url)
    if normalized.scheme != "https" or normalized.port != 443:
        raise KnowledgeURLImportError("knowledge URL import requires public HTTPS on port 443")
    if parsed.query or parsed.fragment:
        raise KnowledgeURLImportError("knowledge URL import does not accept queries or fragments")
    if not 1 <= max_bytes <= 25_000_000:
        raise KnowledgeURLImportError("knowledge URL byte cap is outside the supported range")
    digest = hashlib.sha256(normalized.url.encode("utf-8")).hexdigest()[:16]
    policy_limits = ExecutionPolicyLimits(
        max_requests_per_run=1,
        max_response_bytes=max_bytes,
        max_crawl_depth=0,
    )
    program = ProgramConfig(
        program_id=f"knowledge-{digest}",
        program_name="One-page knowledge import",
        program_url=normalized.url,
        authorization_reference="Operator confirmed local educational-source use",
        reviewed_at=date.today(),
        reviewed_by="local-operator",
        scope=ScopeConfig(
            in_scope_hosts=(normalized.host,),
            permitted_schemes=("https",),
            permitted_ports=(443,),
            path_allowlist=(normalized.path,),
        ),
        activity=ActivityConfig(
            rules_of_engagement="One GET for this operator-selected educational source only",
            prohibited_categories=("active_security_testing",),
        ),
        limits=LimitsConfig(
            requests_per_second=1.0,
            concurrency=1,
            maximum_requests=1,
            maximum_response_bytes=max_bytes,
            maximum_crawl_depth=0,
            request_timeout_seconds=15.0,
            allowed_content_types=tuple(_EXTENSIONS),
        ),
        execution_policy=ExecutionPolicyConfig(limits=policy_limits),
    )
    snapshot = create_run_snapshot(program)
    try:
        with ScopeAwareClient(
            snapshot,
            resolver=resolver,
            _test_transport=transport,
            max_redirects=0,
            request_observer=observer,
        ) as client:
            response = client.get(normalized.url)
    except ScopeViolation as exc:
        if "redirect" in str(exc).lower():
            raise KnowledgeURLImportError("knowledge URL redirects are not allowed") from exc
        raise
    if response.status_code != 200:
        raise KnowledgeURLImportError(f"knowledge URL returned HTTP {response.status_code}")
    media_type = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    extension = _EXTENSIONS.get(media_type)
    if extension is None:
        raise KnowledgeURLImportError("knowledge URL returned an unsupported content type")
    return FetchedKnowledgePage(normalized.url, extension, response.content)
