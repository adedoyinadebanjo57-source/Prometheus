# SPDX-License-Identifier: AGPL-3.0-only
"""Canonical URL and endpoint normalization with retained source mappings."""

from __future__ import annotations

from urllib.parse import parse_qsl, urlsplit

from prometheus.extraction import Endpoint
from prometheus.models import EndpointRecord, normalize_artifact_url
from prometheus.scope import RunScopeSnapshot, ScopeViolation


def canonicalize_endpoint(
    endpoint: Endpoint,
    *,
    endpoint_id: str,
    run_id: str,
    scope_hash: str,
    source_artifact_id: str | None,
    source_url: str,
    snapshot: RunScopeSnapshot,
) -> EndpointRecord:
    mapping = normalize_artifact_url(endpoint.url)
    normalized = mapping.normalized_url
    parsed = urlsplit(normalized)
    try:
        snapshot.check_url(normalized)
        in_scope, reason = True, None
    except ScopeViolation as exc:
        in_scope, reason = False, str(exc)
    method = endpoint.method.upper() if endpoint.method else None
    allowed_methods = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
    if method not in allowed_methods:
        method = None
    names = tuple(
        dict.fromkeys(
            (
                *endpoint.parameter_names,
                *(key for key, _ in parse_qsl(parsed.query, keep_blank_values=True)),
            )
        )
    )
    return EndpointRecord(
        endpoint_id=endpoint_id,
        run_id=run_id,
        scope_hash=scope_hash,
        source_artifact_id=source_artifact_id,
        source_url=source_url,
        original_url=mapping.original_url,
        normalized_url=normalized,
        path=parsed.path or "/",
        method=method,
        parameter_names=names,
        discovery_method=endpoint.discovery_method,
        confidence=endpoint.confidence,
        in_scope=in_scope,
        scope_reason=reason,
        source_line=endpoint.source_line,
        source_byte=endpoint.source_byte,
    )
