# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded out-of-band callback observation.

This is not target traffic: it polls the operator-owned callback service that the
target is expected to contact. It never follows redirects, ignores proxy
environment settings, reads at most 64 KiB, and treats the probe token as the
only match criterion.

The callback service is the one documented exception to the single scope-aware
client rule: it is not the assessed target, so it cannot be checked against the
target scope. Instead every URL must share the exact origin (scheme, host and
port) of the operator-configured callback base URL; anything else is rejected.
"""

from __future__ import annotations

import json
from urllib.parse import urlsplit

import httpx

from prometheus.verification.models import CallbackProfile

_MAX_BYTES = 65_536


class CallbackOriginError(ValueError):
    """Raised when a callback URL leaves the operator-configured origin."""


def _origin(url: str) -> tuple[str, str, int]:
    parsed = urlsplit(url)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise CallbackOriginError("callback URL must be an HTTP(S) origin without credentials")
    try:
        port = parsed.port
    except ValueError as exc:
        raise CallbackOriginError("callback URL has an invalid port") from exc
    return parsed.scheme, parsed.hostname.casefold(), port or (443 if parsed.scheme == "https" else 80)


def _approved_poll_url(callback: CallbackProfile) -> str | None:
    """Return the poll URL only when it shares the configured callback origin."""
    if not callback.poll_url:
        return None
    if _origin(callback.poll_url) != _origin(callback.base_url):
        raise CallbackOriginError("callback poll URL must use the configured callback origin")
    return callback.poll_url


def _client(*, timeout_seconds: float, transport: httpx.BaseTransport | None = None) -> httpx.Client:
    return httpx.Client(
        follow_redirects=False,
        timeout=timeout_seconds,
        trust_env=False,
        transport=transport,
    )


def _hits_from_payload(payload: str, token: str) -> tuple[str, ...]:
    try:
        decoded = json.loads(payload)
    except (TypeError, ValueError):
        decoded = None
    candidates: list[str] = []
    if isinstance(decoded, list):
        for item in decoded:
            if isinstance(item, dict):
                candidates.extend(str(value) for value in item.values())
            else:
                candidates.append(str(item))
    elif isinstance(decoded, dict):
        for value in decoded.values():
            if isinstance(value, list):
                candidates.extend(str(item) for item in value)
            else:
                candidates.append(str(value))
    else:
        candidates.append(payload)
    return tuple(text for text in candidates if token in text)


def _fetch(
    callback: CallbackProfile,
    *,
    timeout_seconds: float,
    transport: httpx.BaseTransport | None = None,
) -> str | None:
    url = _approved_poll_url(callback)
    if url is None:
        return None
    try:
        with (
            _client(timeout_seconds=timeout_seconds, transport=transport) as client,
            client.stream("GET", url, headers={"Accept": "application/json"}) as response,
        ):
            if response.status_code != 200:
                return None
            chunks: list[bytes] = []
            total = 0
            for chunk in response.iter_bytes():
                remaining = _MAX_BYTES - total
                if remaining <= 0:
                    break
                chunks.append(chunk[:remaining])
                total += min(len(chunk), remaining)
    except httpx.HTTPError:
        return None
    return b"".join(chunks).decode("utf-8", errors="replace")


def poll(
    callback: CallbackProfile,
    *,
    timeout_seconds: float = 3.0,
    transport: httpx.BaseTransport | None = None,
) -> tuple[str, ...]:
    """Return callback records that contain the probe token."""
    payload = _fetch(callback, timeout_seconds=timeout_seconds, transport=transport)
    if payload is None:
        return ()
    return _hits_from_payload(payload, callback.token)


def self_check(
    callback: CallbackProfile,
    *,
    timeout_seconds: float = 3.0,
    transport: httpx.BaseTransport | None = None,
) -> bool:
    """Confirm the poller can see a fresh request before absence is trusted.

    The self-check marker is the probe token reversed, so a successful
    self-check record can never be mistaken for a target-triggered hit.
    """
    try:
        if _approved_poll_url(callback) is None:
            return False
        marker = "selfcheck-" + callback.token[::-1]
        with _client(timeout_seconds=timeout_seconds, transport=transport) as client:
            client.get(f"{callback.base_url.rstrip('/')}/{marker}")
    except (CallbackOriginError, httpx.HTTPError):
        return False
    payload = _fetch(callback, timeout_seconds=timeout_seconds, transport=transport)
    if payload is None:
        return False
    return bool(_hits_from_payload(payload, marker))
