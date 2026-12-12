# SPDX-License-Identifier: AGPL-3.0-only
"""Callback polling stays on the operator-configured origin and stays bounded."""

import httpx
import pytest

from prometheus.verification.callback import CallbackOriginError, poll, self_check
from prometheus.verification.models import CallbackProfile

BASE = "https://callback.example.test"


def _profile(poll_url: str | None = f"{BASE}/poll") -> CallbackProfile:
    return CallbackProfile(base_url=BASE, token="probe-token", poll_url=poll_url)


def _refuse(request: httpx.Request) -> httpx.Response:
    raise AssertionError(f"unexpected callback request to {request.url}")


def test_poll_accepts_a_path_on_the_configured_origin() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(200, json=["record probe-token"])

    assert poll(_profile(), transport=httpx.MockTransport(handler)) == ("record probe-token",)
    assert seen == [f"{BASE}/poll"]


@pytest.mark.parametrize(
    "poll_url",
    [
        "https://evil.example.test/poll",
        "http://callback.example.test/poll",
        "https://callback.example.test:8443/poll",
        "https://user:secret@callback.example.test/poll",
        "file:///tmp/callback",
    ],
)
def test_poll_rejects_a_url_outside_the_configured_origin(poll_url: str) -> None:
    with pytest.raises(CallbackOriginError):
        poll(_profile(poll_url), transport=httpx.MockTransport(_refuse))


def test_self_check_rejects_a_foreign_poll_origin_without_network() -> None:
    assert self_check(_profile("https://evil.example.test/poll"), transport=httpx.MockTransport(_refuse)) is False


def test_poll_does_not_follow_redirects() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(302, headers={"Location": "https://evil.example.test/steal"})

    assert poll(_profile(), transport=httpx.MockTransport(handler)) == ()
    assert calls == [f"{BASE}/poll"]


def test_poll_reads_at_most_64_kib() -> None:
    body = b"x" * 70_000 + b"probe-token"
    assert poll(_profile(), transport=httpx.MockTransport(lambda _: httpx.Response(200, content=body))) == ()
    within = b"probe-token " + b"x" * 70_000
    assert poll(_profile(), transport=httpx.MockTransport(lambda _: httpx.Response(200, content=within))) == (
        "probe-token " + "x" * (65_536 - len("probe-token ")),
    )


def test_poll_ignores_proxy_environment(monkeypatch) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example.test:8080")
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=[])

    assert poll(_profile(), transport=httpx.MockTransport(handler)) == ()
    assert seen[0].url.host == "callback.example.test"


def test_self_check_requires_a_visible_fresh_request() -> None:
    marker = "selfcheck-" + "probe-token"[::-1]
    requests: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        if request.url.path == "/poll":
            return httpx.Response(200, json=[marker])
        return httpx.Response(200)

    assert self_check(_profile(), transport=httpx.MockTransport(handler)) is True
    assert requests == [f"{BASE}/{marker}", f"{BASE}/poll"]


def test_self_check_without_a_poll_url_is_false() -> None:
    assert self_check(_profile(None), transport=httpx.MockTransport(_refuse)) is False
