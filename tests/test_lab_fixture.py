# SPDX-License-Identifier: AGPL-3.0-only
"""The owned-lab fixture is loopback-only and carries its intended weaknesses."""

from __future__ import annotations

import http.client
import importlib.util
import json
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _fixture_module():
    spec = importlib.util.spec_from_file_location("loopback_lab", ROOT / "tools" / "lab" / "loopback_lab.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def lab_server():
    module = _fixture_module()
    server = module.ThreadingHTTPServer(("127.0.0.1", 0), module.LabHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _request(port: int, method: str, path: str) -> tuple[int, dict[str, str], bytes]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request(method, path)
        response = connection.getresponse()
        return response.status, {key.lower(): value for key, value in response.getheaders()}, response.read()
    finally:
        connection.close()


def test_fixture_refuses_a_non_loopback_bind(monkeypatch, capsys):
    module = _fixture_module()
    monkeypatch.setattr(sys, "argv", ["loopback_lab.py", "--host", "0.0.0.0"])
    with pytest.raises(SystemExit) as error:
        module.main(["--host", "0.0.0.0"])
    assert error.value.code == 2
    assert "refuses non-loopback" in capsys.readouterr().err


def test_pages_omit_security_headers(lab_server):
    status, headers, body = _request(lab_server, "GET", "/")
    assert status == 200
    assert b"Lab shop" in body
    assert "content-security-policy" not in headers
    assert "x-content-type-options" not in headers


def test_search_reflects_the_query_unencoded(lab_server):
    status, headers, body = _request(lab_server, "GET", "/search?q=%3Cb%3Eprobe%3C%2Fb%3E")
    assert status == 200
    assert headers["content-type"].startswith("text/html")
    assert b"Results for <b>probe</b>" in body


def test_account_api_returns_any_account_without_identity(lab_server):
    status, headers, body = _request(lab_server, "GET", "/api/accounts/2")
    assert status == 200
    assert headers["content-type"] == "application/json"
    assert json.loads(body)["email"] == "bob@lab.example.test"


def test_login_redirects_to_the_caller_supplied_target(lab_server):
    status, headers, _body = _request(lab_server, "GET", "/login?next=https%3A%2F%2Foutside.example.test%2F")
    assert status == 302
    assert headers["location"] == "https://outside.example.test/"


def test_unknown_path_is_a_plain_404(lab_server):
    status, headers, body = _request(lab_server, "GET", "/missing")
    assert status == 404
    assert b"Not found" in body
