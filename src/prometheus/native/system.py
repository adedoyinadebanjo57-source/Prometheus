# SPDX-License-Identifier: AGPL-3.0-only
"""Invoke an installed executable with reviewed argv using the shared runner.

No installation, Docker, WSL or shell. The first execution contract is HTTPx
metadata on explicitly scoped loopback fixtures. This is not an OS egress sandbox
and does not enable unattended public-target execution by changing a setting.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from prometheus.native.config import NativeToolSettings
from prometheus.native.host import NativeHostResult
from prometheus.native.tools import binary_digest, build_arguments, inspect_tool
from prometheus.process_management import run_process


class NativeSystemHost:
    """Normal subprocess adapter; availability and authority remain separate."""

    def __init__(self, tool: str, settings: NativeToolSettings):
        self.tool, self.settings = tool, settings

    def context_hash(self, binary_hash: str) -> str:
        state = inspect_tool(self.tool, self.settings)
        if not state.identity_verified or binary_hash != self.settings.sha256:
            raise ValueError("Installed executable has no matching approved identity")
        return hashlib.sha256(
            json.dumps(("system-local-http/1", state.executable, binary_hash, binary_digest(Path(__file__)))).encode()
        ).hexdigest()

    def run(
        self, tool: str, settings: NativeToolSettings, *, target: str | None = None, broker=None, cancelled=None
    ) -> NativeHostResult:
        """Inspect locally or execute one bounded owned HTTP metadata operation."""
        started = time.monotonic()
        if tool != self.tool or settings != self.settings:
            raise ValueError("Native invocation differs from its selected configuration")
        if target is not None:
            parts = urlsplit(target)
            try:
                loopback = ipaddress.ip_address(parts.hostname).is_loopback
            except (ValueError, TypeError):
                loopback = False
            if (
                tool != "httpx"
                or not settings.enabled
                or parts.scheme != "http"
                or not loopback
                or broker is None
                or broker.canonical_target != target
                or parts.hostname not in broker.snapshot.program.scope.private_lab_hosts
            ):
                raise ValueError("System execution requires an explicitly scoped literal loopback HTTP fixture")
        if cancelled and cancelled():
            return NativeHostResult(
                "cancelled", b"", settings.sha256 or "", None, None, 0, True, 0, "operator_cancelled"
            )
        state = inspect_tool(tool, settings, probe=True)
        if not (state.identity_verified and state.invocation_supported and state.platform_supported):
            raise ValueError("Installed tool unavailable: inspect its identity/version/help contract")
        if target is None:
            return NativeHostResult(
                "inspected",
                b"",
                settings.sha256,
                state.version,
                None,
                int((time.monotonic() - started) * 1000),
                True,
                0,
            )
        violated = threading.Event()
        sequence = [0]
        lock = threading.Lock()

        class Proxy(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def setup(self):
                super().setup()
                self.connection.settimeout(2)

            def forward(self):
                try:
                    if (
                        self.command not in {"GET", "HEAD"}
                        or self.headers.get("Transfer-Encoding")
                        or self.headers.get("Content-Length", "0") != "0"
                        or any(self.headers.get(k) for k in ("Authorization", "Cookie", "Proxy-Authorization"))
                    ):
                        raise ValueError("Unsupported native request contract")
                    with lock:
                        sequence[0] += 1
                        response = broker.handle({"id": sequence[0], "method": self.command, "url": self.path})
                    body = base64.b64decode(response["body"], validate=True)
                    self.send_response(response["status"])
                    for name, value in response["headers"].items():
                        if any(c in name + value for c in "\r\n"):
                            raise ValueError("Invalid projected HTTP header")
                        self.send_header(name, value)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    if self.command != "HEAD":
                        self.wfile.write(body)
                except Exception:
                    violated.set()
                    self.send_error(403)

            do_GET = do_HEAD = do_POST = do_CONNECT = do_DELETE = do_PATCH = do_PUT = do_OPTIONS = forward

        server = ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
        server.daemon_threads = True
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()

        class Cancellation:
            def is_set(self):
                return violated.is_set() or bool(cancelled and cancelled())

        try:
            with TemporaryDirectory(prefix="prometheus-native-system-") as temporary:
                env = {
                    k: v
                    for k, v in os.environ.items()
                    if k.upper() in {"SYSTEMROOT", "WINDIR", "PATH", "TEMP", "TMP", "LANG"}
                }
                env.update(
                    {
                        k: temporary
                        for k in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_CACHE_HOME")
                    }
                )
                arguments = (
                    *build_arguments(tool, {"target": target}),
                    "-timeout",
                    "10",
                    "-proxy",
                    f"http://127.0.0.1:{server.server_port}",
                )
                process = run_process(
                    state.executable,
                    arguments,
                    cwd=temporary,
                    timeout_seconds=settings.timeout_seconds,
                    maximum_output_bytes=settings.maximum_output_bytes,
                    cancel=Cancellation(),
                    environment=env,
                )
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=2)
        status, error = "completed", None
        if violated.is_set():
            status, error = "failed", "native_broker_rejected"
        elif binary_digest(Path(state.executable)) != settings.sha256:
            status, error = "failed", "native_identity_changed"
        elif process.timed_out:
            status, error = "timeout", "native_process_timeout"
        elif process.cancelled or (cancelled and cancelled()):
            status, error = "cancelled", "operator_cancelled"
        elif process.output_limit_exceeded:
            status, error = "output_limit", "native_output_limit"
        elif process.output_incomplete or process.handler_failed or process.exit_code != 0:
            status, error = "failed", "native_process_failed"
        elif not broker.request_ids:
            status, error = "failed", "native_tool_made_no_observed_request"
        return NativeHostResult(
            status,
            process.stdout.encode("utf-8"),
            settings.sha256,
            state.version,
            None,
            int((time.monotonic() - started) * 1000),
            not worker.is_alive() and not process.output_incomplete,
            broker.calls,
            error,
            process.exit_code,
            process.stderr.encode("utf-8"),
        )
