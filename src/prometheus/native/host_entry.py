# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone entry mounted into a network-disabled native tool container.

Uses stdlib only. The container has no target route: its loopback HTTP proxy
exchanges bounded frames with the parent, which owns scope/network authority.
No application repository, credentials, Docker socket or database is mounted.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def emit(value: dict) -> None:
    sys.stdout.write(json.dumps(value, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def capture_probe(arguments: list[str], env: dict, maximum=65536) -> tuple[int, bytes]:
    """Bound even help/version output; never pipe unlimited data into memory."""
    with tempfile.TemporaryFile() as output:
        process = subprocess.Popen(
            arguments,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            shell=False,
        )
        started = time.monotonic()
        try:
            while process.poll() is None:
                if time.monotonic() - started > 5 or os.fstat(output.fileno()).st_size > maximum:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
                    raise ValueError("Native help/version exceeded its bounds")
                time.sleep(0.02)
            output.seek(0)
            raw = output.read(maximum + 1)
            if len(raw) > maximum:
                raise ValueError("Native help/version exceeded its capture bound")
            return process.returncode, raw
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()


def run_job(config: dict) -> None:
    """Fixed HTTPx contract; other adapters need their own live mode review."""
    if set(config) != {"mode", "tool", "binary_sha256", "target", "timeout", "maximum_output_bytes"}:
        raise ValueError("Unknown worker fields")
    if config["tool"] != "httpx" or config["mode"] not in {"inspect", "execute"}:
        raise ValueError("Unsupported native worker contract")
    maximum = config["maximum_output_bytes"]
    timeout = config["timeout"]
    if (
        type(maximum) is not int
        or not 1024 <= maximum <= 2_000_000
        or type(timeout) is not int
        or not 1 <= timeout <= 120
    ):
        raise ValueError("Invalid worker limits")
    binary = Path("/opt/prometheus-tools/httpx")
    if not re.fullmatch(r"[0-9a-f]{64}", config["binary_sha256"]):
        raise ValueError("Missing native identity pin")
    h = hashlib.sha256()
    with binary.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            h.update(chunk)
    if h.hexdigest() != config["binary_sha256"]:
        raise ValueError("Native executable identity changed")
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": "/tmp/home",
        "XDG_CONFIG_HOME": "/tmp/config",
        "LANG": "C.UTF-8",
        "TMPDIR": "/tmp",
    }
    Path(env["HOME"]).mkdir(exist_ok=True)
    Path(env["XDG_CONFIG_HOME"]).mkdir(exist_ok=True)
    # Even version/help runs are network-disabled and use no inherited config.
    import resource  # This entry runs only in a Linux image, never on the core host.

    resource.setrlimit(resource.RLIMIT_FSIZE, (maximum, maximum))
    version_code, version = capture_probe([str(binary), "-version", "-duc"], env)
    help_code, help_output = capture_probe([str(binary), "-h", "-duc"], env)
    if version_code or help_code:
        raise ValueError("Native help/version capture failed")
    text = (version + help_output).decode("utf-8", errors="replace")
    match = re.search(r"\b(?:v)?(\d+\.\d+\.\d+)\b", version.decode("utf-8", errors="replace"))
    required = ("-proxy", "-json", "-no-fallback-scheme", "-disable-update-check", "-retries", "-threads")
    if not match or not all(flag in text for flag in required):
        raise ValueError("Installed HTTPx invocation contract is unsupported")
    emit({"type": "identity", "tool": "httpx", "sha256": h.hexdigest(), "version": match.group(1)})
    if config["mode"] == "inspect":
        emit({"type": "complete", "status": "inspected"})
        return
    target = config["target"]
    if (
        not isinstance(target, str)
        or len(target) > 4096
        or not target.startswith("http://")
        or any(ord(c) <= 32 for c in target)
    ):
        raise ValueError("Worker target is outside the reviewed HTTP contract")
    rpc_lock = threading.Lock()
    counter = [0]
    violated = threading.Event()

    class Proxy(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def forward(self):
            if (
                self.command not in {"GET", "HEAD"}
                or self.headers.get("Transfer-Encoding")
                or self.headers.get("Content-Length", "0") != "0"
                or any(self.headers.get(name) for name in ("Cookie", "Authorization", "Proxy-Authorization"))
            ):
                violated.set()
                self.send_error(403)
                return
            with rpc_lock:
                counter[0] += 1
                request_identity = counter[0]
                emit({"type": "http", "request": {"id": request_identity, "method": self.command, "url": self.path}})
                line = sys.stdin.buffer.readline(4_000_001)
                if len(line) > 4_000_000 or not line.endswith(b"\n"):
                    violated.set()
                    self.send_error(502)
                    return
                result = json.loads(line)
            if result.get("id") != request_identity or type(result.get("status")) is not int:
                violated.set()
                self.send_error(502)
                return
            body = base64.b64decode(result["body"], validate=True)
            self.send_response(result["status"])
            for name, value in result["headers"].items():
                if any(c in str(name) + str(value) for c in ("\r", "\n")):
                    violated.set()
                    return
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        do_GET = do_HEAD = do_POST = do_CONNECT = do_PUT = do_DELETE = do_PATCH = forward

    proxy = ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
    thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    thread.start()
    proxy_url = f"http://127.0.0.1:{proxy.server_port}"
    arguments = [
        str(binary),
        "-u",
        target,
        "-json",
        "-status-code",
        "-content-type",
        "-title",
        "-server",
        "-no-fallback-scheme",
        "-threads",
        "1",
        "-rate-limit",
        "1",
        "-retries",
        "0",
        "-timeout",
        "10",
        "-duc",
        "-proxy",
        proxy_url,
    ]
    started = time.monotonic()
    status = "completed"
    process = None
    try:
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            process = subprocess.Popen(
                arguments,
                env=env,
                cwd="/tmp",
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=err,
                shell=False,
                start_new_session=True,
            )
            while process.poll() is None:
                if (
                    violated.is_set()
                    or time.monotonic() - started >= timeout
                    or os.fstat(out.fileno()).st_size + os.fstat(err.fileno()).st_size > maximum
                ):
                    status = (
                        "failed"
                        if violated.is_set()
                        else "timeout"
                        if time.monotonic() - started >= timeout
                        else "output_limit"
                    )
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
                    break
                time.sleep(0.02)
            out.seek(0)
            err.seek(0)
            raw = out.read(maximum + 1)
            error_bytes = err.read(maximum + 1)
            if len(raw) + len(error_bytes) > maximum:
                status = "output_limit"
            if process.returncode and status == "completed":
                status = "failed"
            if violated.is_set():
                status = "failed"
            emit(
                {
                    "type": "result",
                    "status": status,
                    "exit_code": process.returncode,
                    "stdout": base64.b64encode(raw[:maximum]).decode("ascii"),
                    "stderr": base64.b64encode(error_bytes[:maximum]).decode("ascii"),
                    "stderr_hash": hashlib.sha256(error_bytes).hexdigest(),
                    "duration_ms": int((time.monotonic() - started) * 1000),
                }
            )
    finally:
        if process is not None and process.poll() is None:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait()
        proxy.shutdown()
        proxy.server_close()


if __name__ == "__main__":
    try:
        raw = sys.stdin.buffer.readline(65537)
        if len(raw) > 65536 or not raw.endswith(b"\n"):
            raise ValueError("Invalid native worker configuration size")
        run_job(json.loads(raw))
    except Exception as exc:
        emit({"type": "error", "category": type(exc).__name__})
        raise SystemExit(1) from exc
