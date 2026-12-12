# SPDX-License-Identifier: AGPL-3.0-only
"""Optional local Docker execution host with a network-disabled tool container.

Only immutable preinstalled images are accepted. No image pull, build, service
startup or installation occurs here. The operator configures these separately.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from prometheus.native.config import NativeHostConfig, NativeToolSettings
from prometheus.platform_runtime import application_root, discover_executable
from prometheus.process_management import run_process


def container_arguments(image_id: str, name: str, entry: Path) -> tuple[str, ...]:
    """Build the fixed host contract, exposing one reviewed entry file read-only."""
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
        raise ValueError("Native host requires a local immutable image ID")
    if not re.fullmatch(r"prometheus-native-[0-9a-f]{32}", name):
        raise ValueError("Invalid native job identity")
    entry = entry.resolve(strict=True)
    if any(c in str(entry) for c in (",", "\n", "\r", "\x00")):
        raise ValueError("Native host entry path cannot be expressed safely")
    return (
        "run",
        "--rm",
        "--name",
        name,
        "--pull",
        "never",
        "--network",
        "none",
        "--log-driver",
        "none",
        "--label",
        "org.prometheus.native-job=" + name,
        "--read-only",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--user",
        "65534:65534",
        "--pids-limit",
        "32",
        "--memory",
        "512m",
        "--cpus",
        "1",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=32m,mode=1777",
        "--workdir",
        "/tmp",
        "--env",
        "HOME=/tmp/home",
        "--env",
        "XDG_CONFIG_HOME=/tmp/config",
        "--mount",
        f"type=bind,source={entry},target=/prometheus-entry.py,readonly",
        "--entrypoint",
        "/usr/local/bin/python3",
        "-i",
        image_id,
        "-I",
        "/prometheus-entry.py",
    )


def local_docker_arguments(endpoint: str | None = None) -> tuple[str, ...]:
    """Select an explicit local transport; never inherit a remote Docker context."""
    endpoint = endpoint or (
        "npipe:////./pipe/dockerDesktopLinuxEngine" if os.name == "nt" else "unix:///var/run/docker.sock"
    )
    if os.name == "nt":
        allowed = {"npipe:////./pipe/dockerDesktopLinuxEngine", "npipe:////./pipe/docker_engine"}
        valid = endpoint in allowed
    else:
        valid = endpoint == "unix:///var/run/docker.sock"
    if not valid:
        raise ValueError("Native host must use a reviewed local Docker transport")
    return ("--host", endpoint)


@dataclass(frozen=True)
class NativeHostResult:
    status: str
    output: bytes
    binary_sha256: str
    version: str | None
    image_id: str | None
    duration_ms: int
    cleanup_confirmed: bool
    request_count: int
    error_category: str | None = None
    exit_code: int | None = None
    stderr: bytes = b""


class NativeContainerHost:
    """Fixed local-only runner; unavailable until all operator pins are present."""

    def __init__(self, config: NativeHostConfig):
        self.config = config

    def context_hash(self, binary_hash: str) -> str:
        entry = Path(__file__).with_name("host_entry.py").read_bytes()
        return hashlib.sha256(
            json.dumps(
                (
                    self.config.image_id,
                    self.config.docker_sha256,
                    self.config.docker_endpoint,
                    binary_hash,
                    hashlib.sha256(entry).hexdigest(),
                )
            ).encode()
        ).hexdigest()

    def run(
        self, tool: str, settings: NativeToolSettings, *, target: str | None = None, broker=None, cancelled=None
    ) -> NativeHostResult:
        """Inspect or execute HTTPx only; never pull images or start a daemon."""
        if not self.config.enabled or not self.config.image_id or not self.config.docker_sha256:
            raise ValueError("Native host is disabled or lacks approved immutable identities")
        if tool != "httpx" or not settings.container_sha256:
            raise ValueError("Native tool lacks a reviewed container mapping or binary pin")
        command = discover_executable(self.config.docker_executable)
        if not command:
            raise ValueError("Local Docker executable is unavailable")
        from prometheus.native.tools import binary_digest

        if binary_digest(Path(command)) != self.config.docker_sha256:
            raise ValueError("Local Docker executable identity changed")
        local = local_docker_arguments(self.config.docker_endpoint)
        name = "prometheus-native-" + uuid.uuid4().hex
        frames = []
        result_frame = None
        identity = None
        started = time.monotonic()
        mode = "inspect" if target is None else "execute"
        if mode == "execute" and broker is None:
            raise ValueError("Native execution requires the existing scoped HTTP broker")
        config = {
            "mode": mode,
            "tool": tool,
            "binary_sha256": settings.container_sha256,
            "target": target,
            "timeout": settings.timeout_seconds,
            "maximum_output_bytes": settings.maximum_output_bytes,
        }

        def frame(line):
            nonlocal identity, result_frame
            if len(line) > 3_000_000:
                raise ValueError("Native protocol frame exceeds limit")
            value = json.loads(line)
            if not isinstance(value, dict) or len(frames) > 100:
                raise ValueError("Invalid native protocol")
            kind = value.get("type")
            frames.append(kind)
            if kind == "identity" and identity is None:
                if (
                    value.get("tool") != tool
                    or value.get("sha256") != settings.container_sha256
                    or not re.fullmatch(r"\d+\.\d+\.\d+", value.get("version", ""))
                ):
                    raise ValueError("Native execution identity does not match its approved input")
                identity = value
            elif kind == "http" and identity and mode == "execute" and result_frame is None:
                return (json.dumps(broker.handle(value["request"]), separators=(",", ":")) + "\n").encode()
            elif kind == "complete" and identity and mode == "inspect" and result_frame is None:
                if value.get("status") != "inspected":
                    raise ValueError("Native inspection failed")
                result_frame = value
            elif kind == "result" and identity and mode == "execute" and result_frame is None:
                if value.get("status") not in {"completed", "failed", "timeout", "output_limit"}:
                    raise ValueError("Unsupported native execution outcome")
                if type(value.get("exit_code")) is not int or (
                    value["status"] == "completed" and value["exit_code"] != 0
                ):
                    raise ValueError("Native outcome does not match its actual exit code")
                result_frame = value
            else:
                raise ValueError("Unexpected native protocol stage")
            return None

        class Cancellation:
            def is_set(self):
                return bool(cancelled and cancelled())

        # Use an application-owned physical path that a local Docker Desktop
        # daemon can bind, rather than a virtualized Codex/OS temp namespace.
        jobs = application_root() / "tmp" / "native-host-jobs"
        jobs.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="job-", dir=jobs) as temporary:
            root = Path(temporary)
            docker_config = root / "docker-config"
            docker_config.mkdir()
            (docker_config / "config.json").write_text('{"auths":{}}', encoding="utf-8")
            entry = root / "entry.py"
            entry.write_bytes(Path(__file__).with_name("host_entry.py").read_bytes())
            prefix = ("--config", str(docker_config), *local)
            # Do not inherit remote contexts, proxies, credential helpers or
            # user plugin configuration. This changes only this child process.
            env = {
                k: v
                for k, v in os.environ.items()
                if k.upper() in {"SYSTEMROOT", "WINDIR", "PATH", "TEMP", "TMP", "LANG"}
            }
            image = run_process(
                command,
                (*prefix, "image", "inspect", self.config.image_id, "--format", "{{.Id}}"),
                timeout_seconds=5,
                maximum_output_bytes=65536,
                environment=env,
            )
            if (
                image.exit_code != 0
                or image.stdout.strip() != self.config.image_id
                or image.timed_out
                or image.output_limit_exceeded
            ):
                raise ValueError("Approved local native image or Docker engine is unavailable")
            cleanup = False
            process = None
            try:
                process = run_process(
                    command,
                    (*prefix, *container_arguments(self.config.image_id, name, entry)),
                    timeout_seconds=min(150, settings.timeout_seconds + 15),
                    cancel=Cancellation(),
                    input_data=(json.dumps(config) + "\n").encode(),
                    on_stdout_line=frame,
                    maximum_output_bytes=min(8_000_000, settings.maximum_output_bytes * 2 + 65536),
                    environment=env,
                )
            finally:
                run_process(
                    command,
                    (*prefix, "container", "rm", "--force", name),
                    timeout_seconds=5,
                    maximum_output_bytes=65536,
                    environment=env,
                )
                remaining = run_process(
                    command,
                    (*prefix, "container", "ls", "-aq", "--filter", f"label=org.prometheus.native-job={name}"),
                    timeout_seconds=5,
                    maximum_output_bytes=65536,
                    environment=env,
                )
                cleanup = remaining.exit_code == 0 and not remaining.stdout.strip() and not remaining.timed_out
            status = "failed"
            error = None
            output = b""
            stderr = b""
            if process.cancelled:
                status, error = "cancelled", "operator_cancelled"
            elif process.timed_out:
                status, error = "timeout", "native_host_timeout"
            elif process.handler_failed:
                error = "native_protocol_or_broker_rejected"
            elif process.output_limit_exceeded or process.output_incomplete:
                error = "native_capture_limit_or_incomplete"
            elif process.exit_code == 0 and identity and result_frame:
                status = result_frame["status"]
                if mode == "execute":
                    output = base64.b64decode(result_frame["stdout"], validate=True)
                    stderr = base64.b64decode(result_frame["stderr"], validate=True)
                    if len(output) + len(stderr) > settings.maximum_output_bytes:
                        status, error = "failed", "native_output_limit"
                    if status == "completed" and not broker.request_ids:
                        status, error = "failed", "native_tool_made_no_observed_request"
            if not cleanup:
                status, error = "failed", "native_cleanup_unconfirmed"
            return NativeHostResult(
                status,
                output,
                settings.container_sha256,
                identity["version"] if identity else None,
                self.config.image_id,
                int((time.monotonic() - started) * 1000),
                cleanup,
                broker.calls if broker else 0,
                error,
                result_frame.get("exit_code") if result_frame else None,
                stderr,
            )
