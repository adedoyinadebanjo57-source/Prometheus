# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded process execution for operator-controlled local adapters.

Never pass LLM-generated commands to this interface; callers supply a reviewed
executable and validated argument array after policy checks.
"""

from __future__ import annotations

import os
import signal
import subprocess
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from prometheus.platform_runtime import discover_executable


@dataclass(frozen=True)
class ProcessResult:
    exit_code: int | None
    stdout: str
    stderr: str
    timed_out: bool = False
    cancelled: bool = False
    output_limit_exceeded: bool = False
    output_incomplete: bool = False
    handler_failed: bool = False


def _stop(process: subprocess.Popen[str]) -> None:
    if process.poll() is not None:
        return
    if os.name == "nt":
        process.terminate()
    else:
        os.killpg(process.pid, signal.SIGTERM)
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        if os.name == "nt":
            process.kill()
        else:
            os.killpg(process.pid, signal.SIGKILL)
        process.wait()


def run_process(
    executable: str,
    arguments: Sequence[str] = (),
    *,
    timeout_seconds: float = 30,
    cancel: threading.Event | None = None,
    cwd: str | Path | None = None,
    maximum_output_bytes: int = 2_000_000,
    input_data: bytes | None = None,
    on_stdout_line: Callable[[bytes], bytes | None] | None = None,
    environment: Mapping[str, str] | None = None,
) -> ProcessResult:
    """Run reviewed argv, bounding combined captured bytes as well as duration.

    This is process management, not an outbound network or authorization guard.
    Windows descendant isolation must be supplied by a reviewed execution host.
    """
    if timeout_seconds <= 0 or timeout_seconds > 300:
        raise ValueError("process timeout must be between 0 and 300 seconds")
    if type(maximum_output_bytes) is not int or not 1 <= maximum_output_bytes <= 25_000_000:
        raise ValueError("process output limit must be between 1 and 25000000 bytes")
    if input_data is not None and (not isinstance(input_data, bytes) or len(input_data) > 65536):
        raise ValueError("Process input must be at most 65536 bytes")
    if cancel is not None and cancel.is_set():
        return ProcessResult(None, "", "", cancelled=True)
    resolved = discover_executable(executable, root=Path(cwd) if cwd else None)
    if resolved is None:
        raise FileNotFoundError(f"required executable is unavailable: {executable}")
    if any(not isinstance(arg, str) or "\x00" in arg for arg in arguments):
        raise ValueError("arguments must be NUL-free strings")
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    process = subprocess.Popen(
        [resolved, *arguments],
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        stdin=subprocess.PIPE if input_data is not None or on_stdout_line else subprocess.DEVNULL,
        shell=False,
        env=dict(environment) if environment is not None else None,
        creationflags=flags,
        start_new_session=os.name != "nt",
    )
    buffers = [bytearray(), bytearray()]
    lock = threading.Lock()
    overflow = threading.Event()
    handler_failed = threading.Event()
    input_lock = threading.Lock()

    def write_input(data):
        with input_lock:
            process.stdin.write(data)
            process.stdin.flush()

    def initial_input():
        try:
            write_input(input_data)
        except (OSError, ValueError):
            handler_failed.set()

    writer = None
    if input_data is not None:
        writer = threading.Thread(target=initial_input, daemon=True)
        writer.start()

    def capture(stream, index):
        # Drain both pipes concurrently: waiting on one stream can deadlock a
        # child writing to the other. Discard excess until the controller stops it.
        pending = bytearray()
        try:
            while chunk := stream.read1(8192):
                with lock:
                    remaining = maximum_output_bytes - sum(map(len, buffers))
                    buffers[index].extend(chunk[:remaining])
                    if len(chunk) > remaining:
                        overflow.set()
                if index == 0 and on_stdout_line is not None and not handler_failed.is_set():
                    pending.extend(chunk)
                    if len(pending) > maximum_output_bytes:
                        overflow.set()
                        break
                    while b"\n" in pending:
                        line, _, rest = pending.partition(b"\n")
                        pending = bytearray(rest)
                        response = on_stdout_line(bytes(line))
                        if response is not None:
                            if not isinstance(response, bytes) or len(response) > 4_000_000:
                                raise ValueError("Invalid process handler response")
                            write_input(response)
            if pending and on_stdout_line is not None:
                handler_failed.set()  # Incomplete protocol frames are never accepted.
        except Exception:
            # Callers get an explicit failure flag, not arbitrary private data
            # copied from a broker callback into stderr or diagnostic logs.
            handler_failed.set()
        finally:
            stream.close()

    readers = [
        threading.Thread(target=capture, args=(stream, index), daemon=True)
        for index, stream in enumerate((process.stdout, process.stderr))
    ]
    for reader in readers:
        reader.start()
    deadline = time.monotonic() + timeout_seconds
    timed_out = cancelled = False
    try:
        while process.poll() is None:
            cancelled = cancel is not None and cancel.is_set()
            timed_out = time.monotonic() >= deadline
            if cancelled or timed_out or overflow.is_set() or handler_failed.is_set():
                _stop(process)
                break
            time.sleep(0.02)
        process.wait()
    finally:
        if process.poll() is None:
            _stop(process)
        for reader in readers:
            reader.join(timeout=1)
        if writer:
            writer.join(timeout=1)
        if process.stdin and not (writer and writer.is_alive()):
            try:
                process.stdin.close()
            except OSError:
                # A terminated child may invalidate a buffered Windows pipe.
                # Preserve timeout/cancellation plus the explicit handler flag.
                handler_failed.set()
    incomplete = any(reader.is_alive() for reader in readers) or bool(writer and writer.is_alive())
    with lock:
        # A truncated multibyte character must not expand past the byte budget.
        out, err = (bytes(buffer).decode("utf-8", errors="ignore") for buffer in buffers)
    return ProcessResult(
        process.returncode, out, err, timed_out, cancelled, overflow.is_set(), incomplete, handler_failed.is_set()
    )
