# SPDX-License-Identifier: AGPL-3.0-only
"""Linux source-runtime acceptance using existing system Python dependencies.

No project installation, pip invocation, virtual environment or service startup.
A byte-matched public-source snapshot isolates operator configuration and data.
The offline guard applies only to test CLI children, never production.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

OPTIONAL_TOOLS = (
    "ollama",
    "caido",
    "hexstrike",
    "hexstrike-ai",
    "docker",
    "subfinder",
    "dnsx",
    "httpx",
    "katana",
    "wafw00f",
)

# A caught denial still fails acceptance: the parent checks this log separately
# from exit codes. Child tools are forbidden because they do not inherit Python
# socket interception. No source/SDK monkeypatching or server mocks are used.
OFFLINE_GUARD = """import json, os, sys
def record(event):
    with open(os.environ["PROMETHEUS_QA_OFFLINE_LOG"], "a", encoding="utf-8") as handle:
        handle.write(json.dumps({"event": event}) + "\\n")
def audit(event, args):
    if (event in {"socket.connect", "socket.connect_ex", "socket.getaddrinfo",
                 "socket.gethostbyname", "socket.gethostbyaddr", "socket.sendto",
                 "subprocess.Popen", "os.system", "os.exec", "os.posix_spawn"}
            or event.startswith("os.spawn")):
        record(event)
        raise RuntimeError("Offline installation check forbids networking and child tools")
sys.addaudithook(audit)
record("guard_ready")
"""


def inside(path: Path, root: Path) -> bool:
    """Resolve paths before checking boundaries, including existing symlinks."""
    return path.resolve().is_relative_to(root.resolve())


def tree_state(root: Path) -> dict[str, tuple[int, int, int, int]]:
    """Detect checkout/CWD changes without reading private evidence contents."""
    stat = root.lstat()
    result = {".": (stat.st_mode, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)}
    for directory, dirs, files in os.walk(root, followlinks=False):
        for name in [*dirs, *files]:
            path = Path(directory) / name
            stat = path.lstat()
            result[path.relative_to(root).as_posix()] = (stat.st_mode, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)
    return result


def stage_source(repo: Path, destination: Path) -> dict[str, str]:
    """Copy public runtime inputs without operator .env, config or assessment data."""
    if inside(destination, repo):
        raise ValueError("Source workspace must be outside the checkout")
    names = (
        "run_prometheus.py",
        "requirements.txt",
        "requirements-kali.txt",
        "README.md",
        "LICENSE",
        "NOTICE",
        "AUTHORS.md",
        "DISCLAIMER.md",
        "RESPONSIBLE_USE.md",
        "docs/THIRD_PARTY_NOTICES.md",
    )
    candidates = [repo / name for name in names]
    for source in candidates:
        if not source.is_file():
            raise ValueError(f"Required source file is missing: {source.relative_to(repo)}")
    for directory in ("src", "skills"):
        for path in (repo / directory).rglob("*"):
            if not any(part == "__pycache__" or part.endswith(".egg-info") for part in path.relative_to(repo).parts):
                if path.is_file():
                    candidates.append(path)
    hashes = {}
    for source in sorted(set(candidates)):
        if not inside(source, repo) or not source.is_file():
            raise ValueError("Source input escapes the checkout or is not a file")
        relative = source.relative_to(repo)
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        if hashlib.sha256(target.read_bytes()).hexdigest() != digest:
            raise ValueError("Runtime snapshot does not match current source bytes")
        hashes[relative.as_posix()] = digest
    return hashes


def offline_environment(work: Path, guard: Path, event_log: Path) -> dict[str, str]:
    """Give CLI children empty tool discovery and temporary, ordinary user-data paths."""
    return {
        "HOME": str(work / "home"),
        "PATH": str(work / "empty-bin"),
        "XDG_DATA_HOME": str(work / "home/data"),
        "XDG_CONFIG_HOME": str(work / "home/config"),
        "XDG_CACHE_HOME": str(work / "home/cache"),
        "TMPDIR": str(work / "temp"),
        "PYTHONPATH": str(guard),
        "PYTHONNOUSERSITE": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PROMETHEUS_QA_OFFLINE_LOG": str(event_log),
        "NO_COLOR": "1",
        "TERM": "dumb",
        "COLUMNS": "120",
        "LANG": "C.UTF-8",
    }


def run_offline(command: list[str], work: Path, guard: Path, name: str) -> tuple[dict[str, Any], str]:
    """Run a real installed entry point, retaining stdout and all guard denials."""
    events = work / f"{name}.events.jsonl"
    env = offline_environment(work, guard, events)
    started = time.monotonic()
    try:
        process = subprocess.run(command, cwd=work / "run", env=env, capture_output=True, timeout=60)
        output = process.stdout + process.stderr
        exit_code = process.returncode
    except subprocess.TimeoutExpired as exc:
        output = (exc.stdout or b"") + (exc.stderr or b"")
        exit_code = 124
    (work / f"{name}.log").write_bytes(output)
    audit = [json.loads(line)["event"] for line in events.read_text().splitlines()] if events.exists() else []
    text = output.decode("utf-8", errors="replace")
    record: dict[str, Any] = {
        "name": name,
        "arguments": command[1:],
        "exit_code": exit_code,
        "duration_seconds": round(time.monotonic() - started, 3),
        "guard_ready": audit.count("guard_ready") == 1,
        "denied_events": [event for event in audit if event != "guard_ready"],
        "output_sha256": hashlib.sha256(output).hexdigest(),
        "output": text.replace(str(work), "$WORK")[:24000],
    }
    record["passed"] = (
        exit_code == 0 and record["guard_ready"] and not record["denied_events"] and "Traceback" not in text
    )
    return record, text


def check(repo: Path, work: Path) -> dict[str, Any]:
    """Run source entry points with system Python; never install or modify dependencies."""
    if inside(work, repo):
        raise ValueError("QA workspace must be outside the checkout")
    repo_before = tree_state(repo)
    result: dict[str, Any] = {
        "status": "failed",
        "started_at": datetime.now(UTC).isoformat(),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "architecture": platform.machine(),
        "distribution": platform.freedesktop_os_release(),
        "label": os.environ.get("PROMETHEUS_QA_LABEL", "operator run"),
        "mode": "source-system-python",
        "commands": [],
        "limitations": [
            "Linux preparation gate; does not prove vulnerability detection or real-model quality.",
            "Optional executables are absent from the child PATH; host service ports are not probed.",
            "Offline children cannot connect or launch tools; caught denials also fail the check.",
            "Only the listed offline commands are checked for checkout/CWD mutations.",
        ],
    }
    try:
        for name in ("source", "run", "home", "empty-bin", "temp", "guard"):
            (work / name).mkdir()
        cwd_before = tree_state(work / "run")
        if not system_python():
            raise ValueError("Run this acceptance check with system Python, outside a virtual environment.")
        hashes = stage_source(repo, work / "source")
        result["source_manifest_sha256"] = hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()
        result["source_files"] = len(hashes)
        result["system_python"] = True
        guard = work / "guard"
        (guard / "sitecustomize.py").write_text(OFFLINE_GUARD, encoding="utf-8")
        probe = (
            "import importlib.util as u,importlib.metadata as m,json,shutil,sys;from pathlib import Path;"
            f"sys.path.insert(0,{str(work / 'source/src')!r});"
            "import prometheus;from prometheus.config import load_app_config,default_config_path;"
            "assert sys.prefix==sys.base_prefix;"
            f"assert Path(prometheus.__file__).resolve().is_relative_to(Path({str(work / 'source/src')!r}).resolve());"
            "assert default_config_path('app.yaml').is_file() and default_config_path('mcp.yaml').is_file();"
            "load_app_config();"
            f"assert all(shutil.which(n) is None for n in {OPTIONAL_TOOLS!r});"
            "print(json.dumps({'source_version':prometheus.__version__,'system_python':True,'optional_tools_absent':True,"
            "'project_distribution_present':any(d.metadata['Name'].lower()=='prometheus' for d in m.distributions()),"
            "'optional_sdks':{n:u.find_spec(n) is not None for n in ('mcp','qdrant_client','fitz')},"
            "'packages':{d.metadata['Name']:d.version for d in m.distributions()}}))"
        )
        record, text = run_offline([sys.executable, "-B", "-c", probe], work, guard, "source-runtime")
        if os.environ.get("PROMETHEUS_QA_REQUIRE_MINIMAL") == "1" and record["passed"]:
            environment = json.loads(text)
            record["passed"] = not environment["project_distribution_present"] and not any(
                environment["optional_sdks"].values()
            )
        result["commands"].append(record)
        commands = (
            ("dependencies", ["--check-dependencies"], '"status": "ready"'),
            ("help", ["--help"], "Usage:"),
            ("license", ["license"], "AGPL-3.0-only"),
            ("engagement-list", ["engagement", "list"], "No saved engagements"),
            ("native-status", ["native", "status"], "The core application remains operational"),
            ("mcp-status", ["mcp", "status"], "Official MCP Python SDK:"),
            ("caido-help", ["caido", "--help"], "Usage:"),
        )
        for name, args, expected in commands:
            record, text = run_offline(
                [sys.executable, "-B", str(work / "source/run_prometheus.py"), *args], work, guard, name
            )
            record["passed"] = record["passed"] and expected in text and "not included in this installation" not in text
            result["commands"].append(record)
        result["runtime_cwd_unchanged"] = tree_state(work / "run") == cwd_before
        result["status"] = (
            "passed"
            if all(row["passed"] for row in result["commands"]) and result["runtime_cwd_unchanged"]
            else "failed"
        )
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        result["error_category"] = type(exc).__name__
        result["error"] = str(exc).replace(str(work), "$WORK")[:1000]
    finally:
        result["checkout_unchanged"] = tree_state(repo) == repo_before
        if not result["checkout_unchanged"]:
            result["status"] = "failed"
        result["finished_at"] = datetime.now(UTC).isoformat()
        (work / "results.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result


def system_python() -> bool:
    """Acceptance must demonstrate a base interpreter, not merely optional venv compatibility."""
    return sys.prefix == sys.base_prefix


def main() -> int:
    """Keep Linux acceptance explicit; non-Linux hosts can run unit tests only."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository", type=Path)
    parser.add_argument("--work-root", type=Path, help="Existing external temporary parent; all outputs remain here")
    args = parser.parse_args()
    repo = args.repository.expanduser().resolve()
    if not (repo / "run_prometheus.py").is_file() or not (repo / "src").is_dir():
        parser.error("Repository must contain run_prometheus.py and src/")
    if sys.platform != "linux":
        parser.error("This acceptance script must run on Linux; no Windows/macOS acceptance is claimed")
    # gettempdir() probes candidate directories by creating files, including a
    # possible CWD fallback. Validate the Linux parent before any such write.
    work_root = (args.work_root or Path(os.environ.get("TMPDIR") or "/tmp")).expanduser().resolve()
    if inside(work_root, repo):
        parser.error("Temporary workspace must be outside the checkout")
    work_root.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="prometheus-source-", dir=work_root)).resolve()
    result = check(repo, work)
    print(f"Source runtime check: {result['status']}; retained results: {work / 'results.json'}")
    return 0 if result["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
