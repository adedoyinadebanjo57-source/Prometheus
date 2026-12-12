# SPDX-License-Identifier: AGPL-3.0-only
"""Run pinned HexStrike backend on loopback for a controlled MCP monitoring check.

Preserves pinned upstream source; applies a Windows-only path compatibility patch
to a generated, gitignored runtime copy. Never expose this API publicly.
"""
import hashlib
import os
import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = ROOT / "state/hexstrike_runtime"
SOURCE_ENV = "PROMETHEUS_HEXSTRIKE_SOURCE_DIR"


def _compatibility_code(code: str) -> str:
    """Patch only exact reviewed anchors in the generated Windows QA copy."""
    for name, directory in (("hexstrike_envs", "envs"), ("hexstrike_files", "files")):
        old = 'def __init__(self, base_dir: str = "/tmp/' + name + '"):'
        new = 'def __init__(self, base_dir: str = "' + (OUT_DIR / directory).as_posix() + '"):'
        if code.count(old) != 1:
            raise SystemExit("Upstream Windows-path patch anchor missing: " + name)
        code = code.replace(old, new)
    # Pinned upstream health uses Unix-only `which` through a shell for every binary.
    # On Windows, perform the same availability check with stdlib shutil.which.
    original_health_check = 'result = execute_command(f"which {tool}", use_cache=True)'
    if code.count(original_health_check) != 1:
        raise SystemExit("Windows health check compatibility anchor missing")
    code = code.replace(original_health_check, 'result = {"success": shutil.which(tool) is not None}')
    # The upstream process-list route tries to JSON-encode subprocess objects and
    # exposes command/output fields. Keep only status in the generated QA copy.
    original_process_list = '"active_processes": processes,'
    if code.count(original_process_list) != 1:
        raise SystemExit("Process-list compatibility anchor missing")
    code = code.replace(
        original_process_list,
        '"active_processes": {str(pid): {"status": info.get("status", "unknown")} '
        'for pid, info in processes.items()},',
    )
    return code


def main():
    from monitoring_checks import monitoring_only

    source_dir = os.environ.get(SOURCE_ENV)
    if not source_dir:
        raise SystemExit(f"Set {SOURCE_ENV} to the operator-installed pinned HexStrike source directory.")
    source = (Path(source_dir).expanduser().resolve() / "hexstrike_server.py")
    if not source.is_file():
        raise SystemExit(f"HexStrike backend source is unavailable at the configured path: {source}")
    source_bytes = source.read_bytes()
    if hashlib.sha256(source_bytes).hexdigest() != "590a31b5e2115331d8ef56abbd73880ebd98a1c66a64e8c8bc99a78c5907a675":
        raise SystemExit("HexStrike backend source differs from the reviewed revision")
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    (OUT_DIR / "envs").mkdir(exist_ok=True)
    (OUT_DIR / "files").mkdir(exist_ok=True)
    patched_path = OUT_DIR / "hexstrike_server_win_compat.py"
    code = _compatibility_code(source_bytes.decode("utf-8"))
    patched_path.write_text(code, encoding="utf-8")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    module = runpy.run_path(str(patched_path), run_name="hexstrike_compat_backend")
    app = module["app"]
    app.wsgi_app = monitoring_only(app.wsgi_app)
    print("Starting pinned HexStrike backend on http://127.0.0.1:8888 (loopback only)", flush=True)
    app.run(host="127.0.0.1", port=8888, debug=False, use_reloader=False, threaded=False)


if __name__ == "__main__":
    main()
