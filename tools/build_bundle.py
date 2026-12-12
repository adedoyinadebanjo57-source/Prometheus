# SPDX-License-Identifier: AGPL-3.0-only
"""Build a host-native bundle from the common Python CLI; run on each target OS."""

from __future__ import annotations

import platform
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOST = f"{platform.system().lower()}-{platform.machine().lower()}"
BUNDLE = ROOT / "dist" / "bundles" / HOST / "prometheus"


def main() -> None:
    if BUNDLE.exists():
        raise SystemExit(f"Refusing to overwrite an existing bundle: {BUNDLE}")
    if any((ROOT / name).is_file() for name in (".env",)):
        # The file may exist on a development host. It is never copied.
        print("Local .env exists; excluding it from the bundle.")
    command = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--onedir",
        "--console",
        "--name",
        "prometheus",
        "--distpath",
        str(BUNDLE.parent),
        "--workpath",
        str(ROOT / "build" / "pyinstaller" / HOST),
        "--specpath",
        str(ROOT / "build" / HOST),
        "--paths",
        str(ROOT / "src"),
        "--collect-data",
        "prometheus",
        "--add-data",
        f"{ROOT / 'src/prometheus/native/host_entry.py'}:prometheus/native",
        "--collect-all",
        "mcp",
        str(ROOT / "tools" / "portable_entry.py"),
    ]
    subprocess.run(command, cwd=ROOT, check=True)
    (BUNDLE / "config" / "programs").mkdir(parents=True, exist_ok=True)
    for source, destination in (
        ("config/app.yaml", "config/app.yaml"),
        ("config/mcp.yaml", "config/mcp.yaml"),
        ("config/programs/example-program.yaml", "config/programs/example-program.yaml"),
    ):
        shutil.copy2(ROOT / source, BUNDLE / destination)
    (BUNDLE / "skills").mkdir(exist_ok=True)
    for source in (ROOT / "skills").glob("*.md"):
        shutil.copy2(source, BUNDLE / "skills" / source.name)
    for name in ("LICENSE", "AUTHORS.md", "NOTICE", "DISCLAIMER.md", "RESPONSIBLE_USE.md"):
        shutil.copy2(ROOT / name, BUNDLE / name)
    for name in ("THIRD_PARTY_NOTICES.md", "AGPL_COMPLIANCE.md"):
        shutil.copy2(ROOT / "docs" / name, BUNDLE / name)
    print(f"Native bundle: {BUNDLE}. External models and MCP servers are separate.")


if __name__ == "__main__":
    main()
