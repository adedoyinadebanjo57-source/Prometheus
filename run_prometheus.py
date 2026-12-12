#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Run this personal project directly: python3 run_prometheus.py --help.

Dependencies belong to the operator's Python installation. This launcher never
creates environments, installs distributions, starts services or downloads models.
"""

from __future__ import annotations

import importlib.metadata as metadata
import json
import re
import sys
from pathlib import Path
from typing import Any


def apt_command(root: Path) -> str:
    """Return reviewed OS-package guidance, never an executable shell action."""
    packages = [line.strip() for line in (root / "requirements-kali.txt").read_text().splitlines() if line.strip()]
    if not packages or any(not re.fullmatch(r"[a-z0-9][a-z0-9+.-]*", value) for value in packages):
        raise ValueError("Kali requirements must contain package names only")
    return "sudo apt install -y " + " ".join(packages)


def runtime_report(root: Path) -> dict[str, Any]:
    """Check the declared dependency versions without needing Prometheus installed."""
    result: dict[str, Any] = {"status": "unavailable", "dependencies": {}, "errors": []}
    try:
        result["apt_command"] = apt_command(root)
    except (OSError, ValueError):
        result["apt_command"] = "See requirements-kali.txt for the required Kali packages."
        result["errors"].append("Kali dependency manifest is missing or invalid.")
    if not (3, 11) <= sys.version_info[:2] < (3, 15):
        result["errors"].append("This source tree requires Python 3.11 through 3.14.")
    try:
        from packaging.requirements import Requirement
        from packaging.version import InvalidVersion, Version
    except ImportError:
        result["errors"].append("Missing dependency: packaging (Kali package python3-packaging).")
        return result
    try:
        lines = (root / "requirements.txt").read_text().splitlines()
        for line in lines:
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            requirement = Requirement(line.strip())
            if requirement.url:
                raise ValueError("Source runtime requirements must use distribution version constraints")
            if requirement.marker and not requirement.marker.evaluate():
                continue
            try:
                installed = metadata.version(requirement.name)
            except metadata.PackageNotFoundError:
                result["errors"].append(f"Missing dependency: {requirement.name}{requirement.specifier}.")
                continue
            result["dependencies"][requirement.name] = installed
            try:
                compatible = Version(installed) in requirement.specifier
            except InvalidVersion:
                compatible = False
            if not compatible:
                result["errors"].append(
                    f"Incompatible dependency: {requirement.name} {installed}; requires {requirement.specifier}."
                )
    except (OSError, ValueError):
        result["errors"].append("Runtime requirements.txt is missing or invalid.")
    result["status"] = "ready" if not result["errors"] else "unavailable"
    return result


def main() -> int:
    """Load the existing CLI from this source tree; preserve its execution controls."""
    sys.dont_write_bytecode = True
    root = Path(__file__).resolve().parent
    report = runtime_report(root)
    if sys.argv[1:] == ["--check-dependencies"]:
        print(json.dumps(report, indent=2))
        return 0 if report["status"] == "ready" else 2
    if report["status"] != "ready":
        print("Prometheus runtime dependencies are unavailable:", file=sys.stderr)
        for error in report["errors"]:
            print(f"  {error}", file=sys.stderr)
        print(report["apt_command"], file=sys.stderr)
        return 2
    if not all((root / "src/prometheus" / name).is_file() for name in ("__init__.py", "cli.py")):
        print("Prometheus source checkout is incomplete: restore src/prometheus before launching.", file=sys.stderr)
        return 2
    sys.path.insert(0, str(root / "src"))
    try:
        from prometheus.cli import run
    except ImportError as exc:
        print(f"Prometheus could not load its runtime dependencies ({type(exc).__name__}).", file=sys.stderr)
        print(report["apt_command"], file=sys.stderr)
        return 2
    run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
