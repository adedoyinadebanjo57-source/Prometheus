# SPDX-License-Identifier: AGPL-3.0-only
"""Move flat modules into subpackages and leave import-compatible shims.

One-off consolidation helper (Task 7). It is deterministic and refuses to run if
a target already exists, so a half-applied move cannot be repeated silently.

Every shim replaces its own ``sys.modules`` entry with the implementation module,
which keeps attribute reads, attribute writes and ``monkeypatch.setattr`` on the
historical path working. The move only touches groups whose package name cannot
collide with an existing module (``native``, ``knowledge_base``, ``intelligence``,
``skill_ops``, ``mcp_tools``, ``investigation_flow``, ``engagement_ops``).
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "src/prometheus"

GROUPS: dict[str, dict[str, str]] = {
    "native": {
        "native_broker": "broker",
        "native_cli": "cli",
        "native_config": "config",
        "native_host": "host",
        "native_host_entry": "host_entry",
        "native_installation": "installation",
        "native_inventory": "inventory",
        "native_parsers": "parsers",
        "native_system": "system",
        "native_tools": "tools",
    },
    "knowledge_base": {
        "knowledge_classification_store": "classification_store",
        "knowledge_classifier": "classifier",
        "knowledge_cli": "cli",
        "knowledge_eval_cli": "eval_cli",
        "knowledge_evaluation": "evaluation",
        "knowledge_extraction": "extraction",
        "knowledge_models": "models",
        "knowledge_qa": "qa",
        "knowledge_taxonomy": "taxonomy",
        "knowledge_url": "url",
    },
    "intelligence": {
        "intelligence_correlation": "correlation",
        "intelligence_records": "records",
        "intelligence_sources": "sources",
        "target_intelligence": "target",
    },
    "skill_ops": {
        "skill_audit": "audit",
        "skill_cli": "cli",
        "skill_history": "history",
        "skill_intelligence": "intelligence",
        "skill_retrieval": "retrieval",
        "skill_review": "review",
        "skill_schema": "schema",
    },
    "mcp_tools": {
        "mcp_adapters": "adapters",
        "mcp_caido_cli": "caido_cli",
        "mcp_gateway": "gateway",
        "mcp_launch": "launch",
        "mcp_models": "models",
    },
    "investigation_flow": {
        "investigation_cli": "cli",
        "investigation_compatibility": "compatibility",
        "investigation_models": "models",
        "investigation_planning": "planning",
        "investigation_reconcile": "reconcile",
    },
    "engagement_ops": {
        "engagement_cli": "cli",
        "engagement_journal": "journal",
        "engagement_loop": "loop",
        "engagement_planner": "planner",
        "engagement_profile_cli": "profile_cli",
        "engagement_schema": "schema",
        "engagement_state": "state",
    },
}

SHIM = '''# SPDX-License-Identifier: AGPL-3.0-only
"""Historical import path; use :mod:`{new}` instead.

The module object is aliased in ``sys.modules`` so reads, writes and test
monkeypatching against this path keep affecting the implementation.
"""

import sys

import {module} as _implementation  # noqa: F401

sys.modules[__name__] = _implementation
'''


def run(*args: str) -> None:
    subprocess.run(args, cwd=ROOT, check=True)


def main() -> int:
    flat = {path.stem for path in PACKAGE.glob("*.py")}
    for package in GROUPS:
        if package in flat:
            raise SystemExit(f"package {package} collides with an existing module")
        if (PACKAGE / package).exists():
            raise SystemExit(f"package directory {package} already exists")
    for mapping in GROUPS.values():
        for old in mapping:
            if old not in flat:
                raise SystemExit(f"expected module {old} is missing")

    for package, mapping in GROUPS.items():
        (PACKAGE / package).mkdir()
        (PACKAGE / package / "__init__.py").write_text(
            f'# SPDX-License-Identifier: AGPL-3.0-only\n"""Consolidated {package.replace("_", " ")} modules."""\n',
            encoding="utf-8",
            newline="\n",
        )
        for old, new in mapping.items():
            run("git", "mv", f"src/prometheus/{old}.py", f"src/prometheus/{package}/{new}.py")
            (PACKAGE / f"{old}.py").write_text(
                SHIM.format(module=f"prometheus.{package}.{new}", new=f"prometheus.{package}.{new}"),
                encoding="utf-8",
                newline="\n",
            )

    replacements = {
        f"prometheus.{old}": f"prometheus.{package}.{new}"
        for package, mapping in GROUPS.items()
        for old, new in mapping.items()
    }
    touched = 0
    for path in [
        *ROOT.glob("src/**/*.py"),
        *ROOT.glob("tests/**/*.py"),
        *ROOT.glob("tools/**/*.py"),
        *ROOT.glob("docs/**/*.md"),
        *[ROOT / name for name in ("README.md", "CONTRIBUTING.md", "IMPLEMENTATION_PLAN.md", "ROADMAP.md")],
    ]:
        if "archive" in path.parts or "history" in path.parts:
            continue
        text = path.read_text(encoding="utf-8")
        updated = text
        for old, new in replacements.items():
            updated = re.sub(rf"(?<![\w.]){re.escape(old)}\b", new, updated)
        if updated != text:
            path.write_text(updated, encoding="utf-8", newline="\n")
            touched += 1
    print(f"moved {sum(len(m) for m in GROUPS.values())} modules into {len(GROUPS)} packages; updated {touched} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
