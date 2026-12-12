# SPDX-License-Identifier: AGPL-3.0-only
"""Offline inventory of *actual* HexStrike schemas discovered by Prometheus.

This does not activate tools, execute scanning or contact any target.
"""
import json
import sqlite3
from collections import Counter
from contextlib import closing
from pathlib import Path

from prometheus.mcp_tools.gateway import (
    _schema_has_arbitrary_execution_or_filesystem,
    _schema_has_target_field,
    load_mcp_config,
)
from monitoring_checks import verified_monitors

ROOT = Path(__file__).resolve().parents[2]
DB = ROOT / "state/phase10-live-health.sqlite3"


def main():
    if not DB.exists():
        raise SystemExit("No recorded live HexStrike MCP inventory found")
    with closing(sqlite3.connect(DB.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        run = conn.execute(
            """SELECT run_id FROM mcp_tool_discoveries
               WHERE server_name='hexstrike_mcp'
               GROUP BY run_id ORDER BY MAX(discovered_at) DESC, run_id DESC LIMIT 1"""
        ).fetchone()
        if not run:
            raise SystemExit("No HexStrike schemas in the evidence database")
        rows = conn.execute(
            """SELECT tool_name, tool_schema_hash, input_schema_json, server_version
               FROM mcp_tool_discoveries WHERE server_name='hexstrike_mcp' AND run_id=?
               ORDER BY tool_name""", (run["run_id"],)
        ).fetchall()
        verified = verified_monitors(conn, run["run_id"], ROOT / "state/phase10-live-evidence")
    config = load_mcp_config(ROOT / "config/mcp.yaml")
    server = next((s for s in config.servers if s.name == "hexstrike_mcp"), None)
    items = []
    verified_names = sorted({name for name, _ in verified})
    for row in rows:
        schema = json.loads(row["input_schema_json"])
        props = schema.get("properties", {}) if isinstance(schema, dict) else {}
        if not isinstance(props, dict):
            props = {}
        labels = [str(x) for x in props]
        needs_scope = _schema_has_target_field(schema)
        command_like = _schema_has_arbitrary_execution_or_filesystem(schema)
        verified_read = (row["tool_name"], row["tool_schema_hash"]) in verified
        if command_like:
            category = "Command or filesystem parameters"
        elif needs_scope:
            category = "Target parameters"
        elif verified_read:
            category = "Verified monitoring"
        else:
            category = "Behavior review"
        rule = server.tools.get(row["tool_name"]) if server else None
        items.append({
            "name": row["tool_name"],
            "version": row["server_version"],
            "schema_sha256": row["tool_schema_hash"],
            "required": schema.get("required", []) if isinstance(schema, dict) else [],
            "parameters": labels,
            "target_mapping_review_hint": needs_scope,
            "arbitrary_argument_review_hint": command_like,
            "review_category": category,
            "configured_capability_group": rule.capability_group if rule else None,
            "group_enabled_in_configuration": bool(
                rule and server and rule.capability_group in server.enabled_capability_groups
            ),
            "selected_in_configuration": bool(rule and rule.enabled),
            "configured_schema_matches": bool(rule and rule.expected_schema_hash == row["tool_schema_hash"]),
            "integration_status": (
                "schema_pinned_and_live_monitoring_verified"
                if verified_read else
                "advertised_without_verified_monitoring_evidence"
            ),
        })
    out = ROOT / "state/hexstrike-tool-inventory.json"
    out.write_text(json.dumps({
        "source_database": str(DB.relative_to(ROOT)),
        "run_id": run["run_id"],
        "advertised_tool_count": len(items),
        "server_enabled_in_configuration": bool(server and server.enabled),
        "tools": items,
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    document = ROOT / "docs/hexstrike-capability-readiness.md"
    document.write_text(
        "# HexStrike MCP capability readiness (offline inventory)\n\n"
        "This report combines a saved MCP discovery run, verified monitoring evidence, "
        "and the current local configuration. The review categories identify checks still required "
        "before a capability can be considered for use.\n\n"
        f"- Source run: `{run['run_id']}`\n"
        f"- Advertised tool schemas: **{len(items)}**\n"
        f"- Live, schema-pinned monitoring verified: **{len(verified_names)}** ({', '.join(verified_names) or 'none'}).\n"
        f"- Additional advertised tools requiring per-tool mapping and testing: **{len(items)-len(verified_names)}**.\n"
        f"- Parent server enabled in the current configuration: **{bool(server and server.enabled)}**.\n"
        f"- Enabled capability groups in the current configuration: "
        f"**{', '.join(server.enabled_capability_groups) if server else 'none'}**.\n"
        "- Complete schema-fingerprint and parameter inventory: "
        "`state/hexstrike-tool-inventory.json` (locally generated; gitignored).\n\n"
        "## Review categories\n\n"
        "| Category | Tools |\n| --- | ---: |\n"
        + "".join(f"| {category} | {count} |\n" for category, count in sorted(
            Counter(item["review_category"] for item in items).items()
        ))
        + "\n## Remaining work\n\n"
        "1. Determine each tool's backend executable/dependency availability on Windows or an authorised isolated runner.\n"
        "2. Categorise actual side effects and schema fields; identify target, method, request budget and concurrency cost.\n"
        "3. Add exact tool schema pins and scope-bound argument mappings only after source review.\n"
        "4. Test locally with owned fixtures; distinguish mocked discovery, live connection and real invocation.\n"
        "5. Preserve the frozen program policy and never auto-authorise all tools because they were discovered.\n\n"
        "## Inventory notes\n\n"
        "The schema review uses the gateway's recursive parameter checks, including nested definitions. "
        "A command or filesystem flag causes the gateway to deny the schema. Target fields require "
        "a reviewed scope mapping. Unrecognized parameters require behavior review. "
        "Each category covers the first applicable check in that order. Historical evidence and "
        "current selection are reported separately because either can change independently.\n\n"
        "## Per-tool review\n\n"
        "| Tool | Review category | Capability group | Selected in configuration | Schema pin matches |\n"
        "| --- | --- | --- | --- | --- |\n"
        + "".join(
            f"| `{item['name']}` | {item['review_category']} | "
            f"{item['configured_capability_group'] or 'Unmapped'} | "
            f"{'Yes' if item['selected_in_configuration'] else 'No'} | "
            f"{'Yes' if item['configured_schema_matches'] else 'No'} |\n"
            for item in items
        ),
        encoding="utf-8",
    )
    print("Saved", len(items), "real advertised tool schemas from run", run["run_id"])
    print("Generated", out, "and", document)


if __name__ == "__main__":
    main()
