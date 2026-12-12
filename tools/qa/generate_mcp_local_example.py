# SPDX-License-Identifier: AGPL-3.0-only
"""Generate reviewed local-only Caido and HexStrike MCP example profiles.

Run from repository root. Never activates an assessment or sends a request.
"""
from pathlib import Path

import yaml

from prometheus.config import ProgramConfig, load_program_config
from prometheus.mcp_tools.gateway import MCPConfig, load_mcp_config


def main() -> None:
    root = Path.cwd()
    raw_mcp = load_mcp_config(root / "config/mcp.yaml").model_dump(mode="json")
    for server in raw_mcp["servers"]:
        if server["name"] == "caido_mcp":
            server["enabled"] = True
            server["tools"]["caido_send_request"]["enabled"] = True
        elif server["name"] == "hexstrike_mcp":
            server["enabled"] = True
    MCPConfig.model_validate(raw_mcp)
    out_mcp = root / "config/mcp-authorized-local.example.yaml"
    out_mcp.write_text(
        "# Local fixture example only. No server connects until a scoped assessment runs.\n"
        + yaml.safe_dump(raw_mcp, sort_keys=False), encoding="utf-8"
    )

    data = load_program_config(
        root / "config/programs/example-program.yaml"
    ).model_dump(mode="json")
    data.update({
        "program_id": "local-mcp-fixture",
        "program_name": "Operator-owned localhost MCP fixture",
        "program_url": "http://127.0.0.1:9001/",
        "authorization_reference": "TEMPLATE ONLY - operator-owned 127.0.0.1 fixture",
        "reviewed_at": "2026-11-20",
        "reviewed_by": "local-example-operator",
    })
    data["scope"].update({
        "in_scope_hosts": ["127.0.0.1"],
        "private_lab_hosts": ["127.0.0.1"],
        "permitted_schemes": ["http"],
        "permitted_ports": [9001],
    })
    data["activity"]["permitted_classes"] = [
        "passive_collection", "active_validation",
    ]
    data["activity"]["rules_of_engagement"] = (
        "EXAMPLE ONLY: user-owned 127.0.0.1:9001 test fixture; "
        "non-destructive GET/HEAD, no real-world targets."
    )
    data["limits"].update({
        "maximum_requests": 5, "concurrency": 1, "requests_per_second": 1,
    })
    policy = data["execution_policy"]
    policy["mode"] = "autonomous_authorized_assessment"
    policy["individual_action_approval"] = False
    policy["tools"].update({"caido_mcp": True, "hexstrike_mcp": True})
    policy["enabled_mcp_servers"] = ["caido_mcp", "hexstrike_mcp"]
    policy["mcp_tool_allowlist"] = [
        "caido_mcp/caido_send_request",
        "hexstrike_mcp/server_health",
        "hexstrike_mcp/get_cache_stats",
    ]
    policy["limits"].update({"max_requests_per_run": 5, "max_concurrency": 1})
    ProgramConfig.model_validate(data)
    out_program = root / "config/programs/local-owned-target.example.yaml"
    out_program.write_text(
        "# TEMPLATE ONLY; replace target and authorization for your own assessment.\n"
        + yaml.safe_dump(data, sort_keys=False), encoding="utf-8"
    )
    print("Generated valid examples:", out_mcp, out_program)


if __name__ == "__main__":
    main()
