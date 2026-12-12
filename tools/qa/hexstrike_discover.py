# SPDX-License-Identifier: AGPL-3.0-only
"""Read real pinned HexStrike MCP schemas using Prometheus's public discovery function.

No security-tool invocations. Requires loopback HexStrike backend for fast startup.
"""
import asyncio
from prometheus.mcp_tools.gateway import discover_mcp_server, load_mcp_config

server = next(
    item for item in load_mcp_config("config/mcp.yaml").servers
    if item.name == "hexstrike_mcp"
)
async def main():
    tools = await discover_mcp_server(server)
    print("Prometheus production discovery found", len(tools), "HexStrike tools")
    for item in tools:
        if item.name in {"server_health", "get_cache_stats"}:
            print("MONITOR:", item.name, "version:", item.server_version,
                  "schema_sha256:", item.schema_hash,
                  "input_schema:", item.input_schema,
                  "output_schema:", item.output_schema,
                  "annotations:", item.annotations)
if __name__ == "__main__":
    asyncio.run(main())
