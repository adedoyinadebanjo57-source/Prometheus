# SPDX-License-Identifier: AGPL-3.0-only
"""Live HexStrike MCP monitoring through Prometheus's production Gateway.

Connects to a loopback backend only and invokes read-only monitor functions;
no reconnaissance, exploitation, or target interaction. Run from repo root.
"""
import asyncio
from contextlib import ExitStack
import sys
from pathlib import Path
from fixture_cleanup import stop_qa_run
from monitoring_checks import MONITORS, valid_result

from prometheus.config import ProgramConfig, load_program_config
from prometheus.database import Database
from prometheus.mcp_tools.gateway import MCPConfig, MCPGateway, OfficialMCPConnector, load_mcp_config
from prometheus.scope import create_run_snapshot


def build_snapshot():
    program = load_program_config("config/programs/example-program.yaml").model_dump(mode="json")
    program.update(program_id="phase10-monitor-only", program_name="Owned localhost HexStrike monitoring",
                   authorization_reference="operator-owned local monitoring", reviewed_at="2026-11-19")
    program["activity"]["rules_of_engagement"] = "Only read-only monitoring of localhost HexStrike."
    policy = program["execution_policy"]
    policy["tools"]["hexstrike_mcp"] = True
    policy["enabled_mcp_servers"] = ["hexstrike_mcp"]
    policy["mcp_tool_allowlist"] = [f"hexstrike_mcp/{name}" for name in MONITORS]
    policy["individual_action_approval"] = False
    return create_run_snapshot(ProgramConfig.model_validate(program))


async def invoke(db, snapshot, run_id):
    cfg = load_mcp_config("config/mcp.yaml").model_dump(mode="json")
    for server in cfg["servers"]:
        if server["name"] == "hexstrike_mcp":
            server["enabled"] = True
    gateway = MCPGateway(MCPConfig.model_validate(cfg), connector=OfficialMCPConnector(),
                         database=db, snapshot=snapshot, run_id=run_id,
                         data_root="state/phase10-live-evidence")
    try:
        health = await gateway.connect_all(only_server="hexstrike_mcp")
        print("Gateway connection:", health)
        if not health or not health[0].connected:
            raise RuntimeError("HexStrike MCP connection not established")
        records = []
        for name in MONITORS:
            entry = await gateway.dispatch(f"hexstrike_mcp/{name}", {})
            payload = entry.result
            if not valid_result(name, payload):
                raise RuntimeError(f"{name} returned an invalid monitoring result; evidence={entry.evidence_id}")
            print(name, "execution=", entry.execution_id, "evidence=", entry.evidence_id)
            records.append(entry)
        return tuple(records)
    finally:
        await gateway.close()


def main():
    snapshot = build_snapshot()
    Path("state").mkdir(exist_ok=True)
    db = Database("state/phase10-live-health.sqlite3")
    with ExitStack() as cleanup:
        cleanup.callback(db.close)
        run_id = db.create_run(snapshot)
        db.activate_assessment(run_id, snapshot, operator_identity_label="local-qa-operator",
                               confirmed_scope_hash=snapshot.scope_hash,
                               confirmed_policy_hash=snapshot.policy_hash)
        cleanup.callback(stop_qa_run, db, run_id, snapshot)
        print("HexStrike monitoring run:", run_id)
        asyncio.run(invoke(db, snapshot, run_id))
        print("PASS: real HexStrike MCP monitoring executed through Prometheus Gateway.")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"Phase 10 monitoring incomplete: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
