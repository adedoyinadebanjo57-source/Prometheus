# SPDX-License-Identifier: AGPL-3.0-only
"""One real Caido Replay against a temporary operator-owned localhost fixture.

Run from the repository root: python tools/qa/phase9_caido_local_fixture.py
This never sends requests to public or third-party targets.
"""
import asyncio
from contextlib import ExitStack
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from dotenv import load_dotenv
from fixture_cleanup import stop_qa_run
from prometheus.config import ProgramConfig, load_program_config
from prometheus.database import Database
from prometheus.mcp_tools.gateway import MCPConfig, MCPGateway, OfficialMCPConnector, load_mcp_config
from prometheus.scope import create_run_snapshot

class Fixture(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/phase9-proof?marker=cyberai-local":
            self.send_error(404)
            return
        data = b'{"fixture":"cyberai-local","marker":"cyberai-local"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def log_message(self, *args):
        pass

def program_for(port):
    program = load_program_config("config/programs/example-program.yaml").model_dump(mode="json")
    program.update(program_id="phase9-local-proof", program_name="Owned localhost fixture",
                   program_url=f"http://127.0.0.1:{port}/",
                   authorization_reference="operator-owned in-process fixture",
                   reviewed_at="2026-11-19")
    program["scope"].update(in_scope_hosts=["127.0.0.1"], private_lab_hosts=["127.0.0.1"],
                            permitted_schemes=["http"], permitted_ports=[port])
    program["activity"]["permitted_classes"] = ["passive_collection", "active_validation"]
    program["activity"]["rules_of_engagement"] = "One bounded GET to the operator-owned localhost fixture only."
    policy = program["execution_policy"]
    policy["tools"]["caido_mcp"] = True
    policy["enabled_mcp_servers"] = ["caido_mcp"]
    policy["mcp_tool_allowlist"] = ["caido_mcp/caido_send_request"]
    policy["individual_action_approval"] = False
    policy["limits"].update(max_requests_per_run=2, max_concurrency=1)
    program["limits"].update(maximum_requests=2, concurrency=1)
    return ProgramConfig.model_validate(program)

def mcp_config_for():
    data = load_mcp_config("config/mcp.yaml").model_dump(mode="json")
    for server in data["servers"]:
        if server["name"] == "caido_mcp":
            server["enabled"] = True
            server["tools"]["caido_send_request"]["enabled"] = True
    return MCPConfig.model_validate(data)

async def live_replay(database, snapshot, run_id, port):
    gateway = MCPGateway(mcp_config_for(), connector=OfficialMCPConnector(),
                         database=database, snapshot=snapshot, run_id=run_id,
                         data_root="state/phase9-live-evidence")
    try:
        health = await gateway.connect_all(only_server="caido_mcp")
        if not health or not health[0].connected:
            raise RuntimeError(f"Caido connection failed: {health[0].error if health else 'no health'}")
        records = []
        for path, expected in (
            ("/phase9-proof", 404),
            ("/phase9-proof?marker=cyberai-local", 200),
        ):
            raw = (f"GET {path} HTTP/1.1\r\n"
                   f"Host: 127.0.0.1:{port}\r\nAccept: application/json\r\n\r\n")
            record = await gateway.dispatch("caido_mcp/caido_send_request", {
                "raw": raw, "host": "127.0.0.1", "port": port, "tls": False,
                "useCookieJar": False, "includeBody": True, "bodyLimit": 1000,
            })
            payload = record.result.get("result", {}) if isinstance(record.result, dict) else {}
            status = payload.get("statusCode") if isinstance(payload, dict) else None
            if record.result.get("is_error") or status != expected:
                raise RuntimeError(f"unexpected Replay result for {path}: HTTP {status}, expected {expected}")
            if expected == 200 and "cyberai-local" not in str(payload.get("response", {}).get("body", "")):
                raise RuntimeError("modified Replay did not return the fixture's evidence marker")
            print(f"Replay {path}: HTTP {status}; execution={record.execution_id}; evidence={record.evidence_id}")
            records.append(record)
        print("PASS: original request and modified Replay ran under one standing policy; no per-request prompt.")
        return tuple(records)
    finally:
        await gateway.close()

def main():
    load_dotenv(override=False)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    server.daemon_threads = True
    Thread(target=server.serve_forever, daemon=True).start()
    with ExitStack() as cleanup:
        cleanup.callback(server.server_close)
        cleanup.callback(server.shutdown)
        snapshot = create_run_snapshot(program_for(server.server_port))
        Path("state").mkdir(exist_ok=True)
        database = Database("state/phase9-local-replay.sqlite3")
        cleanup.callback(database.close)
        run_id = database.create_run(snapshot)
        database.activate_assessment(run_id, snapshot, operator_identity_label="local-qa-operator",
                                     confirmed_scope_hash=snapshot.scope_hash,
                                     confirmed_policy_hash=snapshot.policy_hash)
        cleanup.callback(stop_qa_run, database, run_id, snapshot)
        print(f"Fixture: {server.server_address}; run_id: {run_id}")
        asyncio.run(live_replay(database, snapshot, run_id, server.server_port))

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"Phase 9 live acceptance INCOMPLETE: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
