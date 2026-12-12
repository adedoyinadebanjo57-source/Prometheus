# SPDX-License-Identifier: AGPL-3.0-only
"""End-to-end Caido Replay CLI QA against a temporary owned localhost fixture.

This script uses the actual Caido MCP adapter and persists a real execution
record. It does not contact any public or third-party host.
"""
from __future__ import annotations

from contextlib import ExitStack
from http.server import ThreadingHTTPServer
from pathlib import Path
from threading import Thread
import subprocess
import sys

import yaml
from dotenv import load_dotenv

from phase9_caido_local_fixture import Fixture, program_for
from fixture_cleanup import stop_qa_run
from prometheus.database import Database
from prometheus.scope import create_run_snapshot


def main() -> None:
    load_dotenv(override=False)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
    server.daemon_threads = True
    Thread(target=server.serve_forever, daemon=True).start()
    with ExitStack() as cleanup:
        cleanup.callback(server.server_close)
        cleanup.callback(server.shutdown)
        base = Path("state")
        base.mkdir(exist_ok=True)
        program = program_for(server.server_port)
        program_path = base / "phase9-cli-local-program.yaml"
        program_path.write_text(
            yaml.safe_dump(program.model_dump(mode="json")), encoding="utf-8",
        )
        snapshot = create_run_snapshot(program)
        database_path = base / "phase9-cli-local-replay.sqlite3"
        db = Database(database_path)
        cleanup.callback(db.close)
        run_id = db.create_run(snapshot)
        db.activate_assessment(
            run_id, snapshot, operator_identity_label="local-cli-qa",
            confirmed_scope_hash=snapshot.scope_hash,
            confirmed_policy_hash=snapshot.policy_hash,
        )
        cleanup.callback(stop_qa_run, db, run_id, snapshot)
        for index, (path, expected) in enumerate((
            ("/phase9-proof", 404),
            ("/phase9-proof?marker=cyberai-local", 200),
        )):
            request = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{server.server_port}\r\n"
                "Accept: application/json\r\n\r\n"
            )
            raw_path = base / f"phase9-cli-request-{index}.txt"
            raw_path.write_text(request, encoding="utf-8", newline="")
            result = subprocess.run([
                sys.executable, "-m", "prometheus",
                "caido", "replay", "--program", str(program_path),
                "--run-id", run_id, "--raw-file", str(raw_path),
                "--host", "127.0.0.1", "--port", str(server.server_port),
                "--database", str(database_path),
                "--data-root", str(base / "phase9-cli-live-evidence"),
            ], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
            output = result.stdout + result.stderr
            print(output.strip())
            if result.returncode != 0 or f"Replay HTTP {expected}" not in output:
                raise RuntimeError(
                    f"CLI Replay #{index} failed: exit={result.returncode}, expected={expected}"
                )
        print(f"PASS: Caido user-facing CLI Replay, two scoped calls; run={run_id}")


if __name__ == "__main__":
    main()
