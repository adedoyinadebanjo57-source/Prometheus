# SPDX-License-Identifier: AGPL-3.0-only
"""Regression tests for the user-facing policy-bound Caido MCP Replay command."""

from __future__ import annotations

from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from typer.testing import CliRunner

from prometheus import cli
from prometheus.config import ProgramConfig, load_program_config
from prometheus.database import Database
from prometheus.scope import create_run_snapshot


def args(program: Path, raw: Path, database: Path) -> list[str]:
    return [
        "caido",
        "replay",
        "--program",
        str(program),
        "--run-id",
        "example-run",
        "--raw-file",
        str(raw),
        "--host",
        "app.example.test",
        "--port",
        "443",
        "--tls",
        "--database",
        str(database),
    ]


def test_caido_replay_denies_passive_policy_before_connecting(tmp_path, monkeypatch):
    raw = tmp_path / "request.txt"
    raw.write_bytes(b"GET /demo HTTP/1.1\r\nHost: app.example.test\r\n\r\n")
    database = tmp_path / "dummy.db"
    database.touch()

    class NoConnect:
        def __init__(self):
            raise AssertionError("a passive policy must not start Caido")

    monkeypatch.setattr("prometheus.caido_replay_cli.OfficialMCPConnector", NoConnect)
    result = CliRunner().invoke(
        cli.app,
        args(Path("config/programs/example-program.yaml"), raw, database),
    )
    assert result.exit_code == 2
    assert "run policy must explicitly permit active Caido Replay" in result.output


def test_caido_request_file_read_is_bounded(tmp_path, monkeypatch):
    raw = tmp_path / "oversized.txt"
    raw.touch()
    database = tmp_path / "unused.db"
    database.touch()
    opened = Path.open

    class Oversized(BytesIO):
        def read(self, size=-1):
            assert 0 < size <= 100_001, "unbounded raw request allocation"
            return b"x" * size

    def open_file(path, *args, **kwargs):
        return Oversized() if path == raw else opened(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", open_file)
    result = CliRunner().invoke(cli.app, args(Path("config/programs/example-program.yaml"), raw, database))
    assert result.exit_code == 2 and "100 KB" in result.output


@pytest.mark.parametrize("stop_reason", [None, "fixture stop condition"])
def test_caido_replay_requires_existing_assessment_and_preserves_main_config(
    tmp_path,
    monkeypatch,
    stop_reason,
):
    source = load_program_config("config/programs/example-program.yaml").model_dump(mode="json")
    source["activity"]["permitted_classes"] = [
        "passive_collection",
        "active_validation",
    ]
    policy = source["execution_policy"]
    policy["tools"]["caido_mcp"] = True
    policy["enabled_mcp_servers"] = ["caido_mcp"]
    policy["mcp_tool_allowlist"] = ["caido_mcp/caido_send_request"]
    policy["individual_action_approval"] = False
    program = tmp_path / "program.yaml"
    program.write_text(yaml.safe_dump(source), encoding="utf-8")
    snapshot = create_run_snapshot(ProgramConfig.model_validate(source))

    database_path = tmp_path / "active.db"
    db = Database(database_path)
    run_id = db.create_run(snapshot)
    db.activate_assessment(
        run_id,
        snapshot,
        operator_identity_label="qa-local",
        confirmed_scope_hash=snapshot.scope_hash,
        confirmed_policy_hash=snapshot.policy_hash,
    )
    db.close()
    raw = tmp_path / "request.txt"
    raw.write_bytes(b"GET /demo HTTP/1.1\r\nHost: app.example.test\r\n\r\n")
    observed = []

    class FakeGateway:
        def __init__(self, cfg, **kwargs):
            caido = next(s for s in cfg.servers if s.name == "caido_mcp")
            assert caido.enabled is True
            assert caido.tools["caido_send_request"].enabled is True
            assert kwargs["run_id"] == run_id

        async def connect_all(self, **kwargs):
            observed.append(("connect", kwargs))
            return (SimpleNamespace(connected=True),)

        async def dispatch(self, name, arguments):
            observed.append(("dispatch", name, arguments))
            return SimpleNamespace(
                execution_id="E-test",
                evidence_id="EV-test",
                stop_reason=stop_reason,
                result={"is_error": False, "result": {"statusCode": 200}},
            )

        async def close(self):
            observed.append(("close",))

    monkeypatch.setattr("prometheus.caido_replay_cli.MCPGateway", FakeGateway)
    monkeypatch.setattr("prometheus.caido_replay_cli.OfficialMCPConnector", lambda: object())

    def run_without_io(coroutine):
        with pytest.raises(StopIteration) as done:
            coroutine.send(None)
        return done.value.value

    monkeypatch.setattr("prometheus.caido_replay_cli.asyncio", SimpleNamespace(run=run_without_io))

    invocation = args(program, raw, database_path)
    invocation[invocation.index("example-run")] = run_id
    result = CliRunner().invoke(cli.app, invocation)
    if stop_reason:
        assert result.exit_code == 2 and stop_reason in result.output and "EV-test" in result.output
    else:
        assert result.exit_code == 0, result.output
        assert "Replay HTTP 200" in result.output
    assert observed[0][0] == "connect"
    assert observed[1][1] == "caido_mcp/caido_send_request"
    assert observed[1][2]["raw"].startswith("GET /demo")
    assert observed[-1] == ("close",)
    from prometheus.mcp_tools.models import load_mcp_config

    config = load_mcp_config("config/mcp.yaml")
    assert next(s for s in config.servers if s.name == "caido_mcp").enabled is False
