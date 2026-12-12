# SPDX-License-Identifier: AGPL-3.0-only
"""Scoped, evidence-linked Caido Replay from an already activated assessment.

Unlike the HAR preview, this command transmits one request through the MCP Gateway.
It never creates or broadens an assessment or modifies persistent MCP permissions.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import typer
from rich.console import Console

from prometheus.config import load_app_config, load_program_config
from prometheus.database import Database
from prometheus.mcp_tools.gateway import (
    MCPConfig,
    MCPGateway,
    MCPGatewayError,
    OfficialMCPConnector,
)
from prometheus.mcp_tools.models import load_mcp_config
from prometheus.scope import create_run_snapshot


def register_caido_replay_command(app: typer.Typer) -> None:
    """Attach the policy-bound live Replay command to the existing Caido CLI."""

    @app.command("replay")
    def caido_replay(
        program_file: Path = typer.Option(..., "--program", exists=True, dir_okay=False),
        run_id: str = typer.Option(..., "--run-id"),
        raw_file: Path = typer.Option(..., "--raw-file", exists=True, dir_okay=False),
        host: str = typer.Option(..., "--host"),
        port: int = typer.Option(..., "--port", min=1, max=65535),
        tls: bool = typer.Option(False, "--tls/--no-tls"),
        config_file: Path = typer.Option(Path("config/mcp.yaml"), "--config", exists=True, dir_okay=False),
        database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database", exists=True, dir_okay=False),
        data_root: Path = typer.Option(Path("recon_data"), "--data-root"),
    ) -> None:
        """Replay one bounded GET/HEAD via the reviewed Caido MCP, without extra prompts."""
        console = Console()
        try:
            with raw_file.open("rb") as stream:
                raw_bytes = stream.read(100_001)
            if not 1 <= len(raw_bytes) <= 100_000 or b"\x00" in raw_bytes:
                raise MCPGatewayError("raw request must be non-empty UTF-8 text under 100 KB")
            raw = raw_bytes.decode("utf-8")
            snapshot = create_run_snapshot(load_program_config(program_file))
            policy = snapshot.program.execution_policy
            if (
                "active_validation" not in snapshot.program.activity.permitted_classes
                or "caido_mcp" not in policy.enabled_mcp_servers
                or "caido_mcp/caido_send_request" not in policy.mcp_tool_allowlist
                or policy.individual_action_approval
            ):
                raise MCPGatewayError(
                    "run policy must explicitly permit active Caido Replay without individual approval"
                )
            config_data = load_mcp_config(config_file).model_dump(mode="json")
            caido = next((s for s in config_data["servers"] if s["name"] == "caido_mcp"), None)
            if caido is None or "caido_send_request" not in caido["tools"]:
                raise MCPGatewayError("Caido Replay is not configured with a reviewed schema pin")
            rule = caido["tools"]["caido_send_request"]
            if not caido["reviewed_source"] or not rule.get("expected_schema_hash"):
                raise MCPGatewayError("Caido Replay requires a reviewed server and pinned runtime schema")
            # Activation is ephemeral, bound to this pre-existing frozen assessment only.
            caido["enabled"] = True
            rule["enabled"] = True
            config = MCPConfig.model_validate(config_data)
            database = Database(database_path)
            try:
                database.require_active_assessment(run_id, snapshot)
                gateway = MCPGateway(
                    config,
                    connector=OfficialMCPConnector(),
                    database=database,
                    snapshot=snapshot,
                    run_id=run_id,
                    data_root=data_root,
                    pii_patterns=load_app_config().redaction.pii_patterns,
                )

                async def execute():
                    try:
                        states = await gateway.connect_all(only_server="caido_mcp")
                        if not states or not states[0].connected:
                            raise MCPGatewayError(
                                "Caido MCP connection failed: "
                                + (str(states[0].error) if states else "no health record")
                            )
                        return await gateway.dispatch(
                            "caido_mcp/caido_send_request",
                            {
                                "raw": raw,
                                "host": host,
                                "port": port,
                                "tls": tls,
                                "useCookieJar": False,
                                "includeBody": True,
                                "bodyLimit": 1000,
                            },
                        )
                    finally:
                        await gateway.close()

                record = asyncio.run(execute())
            finally:
                database.close()
            if record.stop_reason:
                raise MCPGatewayError(f"{record.stop_reason}; evidence={record.evidence_id}")
            payload = record.result if isinstance(record.result, dict) else {}
            if payload.get("is_error") or payload.get("truncated"):
                raise MCPGatewayError("Caido Replay returned an error or incomplete response")
            result = payload.get("result", {})
            status = result.get("statusCode") if isinstance(result, dict) else None
            if type(status) is not int or not 100 <= status <= 599:
                raise MCPGatewayError("Caido Replay returned no verified HTTP status")
            console.print(
                f"Replay HTTP {result['statusCode']}; execution={record.execution_id}; evidence={record.evidence_id}"
            )
        except (OSError, ValueError, UnicodeDecodeError, MCPGatewayError) as exc:
            console.print(f"Caido Replay unavailable: {exc}", markup=False)
            raise typer.Exit(code=2) from exc
