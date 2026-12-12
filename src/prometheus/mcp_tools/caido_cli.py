# SPDX-License-Identifier: AGPL-3.0-only
"""MCP inspection/discovery and Caido HAR/traffic CLI commands."""

from __future__ import annotations

import json
import os
from enum import StrEnum
from importlib import metadata as package_metadata
from pathlib import Path

import typer

from prometheus.caido import CaidoImportError
from prometheus.config import default_config_path
from prometheus.mcp_tools.gateway import MCPGatewayError
from prometheus.scope import create_run_snapshot
from prometheus.workflow import WorkflowError


class CaidoView(StrEnum):
    projects = "projects"
    requests = "requests"
    request = "request"
    sitemap = "sitemap"


def mcp_status(
    config_file: Path = typer.Option(
        default_config_path("mcp.yaml"),
        "--config",
        exists=True,
        dir_okay=False,
        readable=True,
    ),
) -> None:
    """Show local MCP settings without connecting to or starting any server."""
    from prometheus import cli as _cli

    console = _cli.console
    try:
        config = _cli.load_mcp_config(config_file)
        sdk_version = package_metadata.version("mcp")
    except package_metadata.PackageNotFoundError:
        sdk_version = "not installed"
    except (ValueError, OSError) as exc:
        console.print(f"[red]MCP configuration invalid:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    console.print(f"Official MCP Python SDK: {sdk_version}")
    console.print(f"Configuration: {config_file}")
    if not config.servers:
        console.print("No MCP servers are configured.")
        return
    for server in config.servers:
        status = "enabled in local config" if server.enabled else "disabled"
        console.print(
            f"{server.name}: {status}; transport={server.transport}; "
            f"version pin={server.pinned_version or 'not set'}; source reviewed={server.reviewed_source}"
        )
        if server.transport == "stdio":
            from prometheus.mcp_tools.launch import resolve_mcp_launch

            try:
                resolve_mcp_launch(server)
            except MCPGatewayError as exc:
                console.print(f"  Dependency: unavailable ({exc})")
            else:
                console.print("  Dependency: executable found; server health not verified")
        if server.tools:
            for name, rule in sorted(server.tools.items()):
                console.print(
                    f"  {name}: {'enabled' if rule.enabled else 'disabled'}; "
                    f"schema pin={(rule.expected_schema_hash or 'not set')[:12]}"
                )
        else:
            console.print("  No tool schemas are pinned.")
        credential_names = tuple(dict.fromkeys((*server.credential_env_vars, *server.credential_headers.values())))
        missing = tuple(name for name in credential_names if name not in os.environ)
        if credential_names:
            console.print(
                "  Credentials: "
                + ("configured by environment" if not missing else "missing environment names: " + ", ".join(missing))
            )
    console.print("This is configuration status only; it does not perform a server health check.")


def mcp_discover(
    server_name: str = typer.Option(..., "--server"),
    config_file: Path = typer.Option(
        default_config_path("mcp.yaml"),
        "--config",
        exists=True,
        dir_okay=False,
        readable=True,
    ),
) -> None:
    """Start one reviewed but disabled MCP server and print its actual schemas; no tools run."""
    from prometheus import cli as _cli

    console = _cli.console
    try:
        config = _cli.load_mcp_config(config_file)
        server = next((item for item in config.servers if item.name == server_name), None)
        if server is None:
            raise MCPGatewayError("server name is not present in the MCP configuration")
        if server.enabled:
            raise MCPGatewayError("schema discovery requires a disabled server configuration")
        if not server.reviewed_source or not server.source_url or not server.pinned_version:
            raise MCPGatewayError("review and pin the MCP source before starting it for discovery")
        tools = _cli.asyncio.run(_cli.discover_mcp_server(server))
    except (MCPGatewayError, ValueError, OSError, RuntimeError) as exc:
        console.print(f"[red]MCP schema discovery failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    console.print(f"Discovered {len(tools)} schema(s) from {server.name}; no tools were invoked.")
    for tool in tools:
        console.print(f"{tool.qualified_name}  version={tool.server_version or 'unknown'}")
        console.print(f"  schema_sha256={tool.schema_hash}")
        console.print("  input_schema:")
        console.print_json(json.dumps(tool.input_schema, ensure_ascii=False))
        if tool.output_schema is not None:
            console.print("  output_schema:")
            console.print_json(json.dumps(tool.output_schema, ensure_ascii=False))


def mcp_inventory(
    run_id: str = typer.Option(..., "--run-id"),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
    include_schemas: bool = typer.Option(False, "--include-schemas"),
) -> None:
    """Show tool schemas previously discovered and recorded for one assessment."""
    from prometheus import cli as _cli

    console = _cli.console
    try:
        database = _cli.Database(database_path)
        with database.transaction() as connection:
            rows = connection.execute(
                """SELECT server_name, server_version, tool_name, tool_schema_hash,
                          input_schema_json, output_schema_json, activity_class, locally_enabled,
                          schema_pinned, discovered_at
                   FROM mcp_tool_discoveries WHERE run_id=?
                   ORDER BY discovered_at, server_name, tool_name""",
                (run_id,),
            ).fetchall()
    except (ValueError, OSError) as exc:
        console.print(f"[red]MCP inventory unavailable:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        if "database" in locals():
            database.close()
    if not rows:
        console.print("No MCP tool schemas were recorded for this run.")
        return
    for row in rows:
        console.print(
            f"{row['server_name']}/{row['tool_name']}  version={row['server_version']}  "
            f"class={row['activity_class']}  enabled={bool(row['locally_enabled'])}  "
            f"schema_pinned={bool(row['schema_pinned'])}  sha256={row['tool_schema_hash']}  "
            f"discovered={row['discovered_at']}"
        )
        if include_schemas:
            console.print("  input_schema:")
            console.print_json(row["input_schema_json"])
            if row["output_schema_json"] is not None:
                console.print("  output_schema:")
                console.print_json(row["output_schema_json"])


def caido_import_har(
    file: Path = typer.Option(..., "--file", exists=True, dir_okay=False, readable=True),
    program_file: Path = typer.Option(..., "--program", exists=True, dir_okay=False, readable=True),
    run_id: str | None = typer.Option(None, "--run-id", help="Attach to an existing matching run."),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
    data_root: Path = typer.Option(Path("recon_data"), "--data-root"),
) -> None:
    """Copy a selected HAR file into local immutable storage and classify entries against scope."""
    from prometheus import cli as _cli

    console = _cli.console
    try:
        settings = _cli.load_app_config()
        snapshot = create_run_snapshot(_cli.load_program_config(program_file))
        database = _cli.Database(database_path)
        try:
            result = _cli.import_har(
                database,
                file,
                snapshot,
                data_root=data_root,
                maximum_bytes=settings.caido.maximum_har_bytes,
                maximum_entries=settings.caido.maximum_har_entries,
                run_id=run_id,
                pii_patterns=settings.redaction.pii_patterns,
            )
        finally:
            database.close()
    except (CaidoImportError, OSError, ValueError) as exc:
        console.print(f"[red]Caido HAR import failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    console.print(
        f"Imported {result.entry_count} HAR entries locally. "
        f"In scope: {result.in_scope_count}; out of scope: {result.out_of_scope_count}; "
        f"invalid: {result.invalid_count}; replay-eligible: {result.replay_eligible_count}."
    )
    console.print(f"Import: {result.import_id}; run: {result.run_id}; source hash: {result.file_hash}")
    console.print("No target request was made. Raw HAR bytes remain in local evidence storage.")


def caido_inspect(
    view: CaidoView,
    program_file: Path = typer.Option(..., "--program", exists=True, dir_okay=False),
    run_id: str = typer.Option(..., "--run-id"),
    request_id: str | None = typer.Option(None, "--request-id"),
    httpql: str | None = typer.Option(None, "--filter", help="HTTPQL filter for the requests view."),
    parent_id: str | None = typer.Option(None, "--parent-id", help="Expand a sitemap node."),
    config_file: Path = typer.Option(default_config_path("mcp.yaml"), "--config", exists=True, dir_okay=False),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database", exists=True, dir_okay=False),
    data_root: Path = typer.Option(Path("recon_data"), "--data-root"),
) -> None:
    """Inspect stored traffic from an authorized Caido project through an active run."""
    from prometheus import cli as _cli

    console = _cli.console
    if (view == CaidoView.request) != bool(request_id):
        raise typer.BadParameter("Use --request-id with the request view.")
    if httpql is not None and view != CaidoView.requests:
        raise typer.BadParameter("--filter applies to requests.")
    if parent_id is not None and view != CaidoView.sitemap:
        raise typer.BadParameter("--parent-id applies to sitemap.")
    calls = {
        CaidoView.projects: ("caido_list_projects", {}),
        CaidoView.requests: ("caido_list_requests", {"limit": 20, **({"httpql": httpql} if httpql else {})}),
        CaidoView.request: (
            "caido_get_request",
            {
                "ids": [request_id],
                "bodyLimit": 2000,
                "include": ["metadata", "requestHeaders", "requestBody", "responseHeaders", "responseBody"],
            },
        ),
        CaidoView.sitemap: ("caido_get_sitemap", {"parentId": parent_id} if parent_id else {}),
    }
    name, arguments = calls[view]
    try:
        config = _cli.load_mcp_config(config_file)
        server = next((s for s in config.servers if s.name == "caido_mcp"), None)
        rule = server.tools.get(name) if server else None
        if not server or not server.enabled or not rule or not rule.enabled:
            raise MCPGatewayError("Select an enabled Caido server and read tool in the MCP profile.")
        if not rule.require_read_only_annotation or rule.activity_class != "passive_collection":
            raise MCPGatewayError("Inspection requires a passive tool with read-only annotations.")
        snapshot = create_run_snapshot(_cli.load_program_config(program_file))
        database = _cli.Database(database_path)
        try:
            database.require_active_assessment(run_id, snapshot)
            gateway = _cli.MCPGateway(
                config,
                connector=_cli.OfficialMCPConnector(),
                database=database,
                snapshot=snapshot,
                run_id=run_id,
                data_root=data_root,
                pii_patterns=_cli.load_app_config().redaction.pii_patterns,
            )

            async def read():
                try:
                    await gateway.connect_all(only_server="caido_mcp")
                    return await gateway.dispatch(f"caido_mcp/{name}", arguments)
                finally:
                    await gateway.close()

            record = _cli.asyncio.run(read())
        finally:
            database.close()
        console.print(f"Evidence: {record.evidence_id}")
        payload = record.result.get("result")
        if record.result.get("is_error") or record.result.get("truncated"):
            raise MCPGatewayError("Caido returned an error or an incomplete result.")
        if view == CaidoView.request:
            if not isinstance(payload, dict) or payload.get("error") or payload.get("id") != request_id:
                raise MCPGatewayError("Caido could not return the selected request.")
        console.print_json(json.dumps(payload, ensure_ascii=True))
    except (OSError, ValueError, MCPGatewayError) as exc:
        console.print(str(exc), markup=False)
        raise typer.Exit(code=2) from exc


def caido_entries(
    import_id: str = typer.Option(..., "--import-id"),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """List imported HAR entries with redacted URLs and deterministic scope decisions."""
    from prometheus import cli as _cli

    console = _cli.console
    database = _cli.Database(database_path)
    try:
        with database.transaction() as connection:
            rows = connection.execute(
                """SELECT ordinal, request_id, response_id, method, url, response_status,
                          scope_decision, scope_reason, replay_eligible, replay_block_reason
                   FROM caido_entries WHERE import_id=? ORDER BY ordinal""",
                (import_id,),
            ).fetchall()
    finally:
        database.close()
    if not rows:
        console.print("No entries found for that import.")
        return
    for row in rows:
        status = row["response_status"] if row["response_status"] is not None else "n/a"
        replay = "eligible" if row["replay_eligible"] else f"blocked: {row['replay_block_reason']}"
        console.print(
            f"#{row['ordinal']} {row['method']} {row['url']} status={status} "
            f"scope={row['scope_decision']} replay={replay} "
            f"request_id={row['request_id'] or 'n/a'} response_id={row['response_id'] or 'n/a'}",
            markup=False,
        )
        if row["scope_reason"]:
            console.print(f"  scope reason: {row['scope_reason']}", markup=False)


def caido_replay_preview(
    import_id: str = typer.Option(..., "--import-id"),
    entry_ordinal: int = typer.Option(..., "--entry-ordinal", min=0),
    finding_id: str = typer.Option(..., "--finding-id"),
    program_file: Path = typer.Option(..., "--program", exists=True, dir_okay=False, readable=True),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Create a no-network preview for a safe imported inert-marker GET; normal approvals still apply."""
    from prometheus import cli as _cli

    console = _cli.console
    settings = _cli.load_app_config()
    if not settings.caido.replay_enabled:
        console.print("Caido replay is disabled. Set caido.replay_enabled: true in config/app.yaml first.")
        raise typer.Exit(code=2)
    try:
        snapshot = create_run_snapshot(_cli.load_program_config(program_file))
        database = _cli.Database(database_path)
        try:
            with database.transaction() as connection:
                row = connection.execute(
                    """SELECT e.*, i.run_id AS import_run_id, i.scope_hash AS import_scope_hash,
                              r.program_id
                       FROM caido_entries AS e
                       JOIN caido_imports AS i ON i.import_id=e.import_id
                         AND i.run_id=e.run_id AND i.scope_hash=e.scope_hash
                       JOIN runs AS r ON r.run_id=i.run_id AND r.scope_hash=i.scope_hash
                       WHERE e.import_id=? AND e.ordinal=?""",
                    (import_id, entry_ordinal),
                ).fetchone()
                finding = connection.execute("SELECT run_id FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
            if row is None:
                raise WorkflowError("imported entry was not found")
            if row["scope_decision"] != "in_scope" or not row["replay_eligible"]:
                raise WorkflowError(row["replay_block_reason"] or "entry is not eligible for replay")
            if row["program_id"] != snapshot.program.program_id or row["import_scope_hash"] != snapshot.scope_hash:
                raise WorkflowError("imported entry does not match the active program and scope")
            if finding is None or finding["run_id"] != row["import_run_id"]:
                raise WorkflowError("finding must belong to the same run as the imported traffic")
            raw_headers = json.loads(row["replay_headers_json"])
            if not isinstance(raw_headers, list) or any(
                not isinstance(item, list) or len(item) != 2 or not all(isinstance(value, str) for value in item)
                for item in raw_headers
            ):
                raise WorkflowError("stored replay headers are invalid")
            preview = _cli._workflow_for(database).propose(
                snapshot,
                finding_id=finding_id,
                method=row["method"],
                target_url=row["url"],
                purpose=f"Replay selected Caido request #{row['ordinal']} as an inert-marker observation.",
                expected_impact="Capture one in-scope response for review; this does not prove vulnerability impact.",
                risk="A GET can still have application side effects. No body, cookies, or credentials are replayed.",
                evidence_plan=(
                    f"Preserve Caido import {import_id} entry {row['ordinal']} provenance.",
                    "Capture and review one bounded response through the standard evidence ledger.",
                ),
                headers=tuple((str(item[0]), str(item[1])) for item in raw_headers),
            )
        finally:
            database.close()
    except (WorkflowError, ValueError, OSError, json.JSONDecodeError) as exc:
        console.print(f"[red]Caido replay preview blocked:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    _cli._print_action_preview(preview)
    console.print("No target request was made. Use the action approval and execution commands for this exact preview.")


def register_mcp_caido_commands(mcp_app: typer.Typer, caido_app: typer.Typer) -> None:
    mcp_app.command("status")(mcp_status)
    mcp_app.command("discover")(mcp_discover)
    mcp_app.command("inventory")(mcp_inventory)
    caido_app.command("import-har")(caido_import_har)
    caido_app.command("inspect")(caido_inspect)
    caido_app.command("entries")(caido_entries)
    caido_app.command("replay-preview")(caido_replay_preview)
