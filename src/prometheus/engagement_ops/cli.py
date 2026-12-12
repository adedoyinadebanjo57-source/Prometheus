# SPDX-License-Identifier: AGPL-3.0-only
"""User-facing stateful planning, shared by existing assessment CLI entry points."""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import asdict
from pathlib import Path

import typer

from prometheus.config import ProgramConfig, default_config_path, load_app_config, load_program_config
from prometheus.crawler import ReconCrawler
from prometheus.database import Database
from prometheus.engagement_ops.journal import PlanningJournal
from prometheus.engagement_ops.loop import EngagementLoop, LoopLimits
from prometheus.engagement_ops.state import EngagementStore, safe_text
from prometheus.ollama import OllamaClient
from prometheus.scope import create_run_snapshot


def select_run(database, run_id=None, snapshot=None):
    with database.transaction() as connection:
        if run_id:
            row = connection.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
        elif snapshot:
            row = connection.execute(
                "SELECT * FROM runs WHERE scope_hash=? ORDER BY started_at DESC,rowid DESC LIMIT 1",
                (snapshot.scope_hash,),
            ).fetchone()
        else:
            row = connection.execute("SELECT * FROM runs ORDER BY started_at DESC,rowid DESC LIMIT 1").fetchone()
    if row is None:
        raise ValueError("No matching assessment exists; activate a reviewed program with assessment start first")
    stored = create_run_snapshot(ProgramConfig.model_validate(json.loads(row["snapshot_json"])["program"]))
    if snapshot and stored.scope_hash != snapshot.scope_hash:
        raise ValueError("Selected assessment differs from the reviewed program")
    return row["run_id"], stored


def render_state(console, view):
    console.print(f"Engagement: {safe_text(view.program_name)} | {view.status}", markup=False)
    console.print(
        f"Assets: {len(view.assets)}; endpoints: {len(view.endpoints)}; observations: {len(view.observations)}; "
        f"hypotheses/findings: {len(view.findings)}; recorded steps: {len(view.actions)}",
        markup=False,
    )
    reviews = [o for o in view.observations if o.get("review_record_type") == "advisory_skill_recommendation"]
    if reviews:
        questions = {o["review_question_id"] for o in reviews}
        console.print(
            f"Skill review: {len(questions)} advisory questions; no execution or verification authority.", markup=False
        )
    for item in [o for o in view.observations if o["source"].startswith(("analysis_results:", "llm_calls:"))][-8:]:
        console.print(
            f"  Analysis: {item.get('outcome', item['status'])} | {item['model_name']} | unverified", markup=False
        )
    for asset in view.assets[:12]:
        console.print(
            f"  {asset['host']} | {asset['service']}:{asset['port']} | IP: "
            + (", ".join(asset["observed_ips"]) or "not recorded"),
            markup=False,
        )
    for endpoint in view.endpoints[:16]:
        console.print(
            f"  {endpoint['method']} {endpoint['url']} | parameters: " + ", ".join(endpoint["parameters"]), markup=False
        )
    for finding in view.findings[:12]:
        console.print(f"  {finding.vulnerability_type}: {safe_text(finding.title)} | {finding.status}", markup=False)
    completed = sum(row["status"] == "completed" for row in view.actions)
    attention = sum(row["status"] in {"blocked", "needs_review"} for row in view.actions)
    pending = sum(row["status"] in {"planned", "executing"} for row in view.actions)
    console.print(f"Actions: {completed} completed; {attention} blocked/review; {pending} pending", markup=False)
    for row in view.actions[-8:]:
        capability = json.loads(row["plan_json"]).get("tool_name") or "unsupported"
        console.print(f"  Action: {capability} | {row['status']} | {safe_text(row['reason'], 400)}", markup=False)
    for cycle in view.cycles[-8:]:
        proposal = json.loads(cycle["proposal_json"] or "{}")
        console.print(
            f"  Planning: {cycle['status']} | {proposal.get('capability') or proposal.get('decision', 'awaiting proposal')}"
            f" — {safe_text(cycle['reason'], 500)}",
            markup=False,
        )
    open_count = sum(f.status in {"candidate", "needs_review"} for f in view.findings)
    review_count = sum(f.status in {"test_attempted", "needs_review"} for f in view.findings)
    console.print(
        f"Remaining work: {open_count} open hypotheses; unsupported or blocked areas require review."
        " Completed requests do not establish target safety.",
        markup=False,
    )
    console.print(f"Findings awaiting operator review: {review_count}", markup=False)
    for gap in view.gaps[:8]:
        console.print(f"  Gap: {gap['reason']}", markup=False)


def execute_planning(
    database,
    snapshot,
    run_id,
    *,
    console,
    data_root=Path("recon_data"),
    limits=LoopLimits(),
    with_mcp=False,
    mcp_config=None,
    allowed_capabilities=None,
):
    from prometheus import cli  # Reuse existing RAG/remote-transfer consent helpers.

    app_config = load_app_config()
    if not cli._confirm_remote_source_transfer(app_config.ollama.base_url, "bounded engagement planning context"):
        raise ValueError("local model planning was cancelled")
    retrieval_client = None
    try:
        with OllamaClient(
            app_config.ollama, timeout_seconds=min(app_config.ollama.timeout_seconds, limits.maximum_seconds)
        ) as model:
            retriever, retrieval_client = cli._planner_knowledge_retriever(database, ollama_client=model)

            async def run():
                gateway = None
                try:
                    if with_mcp:
                        from prometheus.mcp_tools.gateway import MCPGateway, OfficialMCPConnector
                        from prometheus.mcp_tools.models import load_mcp_config

                        gateway = MCPGateway(
                            load_mcp_config(mcp_config or default_config_path("mcp.yaml")),
                            connector=OfficialMCPConnector(),
                            database=database,
                            snapshot=snapshot,
                            run_id=run_id,
                            data_root=data_root,
                            pii_patterns=app_config.redaction.pii_patterns,
                        )
                        health = await gateway.connect_all()
                        for item in health:
                            if not item.connected:
                                EngagementStore(database, snapshot).gap(
                                    run_id,
                                    f"mcp_connection:{item.server_name}",
                                    "Configured MCP server is unavailable or disabled; see existing MCP status",
                                )

                    def progress(event):
                        detail = f" | {event['capability']}" if event["capability"] else ""
                        console.print(f"Planning {event['stage']}: {event['status']}{detail}", markup=False)

                    from prometheus.native.inventory import NativeReconService
                    from prometheus.native.tools import CONTRACTS

                    native = (
                        NativeReconService(database, snapshot, run_id, app_config.native_tools, data_root=data_root)
                        if any(getattr(app_config.native_tools, name).enabled for name in CONTRACTS)
                        else None
                    )
                    return await EngagementLoop(
                        database,
                        snapshot,
                        model,
                        app_config,
                        data_root=data_root,
                        knowledge_retriever=retriever,
                        gateway=gateway,
                        allowed_capabilities=allowed_capabilities,
                        on_event=progress,
                        native_service=native,
                    ).run(run_id, limits=limits)
                finally:
                    if gateway:
                        await gateway.close()

            result = asyncio.run(run())
            console.print(
                f"AI planning: {result.iterations} cycles; {result.tool_calls} tool/request calls.", markup=False
            )
            console.print(f"Stopped: {result.stop_reason}", markup=False)
            console.print(f"Model lifecycle: {json.dumps(model.lifecycle_metrics, sort_keys=True)}", markup=False)
            render_state(console, EngagementStore(database, snapshot).read(run_id))
            if result.failed:
                raise ValueError(f"AI assessment stopped for review: {result.stop_reason}")
            return result
    finally:
        if retrieval_client:
            retrieval_client.close()


def register_engagement_commands(assessment_app, console):
    @assessment_app.command("state")
    def state(
        database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
        run_id: str | None = typer.Option(None, "--run"),
    ):
        """Show the latest saved engagement inventory and planning results without internal IDs."""
        try:
            if not database_path.is_file():
                raise ValueError("No saved assessment database was found")
            with Database(database_path) as database:
                run, snapshot = select_run(database, run_id)
                render_state(console, EngagementStore(database, snapshot).refresh(run))
        except Exception as exc:
            console.print(f"Cannot load engagement: {safe_text(exc)}", markup=False)
            raise typer.Exit(code=2) from exc

    @assessment_app.command("recover-planning")
    def recover(
        acknowledge: bool = typer.Option(False, "--acknowledge-interruption"),
        database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
        run_id: str | None = typer.Option(None, "--run"),
    ):
        """Acknowledge an interrupted planning cycle while paused; grants no replay permission."""
        try:
            if not acknowledge or not database_path.is_file():
                raise ValueError("A saved paused assessment and --acknowledge-interruption are required")
            with Database(database_path) as database:
                run, snapshot = select_run(database, run_id)
                count = PlanningJournal(database, snapshot).recover(run)
                console.print(f"Recorded {count} interrupted cycles for review; no action was replayed.")
        except Exception as exc:
            console.print(f"Cannot recover planning: {safe_text(exc)}", markup=False)
            raise typer.Exit(code=2) from exc

    @assessment_app.command("investigate")
    def investigate(
        program_file: Path = typer.Option(..., "--program", exists=True, dir_okay=False),
        run_id: str | None = typer.Option(None, "--run"),
        target: str | None = typer.Option(None, "--target"),
        database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
        data_root: Path = typer.Option(Path("recon_data"), "--data-root"),
        maximum_iterations: int = typer.Option(4, "--max-iterations", min=1, max=20),
        maximum_calls: int = typer.Option(6, "--max-tool-calls", min=1, max=100),
        maximum_per_capability: int = typer.Option(3, "--max-per-capability", min=1, max=20),
        maximum_seconds: int = typer.Option(300, "--max-seconds", min=1, max=600),
        with_mcp: bool = typer.Option(False, "--with-mcp"),
        mcp_config: Path | None = typer.Option(None, "--mcp-config", exists=True, dir_okay=False),
        summary_file: Path | None = typer.Option(None, "--summary-file"),
    ):
        """Collect optional in-scope evidence, then plan, validate and record supported next steps."""
        try:
            if not database_path.is_file():
                raise ValueError("Activate the reviewed assessment before investigation")
            snapshot = create_run_snapshot(load_program_config(program_file))
            with Database(database_path) as database:
                run, snapshot = select_run(database, run_id, snapshot)
                database.require_active_assessment(run, snapshot)
                if target:
                    snapshot.check_url(target)
                    if "passive_collection" not in snapshot.program.activity.permitted_classes:
                        raise ValueError("Frozen policy does not permit discovery")
                    app_config = load_app_config()
                    console.print("Discovery started: collecting only the frozen in-scope target.", markup=False)
                    discovery_started = time.monotonic()
                    crawl = ReconCrawler(
                        snapshot,
                        database,
                        data_root=data_root,
                        include_css=app_config.crawling.include_css,
                        include_source_maps=app_config.crawling.include_source_maps,
                        beautify_javascript=app_config.crawling.beautify_javascript,
                        cache_ttl_seconds=app_config.crawling.cache_ttl_seconds,
                        maximum_queued_urls=app_config.crawling.maximum_queued_urls,
                    ).crawl(target, run_id=run, keep_assessment_active=True)
                    if crawl.status != "completed":
                        raise ValueError(f"Discovery did not complete: {crawl.stop_reason or crawl.status}")
                    console.print(f"Discovery completed in {time.monotonic() - discovery_started:.2f}s.", markup=False)
                result = execute_planning(
                    database,
                    snapshot,
                    run,
                    console=console,
                    data_root=data_root,
                    limits=LoopLimits(maximum_iterations, maximum_calls, maximum_per_capability, maximum_seconds),
                    with_mcp=with_mcp,
                    mcp_config=mcp_config,
                )
                if summary_file:
                    view = EngagementStore(database, snapshot).read(run)
                    payload = {
                        "program": view.program_name,
                        "assessment_status": view.status,
                        "planning": asdict(result),
                        "assets": view.assets,
                        "endpoints": view.endpoints,
                        "hypotheses": [
                            {"title": safe_text(f.title), "status": f.status, "category": f.vulnerability_type}
                            for f in view.findings
                        ],
                        "gaps": view.gaps,
                        "verification": "Operator evidence review is required",
                    }
                    with summary_file.open("x", encoding="utf-8") as handle:
                        json.dump(payload, handle, indent=2)
                    console.print(f"Saved local summary: {summary_file}", markup=False)
        except Exception as exc:
            console.print(f"Engagement stopped: {safe_text(exc, 1500)}", markup=False)
            raise typer.Exit(code=2) from exc
