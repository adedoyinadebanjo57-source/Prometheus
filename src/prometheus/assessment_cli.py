# SPDX-License-Identifier: AGPL-3.0-only
"""Program profile and assessment lifecycle CLI commands."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import replace
from pathlib import Path

import httpx
import typer

from prometheus.assessment_sequence import build_authorized_sequence_plan, build_sequence_plan
from prometheus.autonomous_planner import AssessmentPlanner
from prometheus.config import ExecutionPolicyConfig
from prometheus.engagement import require_confirmed
from prometheus.findings import FindingRecord
from prometheus.knowledge import KnowledgeError
from prometheus.ollama import OllamaClient
from prometheus.program_rules import attach_rules_source
from prometheus.program_setup import build_passive_program, save_program_profile
from prometheus.release_management import ReleaseError, ReleaseManager
from prometheus.scope import ScopeViolation, create_run_snapshot
from prometheus.workflow import WorkflowError


def create_program(
    target: str | None = typer.Option(
        None, "--target", help="Exact target origin, for example https://app.example.test/."
    ),
    rules_url: str | None = typer.Option(None, "--rules-url", help="HTTPS link to the written program rules."),
    rules_summary: str | None = typer.Option(
        None, "--rules-summary", help="Your short summary of the permitted activity."
    ),
    operator: str | None = typer.Option(None, "--operator", help="Your operator label for review records."),
    program_id: str | None = typer.Option(
        None, "--program-id", help="Optional local ID when one host belongs to multiple programs."
    ),
    all_paths: bool = typer.Option(
        False, "--all-paths", help="Confirm written rules permit passive collection across the entire host."
    ),
    allowed_paths: str | None = typer.Option(
        None, "--allowed-paths", help="Comma-separated allowed path globs, for example /shop/*."
    ),
    excluded_paths: str | None = typer.Option(None, "--excluded-paths", help="Comma-separated excluded path globs."),
    start_url: str | None = typer.Option(
        None, "--start-url", help="In-scope starting URL when allowed paths are restricted."
    ),
) -> None:
    """Create a passive-only program profile without making network requests."""
    from prometheus import cli as _cli

    console = _cli.console
    guided = any(value is None for value in (target, rules_url, rules_summary, operator))
    target = target or _cli.typer.prompt("Exact target origin (https://host/)")
    rules_url = rules_url or _cli.typer.prompt("HTTPS link to written program rules")
    rules_summary = rules_summary or _cli.typer.prompt("What do the rules permit on this host?")
    operator = operator or _cli.typer.prompt("Your operator label")
    if not all_paths and allowed_paths is None:
        all_paths = _cli.typer.confirm(
            "Do the written rules allow passive collection across every path on this exact host?",
            default=False,
        )
        if not all_paths:
            allowed_paths = _cli.typer.prompt("Allowed path patterns, comma-separated (for example /shop/*)")
    if excluded_paths is None:
        excluded_paths = (
            _cli.typer.prompt(
                "Excluded path patterns, comma-separated (leave blank if none)",
                default="",
                show_default=False,
            )
            if guided
            else ""
        )
    try:
        program = build_passive_program(
            target=target,
            rules_url=rules_url,
            rules_summary=rules_summary,
            operator=operator,
            program_id=program_id,
            all_paths=all_paths,
            allowed_paths=tuple(part.strip() for part in (allowed_paths or "").split(",") if part.strip()),
            excluded_paths=tuple(part.strip() for part in excluded_paths.split(",") if part.strip()),
        )
        snapshot = create_run_snapshot(program)
        if not all_paths and start_url is None:
            start_url = _cli.typer.prompt("Starting URL inside an allowed path")
        start = snapshot.check_url(start_url or target)
        path = save_program_profile(program, Path("state/programs") / f"{program.program_id}.yaml")
    except (ValueError, OSError) as exc:
        console.print(f"[red]Profile not created:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    console.print(f"Created: {path}")
    console.print(f"Exact host: {program.scope.in_scope_hosts[0]}")
    console.print("Enabled activity: passive collection only; no MCP tools or active validation.")
    console.print(f"Scope hash: {snapshot.scope_hash}")
    console.print(f"Execution policy hash: {snapshot.policy_hash}")
    launcher = "prometheus"
    console.print(f"Next: {launcher} program validate --file {path}")
    console.print("Review the written rules and both hashes, then run:")
    console.print(
        f"{launcher} assessment start "
        f"--program {path} --operator YOUR_NAME "
        f"--confirm-scope-hash {snapshot.scope_hash} "
        f"--confirm-policy-hash {snapshot.policy_hash}"
    )
    console.print(f"{launcher} recon run --program {path} --run-id RUN_ID --target {start.url}")
    console.print("No network request was made and no assessment was started.")


def validate_program(
    file: Path = typer.Option(
        ...,
        "--file",
        exists=True,
        dir_okay=False,
        readable=True,
        help="Program scope YAML file to validate.",
    ),
) -> None:
    """Validate a scope profile and print its immutable snapshot hash."""
    from prometheus import cli as _cli

    console = _cli.console
    try:
        program = _cli.load_program_config(file)
        snapshot = create_run_snapshot(program)
    except Exception as exc:
        console.print(f"[red]Invalid program profile:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    console.print(f"[green]Program profile valid:[/green] {program.program_id}")
    console.print(f"Scope hash: {snapshot.scope_hash}")
    console.print(f"Execution policy hash: {snapshot.policy_hash}")
    console.print(f"In-scope host patterns: {len(program.scope.in_scope_hosts)}")
    console.print(f"In-scope hosts: {', '.join(program.scope.in_scope_hosts)}")
    console.print(f"Excluded hosts: {', '.join(program.scope.excluded_hosts) or 'none recorded'}")
    console.print(f"Excluded paths: {', '.join(program.scope.excluded_paths) or 'none recorded'}")
    console.print(f"Permitted activities: {', '.join(program.activity.permitted_classes)}")
    console.print(f"Authentication resources: {', '.join(program.approved_test_resources) or 'none recorded'}")
    if program.rules_source is not None:
        console.print(
            f"Attached rules: {program.rules_source.source_url} | "
            f"version {program.rules_source.version} | SHA-256 {program.rules_source.sha256}"
        )
    console.print("No network request was made.")


def attach_program_rules(
    program_file: Path = typer.Option(..., "--program", exists=True, dir_okay=False, readable=True),
    file: Path = typer.Option(..., "--file", exists=True, dir_okay=False, readable=True),
    source_url: str = typer.Option(..., "--source-url", help="HTTPS URL of the written rules copied to --file."),
    version: str = typer.Option(..., "--version", help="Version or publication date shown by the source."),
) -> None:
    """Freeze a supplied rules copy beside a reviewed profile; do not infer permissions."""
    from prometheus import cli as _cli

    console = _cli.console
    try:
        base = _cli.load_program_config(program_file)
        program = attach_rules_source(base, file, source_url=source_url, version=version)
        snapshot = create_run_snapshot(program)
        destination = Path("state/programs") / f"{program.program_id}-rules.yaml"
        save_program_profile(program, destination)
    except (OSError, ValueError) as exc:
        console.print(f"[red]Rules were not attached:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    console.print(f"Review profile: {destination}")
    console.print(f"Operator-supplied source: {source_url} | version: {version}")
    console.print(f"Local source SHA-256: {program.rules_source.sha256}")
    console.print("Fields mapped from the reviewed profile (not automatically extracted from the source):")
    console.print(f"  In-scope hosts: {', '.join(program.scope.in_scope_hosts)}")
    console.print(f"  Excluded hosts: {', '.join(program.scope.excluded_hosts) or 'none recorded'}")
    console.print(f"  Allowed paths: {', '.join(program.scope.path_allowlist) or 'all paths on allowed hosts'}")
    console.print(f"  Excluded paths: {', '.join(program.scope.excluded_paths) or 'none recorded'}")
    console.print(f"  Activities: {', '.join(program.activity.permitted_classes)}")
    console.print(f"  Authentication resources: {', '.join(program.approved_test_resources) or 'none recorded'}")
    console.print(f"  Rules summary: {program.activity.rules_of_engagement}", markup=False)
    console.print(f"Scope hash: {snapshot.scope_hash}")
    console.print(f"Execution policy hash: {snapshot.policy_hash}")
    console.print("Review the copy against these fields before assessment activation.")
    console.print("No network request was made.")


def assessment_start(
    program_file: Path | None = typer.Option(None, "--program", exists=True, dir_okay=False, readable=True),
    engagement: str | None = typer.Option(
        None,
        "--engagement",
        help="Reuse a confirmed engagement (defaults to the active engagement).",
    ),
    operator: str = typer.Option(..., "--operator"),
    confirm_scope_hash: str | None = typer.Option(None, "--confirm-scope-hash"),
    confirm_policy_hash: str | None = typer.Option(None, "--confirm-policy-hash"),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Create and activate a run after exact scope and policy hash confirmation."""
    from prometheus import cli as _cli

    console = _cli.console
    try:
        if engagement:
            if program_file is not None:
                raise ValueError("Choose either --program or --engagement, not both")
            selected = require_confirmed(engagement)
            program_file = selected.profile_path
            confirm_scope_hash = confirm_scope_hash or selected.snapshot.scope_hash
            confirm_policy_hash = confirm_policy_hash or selected.snapshot.policy_hash
        elif program_file is None:
            from prometheus.engagement import active_name

            active = active_name()
            if active is not None:
                selected = require_confirmed(active)
                program_file = selected.profile_path
                confirm_scope_hash = confirm_scope_hash or selected.snapshot.scope_hash
                confirm_policy_hash = confirm_policy_hash or selected.snapshot.policy_hash
        if program_file is None:
            raise ValueError("Pass --program or --engagement")
        if confirm_scope_hash is None or confirm_policy_hash is None:
            raise ValueError("Confirm both displayed hashes, or reuse a confirmed engagement")
        snapshot = create_run_snapshot(_cli.load_program_config(program_file))
        if confirm_scope_hash != snapshot.scope_hash or confirm_policy_hash != snapshot.policy_hash:
            raise ValueError("confirmation hashes do not match the current program profile")
        database = _cli.Database(database_path)
        try:
            run_id = database.create_run(snapshot)
            database.activate_assessment(
                run_id,
                snapshot,
                operator_identity_label=operator,
                confirmed_scope_hash=confirm_scope_hash,
                confirmed_policy_hash=confirm_policy_hash,
            )
        finally:
            database.close()
    except (OSError, ValueError) as exc:
        console.print(f"[red]Assessment not started:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    console.print(f"Assessment active: {run_id}")
    console.print(f"Scope hash: {snapshot.scope_hash}")
    console.print(f"Execution policy hash: {snapshot.policy_hash}")


def assessment_status(
    run_id: str = typer.Option(..., "--run", "--run-id", help="Assessment run ID."),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Show frozen authorization identity, state, progress counts, and latest activity."""
    from prometheus import cli as _cli

    console = _cli.console
    database = _cli.Database(database_path)
    try:
        with database.transaction() as connection:
            row = connection.execute(
                """SELECT r.run_id, r.program_id, r.scope_hash, r.snapshot_json, r.status,
                          r.started_at, r.finished_at, r.stop_reason,
                          (SELECT COUNT(*) FROM assessment_events e WHERE e.run_id=r.run_id) AS control_events,
                          (SELECT COUNT(*) FROM policy_decisions d WHERE d.run_id=r.run_id) AS decisions,
                          (SELECT COUNT(*) FROM requests q WHERE q.run_id=r.run_id) AS requests,
                          (SELECT COUNT(*) FROM artifacts a WHERE a.run_id=r.run_id) AS artifacts,
                          (SELECT COUNT(*) FROM findings f WHERE f.run_id=r.run_id) AS findings,
                          (SELECT COUNT(*) FROM crawl_events c WHERE c.run_id=r.run_id) AS crawl_events,
                          (SELECT COUNT(*) FROM planner_steps p WHERE p.run_id=r.run_id) AS planner_steps,
                          (SELECT COUNT(*) FROM planner_steps p WHERE p.run_id=r.run_id
                           AND p.status IN ('executing','needs_review')) AS planner_needs_review,
                          (SELECT COUNT(*) FROM mcp_tool_executions m WHERE m.run_id=r.run_id) AS mcp_executions
                   FROM runs r WHERE r.run_id=?""",
                (run_id,),
            ).fetchone()
            if row is None:
                raise ValueError("assessment run was not found")
            activity = connection.execute(
                """SELECT activity, created_at FROM (
                       SELECT event_type AS activity, created_at FROM assessment_events WHERE run_id=?
                       UNION ALL SELECT status AS activity, created_at FROM crawl_events WHERE run_id=?
                       UNION ALL SELECT tool_name AS activity, created_at FROM policy_decisions WHERE run_id=?
                       UNION ALL SELECT 'request_started' AS activity, started_at AS created_at FROM requests WHERE run_id=?
                       UNION ALL SELECT status AS activity, started_at AS created_at FROM mcp_tool_executions WHERE run_id=?
                       UNION ALL SELECT status AS activity, created_at FROM findings WHERE run_id=?
                   ) ORDER BY created_at DESC LIMIT 1""",
                (run_id, run_id, run_id, run_id, run_id, run_id),
            ).fetchone()
        frozen = json.loads(row["snapshot_json"])
        policy = ExecutionPolicyConfig.model_validate(frozen["program"]["execution_policy"])
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        console.print(f"[red]Assessment status unavailable:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        database.close()

    console.print(f"Assessment: {row['run_id']}")
    console.print(f"Program: {row['program_id']}")
    console.print(f"Status: {row['status']}")
    console.print(f"Scope hash: {row['scope_hash']}")
    console.print(f"Execution policy hash: {policy.policy_hash}")
    console.print(f"Started: {row['started_at']}")
    console.print(f"Finished: {row['finished_at'] or 'not finished'}")
    console.print(f"Requests: {row['requests']}; artifacts: {row['artifacts']}; findings: {row['findings']}")
    console.print(
        f"Planner steps: {row['planner_steps']}; interrupted or needing review: {row['planner_needs_review']}"
    )
    console.print(
        f"Policy decisions: {row['decisions']}; crawl events: {row['crawl_events']}; "
        f"MCP executions: {row['mcp_executions']}; control events: {row['control_events']}"
    )
    if activity:
        console.print(f"Latest activity: {activity['activity']} at {activity['created_at']}")
    if row["stop_reason"]:
        console.print(f"Stop reason: {row['stop_reason']}")


def assessment_inspect(
    run_id: str = typer.Option(..., "--run-id"),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Inspect one local run and its evidence counts without contacting a target."""
    from prometheus import cli as _cli

    console = _cli.console
    if not database_path.is_file():
        console.print("[red]Assessment database was not found.[/red]")
        raise typer.Exit(code=2)
    try:
        with _cli.Database(database_path) as database:
            summary = ReleaseManager(database, "recon_data").inspect_run(run_id)
    except (OSError, ValueError, sqlite3.Error, ReleaseError) as exc:
        console.print(f"[red]Run inspection failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    console.print(json.dumps(summary, sort_keys=True, indent=2))


def assessment_export(
    run_id: str = typer.Option(..., "--run-id"),
    destination: Path = typer.Option(..., "--destination"),
    confirm_run_id: str = typer.Option(..., "--confirm-run-id", help="Repeat the exact run ID."),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
    data_root: Path = typer.Option(Path("recon_data"), "--data-root"),
) -> None:
    """Export one run's records and raw evidence to a new local directory."""
    from prometheus import cli as _cli

    console = _cli.console
    if not database_path.is_file():
        console.print("[red]Assessment database was not found.[/red]")
        raise typer.Exit(code=2)
    if confirm_run_id != run_id:
        console.print("[red]Exact run ID confirmation is required.[/red]")
        raise typer.Exit(code=2)
    try:
        with _cli.Database(database_path) as database:
            path = ReleaseManager(database, data_root).export_run(run_id, destination)
    except (OSError, ValueError, sqlite3.Error, ReleaseError) as exc:
        console.print(f"[red]Run export failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    console.print(f"Run exported locally: {path}")


def assessment_delete(
    run_id: str = typer.Option(..., "--run-id"),
    confirm_run_id: str = typer.Option(..., "--confirm-run-id", help="Repeat the exact run ID."),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
    data_root: Path = typer.Option(Path("recon_data"), "--data-root"),
) -> None:
    """Delete a stopped run and its local artifacts after exact confirmation."""
    from prometheus import cli as _cli

    console = _cli.console
    if not database_path.is_file():
        console.print("[red]Assessment database was not found.[/red]")
        raise typer.Exit(code=2)
    try:
        with _cli.Database(database_path) as database:
            ReleaseManager(database, data_root).delete_run(run_id, confirmed_run_id=confirm_run_id)
    except (OSError, ValueError, sqlite3.Error, ReleaseError) as exc:
        console.print(f"[red]Run deletion failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    console.print(f"Run deleted: {run_id}")


def assessment_backup(
    destination: Path = typer.Option(..., "--destination"),
    confirm: bool = typer.Option(False, "--confirm", help="Confirm local backup may contain raw evidence."),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
    data_root: Path = typer.Option(Path("recon_data"), "--data-root"),
) -> None:
    """Back up the complete assessment database and artifact tree locally."""
    from prometheus import cli as _cli

    console = _cli.console
    if not confirm or not database_path.is_file():
        console.print("[red]Backup requires --confirm and an existing database.[/red]")
        raise typer.Exit(code=2)
    try:
        with _cli.Database(database_path) as database:
            path = ReleaseManager(database, data_root).backup_all(destination)
    except (OSError, ValueError, sqlite3.Error, ReleaseError) as exc:
        console.print(f"[red]Assessment backup failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    console.print(f"Assessment backup created locally: {path}")


def assessment_restore(
    bundle: Path = typer.Option(..., "--bundle", exists=True, file_okay=False),
    confirm: bool = typer.Option(False, "--confirm", help="Confirm restore into new local paths."),
    database_path: Path = typer.Option(..., "--database"),
    data_root: Path = typer.Option(..., "--data-root"),
) -> None:
    """Verify and restore an assessment backup into paths that do not exist."""
    from prometheus import cli as _cli

    console = _cli.console
    if not confirm:
        console.print("[red]Restore requires --confirm.[/red]")
        raise typer.Exit(code=2)
    try:
        ReleaseManager.restore_all(bundle, database_path, data_root)
    except (OSError, ValueError, sqlite3.Error, ReleaseError) as exc:
        console.print(f"[red]Assessment restore failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    console.print(f"Assessment backup restored locally: {database_path}")


def assessment_run(
    run_id: str = typer.Option(..., "--run", "--run-id", help="Active assessment run ID."),
    program_file: Path = typer.Option(..., "--program", exists=True, dir_okay=False, readable=True),
    maximum_actions: int = typer.Option(10, "--max-actions", min=1, max=100),
    data_root: Path = typer.Option(Path("recon_data"), "--data-root"),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
    ai_planner: bool = typer.Option(
        False, "--ai-planner", help="Use bounded local model proposals and persistent feedback."
    ),
) -> None:
    """Run the next policy-permitted native validation candidates without routine prompts."""
    from prometheus import cli as _cli

    console = _cli.console
    database = _cli.Database(database_path)
    planner_ollama: OllamaClient | None = None
    try:
        snapshot = create_run_snapshot(_cli.load_program_config(program_file))
        database.require_active_assessment(run_id, snapshot)
        if ai_planner:
            from prometheus.engagement_ops.cli import execute_planning
            from prometheus.engagement_ops.loop import LoopLimits

            execute_planning(
                database,
                snapshot,
                run_id,
                console=console,
                data_root=data_root,
                limits=LoopLimits(maximum_tool_calls=maximum_actions),
            )
            return
        retriever, planner_ollama = _cli._planner_knowledge_retriever(database)
        summary = _cli.AutonomousRunner(
            database,
            snapshot,
            knowledge_retriever=retriever,
            data_root=data_root,
        ).run(
            run_id,
            maximum_actions=maximum_actions,
        )
    except (OSError, ValueError, WorkflowError, KnowledgeError) as exc:
        console.print(f"[red]Autonomous assessment failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        if planner_ollama is not None:
            planner_ollama.close()
        database.close()

    console.print(
        f"Assessment {summary.run_id}: considered {summary.considered}, "
        f"proposed {summary.proposed}, attempted {summary.attempted}, blocked {summary.blocked}."
    )
    for reason in summary.skipped:
        console.print(f"Skipped: {reason}")
    if summary.stop_reason:
        console.print(f"Paused for operator review: {summary.stop_reason}")


def assessment_plan(
    run_id: str = typer.Option(..., "--run", "--run-id", help="Active assessment run ID."),
    program_file: Path = typer.Option(..., "--program", exists=True, dir_okay=False, readable=True),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Preview supported next actions and policy decisions without target traffic."""
    from prometheus import cli as _cli

    console = _cli.console
    database = _cli.Database(database_path)
    planner_ollama: OllamaClient | None = None
    try:
        snapshot = create_run_snapshot(_cli.load_program_config(program_file))
        database.require_active_assessment(run_id, snapshot)
        retriever, planner_ollama = _cli._planner_knowledge_retriever(database)
        planner = AssessmentPlanner(snapshot, knowledge_retriever=retriever)
        with database.transaction() as connection:
            rows = connection.execute(
                """SELECT record_json FROM findings WHERE run_id=? AND scope_hash=?
                   AND status IN ('candidate','needs_review') ORDER BY created_at, finding_id""",
                (run_id, snapshot.scope_hash),
            ).fetchall()
        if not rows:
            console.print("No open candidate findings to plan.")
        for row in rows:
            try:
                finding = FindingRecord.model_validate_json(row["record_json"])
                step = planner.plan(finding, expected_run_id=run_id)
            except ValueError as exc:
                console.print(f"Skipped invalid candidate: {exc}", markup=False)
                continue
            console.print(
                f"{finding.title}: {step.status} | {step.tool_name or 'no tool'} | "
                f"{step.method or '-'} {step.target_url or '-'}\n"
                f"  Reason: {step.policy_reason}",
                markup=False,
            )
            for reference in step.knowledge_summaries:
                console.print(f"  Reference (advisory, not proof): {reference}", markup=False)
    except (OSError, ValueError, KnowledgeError) as exc:
        console.print(f"[red]Assessment plan failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        if planner_ollama is not None:
            planner_ollama.close()
        database.close()


def assessment_sequence(
    program_file: Path = typer.Option(..., "--program", exists=True, dir_okay=False, readable=True),
    run_id: str | None = typer.Option(
        None, "--run", "--run-id", help="Active assessment ID; omit only with --plan-only."
    ),
    target: str | None = typer.Option(None, "--target", help="In-scope starting URL; required for discovery."),
    sequence: str | None = typer.Option(
        None,
        "--sequence",
        help="auto, full, discovery, analysis, validation, or report; defaults to auto.",
    ),
    wstg_areas: str | None = typer.Option(
        None, "--wstg", help="Optional comma-separated OWASP WSTG areas for a manual sequence."
    ),
    plan_only: bool = typer.Option(
        False, "--plan-only", help="Show the ordered plan and capability gaps without requests."
    ),
    maximum_actions: int = typer.Option(10, "--max-actions", min=1, max=100),
    max_artifacts: int = typer.Option(3, "--max-artifacts", min=1, max=25),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
    data_root: Path = typer.Option(Path("recon_data"), "--data-root"),
    ai_planner: bool = typer.Option(
        False, "--ai-planner", help="Use local model planning for selected supported validation areas."
    ),
) -> None:
    """Run the automatic policy-selected sequence, or an explicitly selected stage."""
    from prometheus import cli as _cli

    console = _cli.console
    sequence = (sequence or "auto").strip().lower()
    try:
        snapshot = create_run_snapshot(_cli.load_program_config(program_file))
        if sequence == "auto" or (sequence in {"full", "validation"} and wstg_areas is None):
            if sequence == "auto" and wstg_areas is not None:
                raise ValueError("--wstg cannot be combined with the automatic sequence")
            plan = build_authorized_sequence_plan(snapshot.program, sequence=sequence)
        else:
            plan = build_sequence_plan(sequence, wstg_areas or "")
        if "discovery" in plan.stages:
            if not target:
                raise ValueError("--target is required for a sequence with discovery")
            normalized = snapshot.check_url(target)
            if "passive_collection" not in snapshot.program.activity.permitted_classes:
                raise ValueError("frozen policy does not permit passive collection")
        elif target:
            raise ValueError("--target is only used by a sequence with discovery")
        if not plan_only:
            if not run_id:
                raise ValueError("--run is required; activate an assessment with the reviewed program first")
            if not database_path.is_file():
                raise ValueError("assessment database was not found")
            with _cli.Database(database_path) as database:
                database.require_active_assessment(run_id, snapshot)
    except (OSError, ValueError, ScopeViolation) as exc:
        console.print(f"[red]Sequence not started:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    console.print("NIST SP 800-115: Planning -> Discovery -> Evidence analysis -> Supported testing -> Reporting.")
    if plan.name == "authorized":
        console.print("Sequence: authorized (selected automatically from the frozen policy)")
    else:
        console.print(f"Sequence: {plan.name}")
    allowed_plan = build_authorized_sequence_plan(snapshot.program, sequence="validation")
    plan = replace(
        plan,
        executable_areas=tuple(a for a in plan.executable_areas if a in allowed_plan.executable_areas),
        policy_blocked_areas=tuple(
            dict.fromkeys(
                (
                    *plan.policy_blocked_areas,
                    *(a for a in plan.executable_areas if a not in allowed_plan.executable_areas),
                )
            )
        ),
    )
    console.print(f"Selected stages: {' -> '.join(plan.stages)}")
    console.print(f"Frozen scope: {snapshot.scope_hash}; policy: {snapshot.policy_hash}")
    if plan.selected_areas:
        console.print(f"Selected OWASP WSTG areas: {', '.join(plan.selected_areas)}")
    for area in plan.unsupported_areas:
        if area == "information_gathering" and "discovery" in plan.stages:
            console.print("Information Gathering: bounded passive discovery is selected; no active validator exists.")
        else:
            console.print(f"Unsupported / untested: {area} has no autonomous validator contract.")
    for area in plan.policy_blocked_areas:
        console.print(f"Skipped by frozen policy: {area} is not enabled for this assessment.")
    if plan.executable_areas:
        implemented = []
        if "configuration_deployment" in plan.executable_areas:
            implemented.append("read-only security-header observation")
        if "input_validation" in plan.executable_areas:
            if snapshot.program.execution_policy.vulnerability_validation.xss_safe_poc:
                implemented.append("source-grounded inert-marker XSS")
            if snapshot.program.execution_policy.vulnerability_validation.sqli_non_destructive:
                implemented.append("bounded non-destructive SQL syntax comparison")
        console.print("Implemented validation: " + ", ".join(implemented) + "; subject to the frozen policy.")
    if plan_only:
        console.print("Plan only: no target request or validator execution was made.")
        return

    try:
        with _cli.Database(database_path) as database:
            if "discovery" in plan.stages:
                console.print("Discovery: bounded, in-scope passive collection.")
                app_config = _cli.load_app_config()
                crawl = _cli.ReconCrawler(
                    snapshot,
                    database,
                    data_root=data_root,
                    include_css=app_config.crawling.include_css,
                    include_source_maps=app_config.crawling.include_source_maps,
                    beautify_javascript=app_config.crawling.beautify_javascript,
                    cache_ttl_seconds=app_config.crawling.cache_ttl_seconds,
                    maximum_queued_urls=app_config.crawling.maximum_queued_urls,
                ).crawl(normalized.url, run_id=run_id)
                console.print(
                    f"Discovery: {crawl.fetched_urls} fetched; {crawl.artifacts_saved} artifacts; status {crawl.status}."
                )
                if crawl.status != "completed":
                    raise ValueError(f"discovery stopped: {crawl.stop_reason or crawl.status}")
            if "analysis" in plan.stages:
                console.print("Analysis: saved evidence, skills and optional local RAG context.")
                overview = _cli.load_run_overview(database_path, run_id)
                if not overview.artifact_ids:
                    raise ValueError("no saved page is available for local analysis")
                if not _cli._analyze_saved_pages(
                    overview,
                    database_path=database_path,
                    data_root=data_root,
                    max_artifacts=max_artifacts,
                ):
                    raise ValueError("model analysis was incomplete; validation was not started")
            if "validation" in plan.stages:
                if not plan.executable_areas:
                    if plan.policy_blocked_areas:
                        console.print("Validation: supported checks are not enabled by the frozen policy; no test ran.")
                    else:
                        console.print("Validation: no selected WSTG area has an implemented validator; no test ran.")
                elif (
                    "active_validation" not in snapshot.program.activity.permitted_classes
                    and "low_impact_validation" not in snapshot.program.activity.permitted_classes
                ):
                    console.print(
                        "Validation: no enabled validation activity is present in the frozen policy; no test ran."
                    )
                else:
                    if ai_planner:
                        from prometheus.engagement_ops.cli import execute_planning
                        from prometheus.engagement_ops.loop import LoopLimits

                        capabilities = set()
                        if "configuration_deployment" in plan.executable_areas:
                            capabilities.add("header_security_observation_v1")
                        if "input_validation" in plan.executable_areas:
                            capabilities.update(("inert_marker_xss_v1", "sql_syntax_probe_v1"))
                        execute_planning(
                            database,
                            snapshot,
                            run_id,
                            console=console,
                            data_root=data_root,
                            limits=LoopLimits(maximum_tool_calls=maximum_actions),
                            allowed_capabilities=capabilities,
                        )
                        console.print("Reporting: local engagement inventory and evidence remain available.")
                        _cli._show_run_overview(_cli.load_run_overview(database_path, run_id))
                        return
                    retriever, planner_ollama = _cli._planner_knowledge_retriever(database)
                    try:
                        summary = _cli.AutonomousRunner(
                            database,
                            snapshot,
                            knowledge_retriever=retriever,
                            data_root=data_root,
                        ).run(run_id, maximum_actions=maximum_actions)
                    finally:
                        if planner_ollama is not None:
                            planner_ollama.close()
                    console.print(
                        f"Validation: {summary.considered} candidates considered; "
                        f"{summary.attempted} tests attempted; {summary.blocked} blocked."
                    )
                    for reason in summary.skipped:
                        console.print(f"Untested: {reason}")
                    if summary.stop_reason:
                        console.print(f"Validation stopped for review: {summary.stop_reason}")
            console.print("Reporting: readable saved-run summary; finding drafts still require human review.")
            _cli._show_run_overview(_cli.load_run_overview(database_path, run_id))
    except (OSError, ValueError, WorkflowError, ScopeViolation, KnowledgeError, httpx.RequestError) as exc:
        console.print(f"[red]Sequence stopped:[/red] {exc}")
        raise typer.Exit(code=2) from exc


def _assessment_transition(
    transition: str,
    run_id: str,
    program_file: Path,
    operator: str,
    rationale: str,
    database_path: Path,
) -> None:
    from prometheus import cli as _cli

    console = _cli.console
    try:
        snapshot = create_run_snapshot(_cli.load_program_config(program_file))
        database = _cli.Database(database_path)
        try:
            database.transition_assessment(
                run_id,
                snapshot,
                transition=transition,
                operator_identity_label=operator,
                rationale=rationale,
            )
        finally:
            database.close()
    except (OSError, ValueError) as exc:
        console.print(f"[red]Assessment {transition} failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    console.print(f"Assessment {transition}d: {run_id}")


def assessment_pause(
    run_id: str = typer.Option(..., "--run-id"),
    program_file: Path = typer.Option(..., "--program", exists=True, dir_okay=False, readable=True),
    operator: str = typer.Option(..., "--operator"),
    reason: str = typer.Option(..., "--reason"),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Pause a running assessment and record the operator decision."""
    _assessment_transition("pause", run_id, program_file, operator, reason, database_path)


def assessment_resume(
    run_id: str = typer.Option(..., "--run-id"),
    program_file: Path = typer.Option(..., "--program", exists=True, dir_okay=False, readable=True),
    operator: str = typer.Option(..., "--operator"),
    reason: str = typer.Option(..., "--reason"),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Resume a paused assessment using its unchanged frozen profile."""
    _assessment_transition("resume", run_id, program_file, operator, reason, database_path)


def assessment_stop(
    run_id: str = typer.Option(..., "--run-id"),
    program_file: Path = typer.Option(..., "--program", exists=True, dir_okay=False, readable=True),
    operator: str = typer.Option(..., "--operator"),
    reason: str = typer.Option(..., "--reason"),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Stop a running or paused assessment and record the reason."""
    _assessment_transition("stop", run_id, program_file, operator, reason, database_path)


def assessment_auth_check(
    auth_a_env: str = typer.Option(
        "PROMETHEUS_AUTH_A", "--auth-a-env", help="Environment variable for primary user header."
    ),
    auth_b_env: str = typer.Option(
        "PROMETHEUS_AUTH_B", "--auth-b-env", help="Environment variable for second user header."
    ),
    header_name: str = typer.Option("Authorization", "--header-name", help="Allowlisted authentication header name."),
) -> None:
    """Check whether auth test-account environment variables are ready without printing secrets."""
    from prometheus import cli as _cli
    from prometheus.authz_diff import check_identity_readiness

    console = _cli.console
    try:
        report = check_identity_readiness(
            auth_a_env=auth_a_env,
            auth_b_env=auth_b_env,
            header_name=header_name,
        )
    except ValueError as exc:
        console.print(f"[red]Invalid auth check settings:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    for label, env_name, ready in report.identities:
        state = "configured" if ready else "missing"
        console.print(f"  {label}: env={env_name} ({state})")
    console.print(
        f"Ready identities={report.ready_count}/2 | unauth_diff={'ready' if report.can_run_unauth_diff else 'not ready'} | "
        f"cross_user_diff={'ready' if report.can_run_cross_user_diff else 'not ready'}"
    )


def register_assessment_commands(program_app: typer.Typer, assessment_app: typer.Typer) -> None:
    program_app.command("create")(create_program)
    program_app.command("validate")(validate_program)
    program_app.command("attach-rules")(attach_program_rules)
    assessment_app.command("start")(assessment_start)
    assessment_app.command("status")(assessment_status)
    assessment_app.command("inspect")(assessment_inspect)
    assessment_app.command("export")(assessment_export)
    assessment_app.command("delete")(assessment_delete)
    assessment_app.command("backup")(assessment_backup)
    assessment_app.command("restore")(assessment_restore)
    assessment_app.command("run")(assessment_run)
    assessment_app.command("plan")(assessment_plan)
    assessment_app.command("sequence")(assessment_sequence)
    assessment_app.command("pause")(assessment_pause)
    assessment_app.command("resume")(assessment_resume)
    assessment_app.command("stop")(assessment_stop)
    assessment_app.command("auth-check")(assessment_auth_check)
