# SPDX-License-Identifier: AGPL-3.0-only
"""Reconnaissance, provider search, Ollama models, analysis, and results CLI commands."""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

import httpx
import typer

from prometheus.analysis import AnalysisEngine, AnalysisError
from prometheus.benchmark import BenchmarkRunner, load_benchmark_fixtures
from prometheus.config import ScopeConfig
from prometheus.engagement import resolve_engagement
from prometheus.knowledge import KnowledgeError
from prometheus.models import ArtifactRecord
from prometheus.ollama import OllamaError
from prometheus.program_setup import (
    auto_profile_path,
    build_url_scoped_program,
    load_saved_url_profile,
    parse_authorized_checks,
    replace_url_profile,
    save_url_profile,
    validate_written_rules_url,
    validate_written_source_note,
)
from prometheus.providers import (
    GitHubProvider,
    ProviderHTTPClient,
    ProviderIngestionService,
    SearXNGProvider,
)
from prometheus.run_overview import RunOverview
from prometheus.scope import create_run_snapshot, normalize_url, redact_url_for_log
from prometheus.storage import ArtifactStore
from prometheus.workflow import WorkflowError


def _prompt_nonempty_value(label: str, value: str | None = None) -> str:
    """Keep the CLI in the current setup step until a required value is supplied."""
    from prometheus import cli as _cli

    while value is None or not value.strip():
        if value is not None:
            _cli.console.print(f"{label} cannot be blank. Please enter it again.")
        value = _cli.typer.prompt(label)
    return value.strip()


def _artifact_encoding(headers_json: str | None) -> str:
    if not headers_json:
        return "utf-8"
    try:
        headers = json.loads(headers_json)
    except (TypeError, json.JSONDecodeError):
        return "utf-8"
    content_type = headers.get("content-type", "") if isinstance(headers, dict) else ""
    match = re.search(r"charset\s*=\s*['\"]?([A-Za-z0-9._-]+)", content_type, re.IGNORECASE)
    return match.group(1) if match else "utf-8"


def _format_rate(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.0%}"


def _show_run_overview(overview: RunOverview) -> None:
    """Present only stored status and counts, with no raw response or secret content."""
    from prometheus import cli as _cli

    console = _cli.console
    console.print(f"Target: {overview.target_host} | crawl: {overview.status}")
    console.print("Crawl completion describes collection only; it is not a vulnerability verdict.")
    console.print(
        "Path scope: " + (", ".join(overview.allowed_paths) or "all paths on the scoped hosts"),
        markup=False,
    )
    console.print(
        f"{overview.pages_fetched} pages fetched; {overview.endpoints_discovered} endpoint "
        f"records; {overview.paths_skipped} paths skipped."
    )
    console.print(f"{overview.artifacts_saved} artifacts stored (includes imports and cached evidence).")
    if overview.same_host_paths:
        console.print("Discovered same-host paths (unverified):")
        for path in overview.same_host_paths[:10]:
            console.print(f"  {path}", markup=False)
        if len(overview.same_host_paths) > 10:
            console.print(f"  ...and {len(overview.same_host_paths) - 10} more.")
    if overview.analysis_records:
        console.print(
            f"Model analysis: {overview.analysis_records} saved results; "
            f"{overview.analysis_candidates} candidate signals."
        )
    elif overview.model_attempts:
        reasons = []
        if overview.model_timed_out:
            reasons.append("the model timed out")
        if overview.model_invalid_output:
            reasons.append("model responses failed local validation")
        if overview.model_unavailable:
            reasons.append("Ollama was unreachable on some attempts")
        console.print("No model analysis completed" + (f" ({'; '.join(reasons)})" if reasons else "") + ".")
    else:
        console.print("No model analysis has run.")
    if overview.active_validations:
        console.print(f"{overview.active_validations} active validation requests.")
    if overview.low_impact_validations:
        console.print(
            f"{overview.low_impact_validations} low-impact validation requests (read-only checks; review the evidence)."
        )
    if not overview.active_validations and not overview.low_impact_validations:
        console.print("No active validation was run.")
    if overview.verified_findings:
        console.print(f"{overview.verified_findings} verified vulnerabilities.")
    elif not overview.analysis_records and not overview.sql_assessments:
        reason = "model analysis did not complete" if overview.model_attempts else "no model analysis completed"
        console.print(f"Assessment inconclusive: {reason}. Vulnerability presence is undetermined.")
    else:
        console.print("Verification: 0 confirmed findings recorded for this run.")
        console.print("Limited assessment; untested paths and vulnerability classes remain unresolved.")
    for observation in overview.sql_assessments:
        console.print(f"SQLi assessment: {observation}", markup=False)
    if overview.findings_needing_review:
        console.print(f"{overview.findings_needing_review} unverified candidate findings need review.")
    if overview.pages_fetched and not overview.analysis_records:
        console.print("To retry analysis of saved pages: prometheus analyze")


def results(
    run_id: str | None = typer.Option(None, "--run", help="Saved run; defaults to the latest."),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Show what the latest assessment actually did, without requiring internal IDs."""
    from prometheus import cli as _cli

    console = _cli.console
    try:
        overview = _cli.load_run_overview(database_path, run_id)
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError) as exc:
        console.print(f"[red]Cannot show results:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    _cli._show_run_overview(overview)


def _analyze_saved_pages(overview: RunOverview, *, database_path: Path, data_root: Path, max_artifacts: int) -> bool:
    from prometheus import cli as _cli

    console = _cli.console
    if not overview.artifact_ids:
        console.print("No saved page is available for local analysis.")
        return False
    selected = overview.artifact_ids[:max_artifacts]
    console.print(f"Analyzing {len(selected)} of {len(overview.artifact_ids)} saved pages locally.")
    completed = True
    for artifact_id in selected:
        try:
            _cli.analysis_run(
                run_id=overview.run_id,
                artifact_id=artifact_id,
                database_path=database_path,
                data_root=data_root,
                role="primary",
                skill_id=None,
                no_fallback=False,
            )
        except typer.Exit as exc:
            if exc.exit_code:
                completed = False
    return completed


def analyze(
    run_id: str | None = typer.Option(None, "--run", help="Saved run; defaults to the latest."),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
    data_root: Path = typer.Option(Path("recon_data"), "--data-root"),
    max_artifacts: int = typer.Option(3, "--max-artifacts", min=1, max=25),
) -> None:
    """Analyze saved pages locally; no target request or internal IDs required."""
    from prometheus import cli as _cli

    console = _cli.console
    try:
        overview = _cli.load_run_overview(database_path, run_id)
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError) as exc:
        console.print(f"[red]Cannot analyze:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    if not overview.artifact_ids:
        console.print("No saved page is available for local analysis.")
        raise typer.Exit(code=2)
    completed = _cli._analyze_saved_pages(
        overview,
        database_path=database_path,
        data_root=data_root,
        max_artifacts=max_artifacts,
    )
    _cli._show_run_overview(_cli.load_run_overview(database_path, overview.run_id))
    if not completed:
        raise typer.Exit(code=2)


def recon_run(
    program_file: Path | None = typer.Option(None, "--program", exists=True, dir_okay=False, readable=True),
    engagement: str | None = typer.Option(
        None,
        "--engagement",
        help="Reuse a confirmed engagement (defaults to the active engagement) instead of URL-first setup.",
    ),
    target: str = typer.Option(..., "--target", help="In-scope starting URL for the authorized assessment."),
    plan_only: bool = typer.Option(False, "--plan-only", help="Validate the plan without network access."),
    no_analysis: bool = typer.Option(
        False, "--no-analysis", help="Skip local model analysis after the URL-only crawl."
    ),
    review_policy: bool = typer.Option(
        False, "--review-policy", help="Review a new future-run policy; preserve the prior saved profile."
    ),
    authorized_checks: str | None = typer.Option(
        None,
        "--authorized-check",
        help="URL-first assessment activity: active enables all implemented bounded checks; "
        "passive disables validation. Explicit check lists remain supported.",
    ),
    maximum_actions: int = typer.Option(10, "--max-actions", min=1, max=100),
    operator: str | None = typer.Option(None, "--operator"),
    confirm_scope_hash: str | None = typer.Option(None, "--confirm-scope-hash"),
    confirm_policy_hash: str | None = typer.Option(None, "--confirm-policy-hash"),
    run_id: str | None = typer.Option(None, "--run-id", help="Continue an already active assessment."),
    rules_url: str | None = typer.Option(None, "--rules-url", help="Written HTTPS rules link for first URL-only use."),
    authorization_note: str | None = typer.Option(
        None,
        "--authorization-note",
        help="Citation to written permission when no HTTPS rules link is available.",
    ),
    rules_summary: str | None = typer.Option(
        None, "--rules-summary", help="Your review of scope and activities permitted by the written rules."
    ),
    excluded_paths: str | None = typer.Option(
        None, "--excluded-paths", help="Comma-separated paths excluded by the written rules."
    ),
) -> None:
    """Run bounded discovery, local analysis, and only the explicitly authorized supported checks."""
    from prometheus import cli as _cli

    console = _cli.console
    try:
        selected_engagement = resolve_engagement(target, engagement)
        if selected_engagement is not None:
            if program_file is not None:
                raise ValueError("Choose either --program or --engagement, not both")
            if review_policy or rules_url or authorization_note or rules_summary or excluded_paths or authorized_checks:
                raise ValueError(
                    "Engagement reuse does not accept URL-first setup options; "
                    f"edit it with `prometheus engagement edit {selected_engagement.name}`"
                )
            program_file = selected_engagement.profile_path
            console.print(
                f"Reusing confirmed engagement {selected_engagement.name} "
                f"(scope {selected_engagement.snapshot.scope_hash[:12]}, policy {selected_engagement.snapshot.policy_hash[:12]})"
            )
        url_only = program_file is None
        app_config = _cli.load_app_config()
        selected_checks: tuple[str, ...] = ()
        if url_only:
            saved_path = auto_profile_path(target)
            if saved_path.exists() and not review_policy:
                program = load_saved_url_profile(target)
                if any(
                    value is not None
                    for value in (
                        rules_url,
                        authorization_note,
                        rules_summary,
                        excluded_paths,
                        authorized_checks,
                    )
                ):
                    raise ValueError(
                        "A saved URL scope already exists. Remove setup options to reuse it, or add "
                        "--review-policy to preserve it and review a new future-run policy."
                    )
                if program.execution_policy.tools.header_security_observation:
                    selected_checks += ("security_headers",)
                if program.execution_policy.vulnerability_validation.xss_safe_poc:
                    selected_checks += ("inert_marker_xss",)
                if program.execution_policy.vulnerability_validation.sqli_non_destructive:
                    selected_checks += ("sqli",)
                console.print(f"Reusing saved URL scope for {redact_url_for_log(target)}")
            else:
                guided_setup = (
                    (rules_url is None and authorization_note is None)
                    or rules_summary is None
                    or operator is None
                    or excluded_paths is None
                )
                target_host = normalize_url(target).host
                source_error = None
                try:
                    if rules_url:
                        rules_url = validate_written_rules_url(rules_url)
                    if authorization_note is not None:
                        authorization_note = validate_written_source_note(target_host, authorization_note)
                except ValueError as exc:
                    if not guided_setup:
                        raise
                    source_error = str(exc)
                    rules_url = None
                    authorization_note = None
                if rules_url is None and authorization_note is None:
                    while True:
                        if source_error:
                            console.print(f"Invalid permission source: {source_error}")
                            source_error = None
                        written_source = _cli.typer.prompt(
                            "Written permission source (HTTPS rules page, not target URL; "
                            "or citation; Enter for separate note)",
                            default="",
                            show_default=False,
                        ).strip()
                        if not written_source:
                            written_source = _cli.typer.prompt(
                                "Written permission source (publisher, page/document, and permission)",
                            ).strip()
                        try:
                            if written_source.lower().startswith(("https://", "http://")):
                                rules_url = validate_written_rules_url(written_source)
                            else:
                                authorization_note = validate_written_source_note(target_host, written_source)
                        except ValueError as exc:
                            source_error = str(exc)
                            continue
                        break
                rules_summary = _prompt_nonempty_value(
                    "Summarize the written scope and activities permitted by the source",
                    rules_summary,
                )
                operator = _prompt_nonempty_value("Your operator label", operator)
                raw_exclusions = excluded_paths
                if raw_exclusions is None:
                    raw_exclusions = _cli.typer.prompt(
                        "Excluded path patterns, comma-separated (blank if none)",
                        default="",
                        show_default=False,
                    )
                while True:
                    parsed_exclusions = tuple(part.strip() for part in raw_exclusions.split(",") if part.strip())
                    try:
                        ScopeConfig(
                            in_scope_hosts=(target_host,),
                            excluded_paths=parsed_exclusions,
                        )
                    except ValueError as exc:
                        if not guided_setup:
                            raise
                        console.print(f"Invalid excluded path: {exc}")
                        raw_exclusions = _cli.typer.prompt(
                            "Correct excluded path patterns, comma-separated (blank for none)",
                            default=raw_exclusions,
                            show_default=bool(raw_exclusions),
                        )
                        continue
                    break
                excluded_paths = raw_exclusions
                while True:
                    try:
                        selected_checks = parse_authorized_checks(authorized_checks or "")
                    except ValueError as exc:
                        if not guided_setup:
                            raise
                        console.print(f"{exc}. Enter the check list again.")
                        authorized_checks = _cli.typer.prompt(
                            "Assessment activity permitted by the written rules "
                            "(active: all implemented bounded checks; passive or blank: collection only)",
                            default="",
                            show_default=False,
                        )
                        continue
                    if authorized_checks is None and guided_setup:
                        authorized_checks = _cli.typer.prompt(
                            "Assessment activity permitted by the written rules "
                            "(active: all implemented bounded checks; passive or blank: collection only)",
                            default="",
                            show_default=False,
                        )
                        continue
                    break
                program = build_url_scoped_program(
                    target=target,
                    rules_url=rules_url,
                    authorization_note=authorization_note,
                    rules_summary=rules_summary,
                    operator=operator,
                    excluded_paths=parsed_exclusions,
                    authorized_checks=selected_checks,
                )
                if saved_path.exists():
                    load_saved_url_profile(target)
                    replace_url_profile(program, saved_path)
                else:
                    save_url_profile(program, saved_path)
                console.print("Saved the reviewed URL scope locally for later runs.")
            operator = program.reviewed_by
        else:
            if authorized_checks is not None:
                raise ValueError("--authorized-check is only available when creating a URL-first profile")
            program = _cli.load_program_config(program_file)
            operator = operator or "local-operator"
        snapshot = create_run_snapshot(program)
        normalized = snapshot.check_url(target)
        if selected_engagement is not None:
            # The signed engagement record already confirmed these exact hashes.
            confirm_scope_hash = snapshot.scope_hash
            confirm_policy_hash = snapshot.policy_hash
    except Exception as exc:
        console.print(f"[red]Cannot start crawl:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    console.print(f"Program: {snapshot.program.program_id}")
    console.print(f"Scope hash: {snapshot.scope_hash}")
    console.print(f"Execution policy hash: {snapshot.policy_hash}")
    console.print(f"Starting URL: {redact_url_for_log(normalized.url)}")
    console.print(
        f"Request limit: {snapshot.program.limits.maximum_requests}; "
        f"depth limit: {snapshot.program.limits.maximum_crawl_depth}; "
        f"CSS: {'included' if app_config.crawling.include_css else 'excluded'}"
    )
    if url_only:
        console.print(f"Exact host: {program.scope.in_scope_hosts[0]}")
        console.print(f"Scheme/port: {program.scope.permitted_schemes[0]}/{program.scope.permitted_ports[0]}")
        console.print(f"Allowed paths: {', '.join(program.scope.path_allowlist) or 'all paths on this host'}")
        console.print(f"Excluded paths: {', '.join(program.scope.excluded_paths) or 'none'}")
        console.print(f"Authorization source: {program.authorization_reference}")
        console.print(f"Operator review: {program.activity.rules_of_engagement}")
        if selected_checks:
            console.print(
                "Enabled activity: passive collection plus explicitly selected checks: "
                + ", ".join(selected_checks)
                + ". No MCP tools are enabled by the URL-first profile."
            )
        else:
            console.print("Enabled activity: passive GET collection only; no validation checks or MCP tools enabled.")
    if plan_only:
        console.print("Plan is valid. No network request was made.")
        return
    if url_only:
        activity_summary = (
            "passive collection and checks " + ", ".join(selected_checks)
            if selected_checks
            else "passive collection only"
        )
        if not _cli.typer.confirm(
            "I reviewed the written permission source and confirm this exact scope and "
            f"{activity_summary} policy. Start?",
            default=False,
        ):
            console.print("Crawl not started; no target request was made.")
            raise typer.Exit(code=2)
        confirm_scope_hash = snapshot.scope_hash
        confirm_policy_hash = snapshot.policy_hash
    elif run_id is None and (confirm_scope_hash != snapshot.scope_hash or confirm_policy_hash != snapshot.policy_hash):
        console.print("[red]Crawl not started:[/red] confirm both displayed hashes for this assessment.")
        raise typer.Exit(code=2)
    database = _cli.Database()
    try:
        summary = _cli.ReconCrawler(
            snapshot,
            database,
            data_root="recon_data",
            include_css=app_config.crawling.include_css,
            include_source_maps=app_config.crawling.include_source_maps,
            beautify_javascript=app_config.crawling.beautify_javascript,
            cache_ttl_seconds=app_config.crawling.cache_ttl_seconds,
            maximum_queued_urls=app_config.crawling.maximum_queued_urls,
        ).crawl(
            normalized.url,
            run_id=run_id,
            operator_identity_label=operator if run_id is None else None,
            confirmed_scope_hash=confirm_scope_hash,
            confirmed_policy_hash=confirm_policy_hash,
            keep_assessment_active=url_only and bool(selected_checks),
        )
    except httpx.RequestError as exc:
        console.print(
            "[red]Crawl failed:[/red] network connection error. "
            "Check the assessment status and audit log before retrying."
        )
        raise typer.Exit(code=2) from exc
    finally:
        database.close()
    if url_only:
        console.print(f"Crawl: {summary.status}")
    else:
        console.print(f"Run: {summary.run_id} ({summary.status})")
    console.print(
        f"Requests: {summary.requested_urls}; fetched: {summary.fetched_urls}; "
        f"artifacts: {summary.artifacts_saved}; endpoints: {summary.endpoints_saved}; "
        f"cache hits: {summary.cache_hits}; skipped: {summary.skipped_urls}"
    )
    if summary.stop_reason:
        console.print(f"Stopped: {summary.stop_reason}")
    if url_only:
        terminal_status = "completed"
        terminal_reason = None
        try:
            analysis_complete = False
            if summary.artifacts_saved and not no_analysis:
                try:
                    overview = _cli.load_run_overview(Path("state/prometheus.sqlite3"), summary.run_id)
                    analysis_complete = _cli._analyze_saved_pages(
                        overview,
                        database_path=Path("state/prometheus.sqlite3"),
                        data_root=Path("recon_data"),
                        max_artifacts=3,
                    )
                    if not analysis_complete:
                        console.print(
                            "Local analysis did not complete; deterministic input checks remain available under the frozen policy."
                        )
                except (OSError, sqlite3.Error, ValueError, KeyError, TypeError) as exc:
                    console.print(f"Local analysis could not start: {exc}")
            if selected_checks:
                if not summary.artifacts_saved:
                    console.print("Authorized checks skipped because discovery saved no pages to analyze.")
                elif summary.status != "completed":
                    console.print("Authorized checks skipped because discovery did not complete.")
                else:
                    validation_database = _cli.Database(Path("state/prometheus.sqlite3"))
                    planner_ollama = None
                    try:
                        retriever, planner_ollama = _cli._planner_knowledge_retriever(validation_database)
                        result = _cli.AutonomousRunner(
                            validation_database,
                            snapshot,
                            knowledge_retriever=retriever,
                        ).run(
                            summary.run_id,
                            maximum_actions=maximum_actions,
                        )
                    except (OSError, ValueError, WorkflowError, KnowledgeError, httpx.RequestError) as exc:
                        terminal_status = "failed"
                        terminal_reason = f"{type(exc).__name__}: {exc}"
                        console.print(f"[red]Authorized validation failed:[/red] {exc}")
                        raise typer.Exit(code=2) from exc
                    finally:
                        if planner_ollama is not None:
                            planner_ollama.close()
                        validation_database.close()
                    console.print(
                        f"Policy-authorized validation: considered {result.considered}, "
                        f"proposed {result.proposed}, attempted {result.attempted}, blocked {result.blocked}."
                    )
                    for reason in result.skipped:
                        console.print(f"Validation skipped: {reason}")
                    for observation in getattr(result, "sql_results", ()):
                        console.print(f"SQLi assessment: {observation}", markup=False)
                    console.print(
                        "Coverage gaps: blind/time-based SQLi, authenticated and token-dependent forms, JSON bodies, IDOR/BOLA, SSRF, and other unsupported categories remain untested."
                    )
                    if result.stop_reason:
                        console.print(f"Validation stopped for operator review: {result.stop_reason}")
            try:
                _cli._show_run_overview(_cli.load_run_overview(Path("state/prometheus.sqlite3"), summary.run_id))
            except (OSError, sqlite3.Error, ValueError, KeyError, TypeError):
                console.print(
                    f"{summary.fetched_urls} pages fetched; {summary.endpoints_saved} endpoint records. "
                    "Assessment inconclusive: saved results could not be loaded. "
                    "Vulnerability presence is undetermined."
                )
        except BaseException as exc:
            if terminal_status == "completed":
                terminal_status = "failed"
                terminal_reason = f"{type(exc).__name__}: post-crawl assessment did not complete"
            raise
        finally:
            if selected_checks and summary.status == "completed":
                final_database = _cli.Database(Path("state/prometheus.sqlite3"))
                try:
                    final_database.finish_active_assessment(
                        summary.run_id,
                        status=terminal_status,
                        reason=terminal_reason,
                    )
                finally:
                    final_database.close()


def provider_search(
    program_file: Path = typer.Option(..., "--program", exists=True, dir_okay=False, readable=True),
    query: str = typer.Option(..., "--query"),
) -> None:
    """Search the configured SearXNG instance; results never trigger target requests."""
    from prometheus import cli as _cli

    console = _cli.console
    app_config = _cli.load_app_config()
    settings = app_config.providers.search
    if not query.strip():
        console.print("Query cannot be empty.")
        raise typer.Exit(code=2)
    if not settings.enabled or not settings.base_url:
        console.print("Search is disabled. Configure providers.search.base_url and enable it first.")
        raise typer.Exit(code=2)
    snapshot = create_run_snapshot(_cli.load_program_config(program_file))
    if not _cli.typer.confirm(
        f"Send this query to configured SearXNG endpoint {settings.base_url}?\n{query}",
        default=False,
    ):
        console.print("Search cancelled. No provider request was made.")
        return
    http_client = ProviderHTTPClient(
        settings.base_url, timeout_seconds=settings.timeout_seconds, allow_private_addresses=True
    )
    database = _cli.Database()
    run_id = None
    try:
        run_id = database.create_run(snapshot, status="provider_search")
        batch = ProviderIngestionService(database, run_id, snapshot).search(
            SearXNGProvider(settings, http_client), query
        )
        database.finish_run(run_id, "completed")
        console.print(f"Stored {len(batch.results)} results for run {run_id}.")
        for result in batch.results:
            console.print(f"- {result.title}: {redact_url_for_log(result.url or '')}")
    except Exception as exc:
        if run_id:
            database.finish_run(run_id, "failed", f"{type(exc).__name__}: {exc}")
        raise
    finally:
        http_client.close()
        database.close()


def github_code_search(
    program_file: Path = typer.Option(..., "--program", exists=True, dir_okay=False, readable=True),
    query: str = typer.Option(..., "--query"),
) -> None:
    """Search GitHub code references without fetching target or repository content."""
    from prometheus import cli as _cli

    console = _cli.console
    settings = _cli.load_app_config().providers.github
    if not query.strip():
        console.print("Query cannot be empty.")
        raise typer.Exit(code=2)
    if not settings.enabled:
        console.print("GitHub search is disabled in app configuration.")
        raise typer.Exit(code=2)
    snapshot = create_run_snapshot(_cli.load_program_config(program_file))
    if not _cli.typer.confirm(f"Send this code search query to the GitHub API?\n{query}", default=False):
        console.print("Search cancelled. No provider request was made.")
        return
    http_client = ProviderHTTPClient(settings.api_base_url, timeout_seconds=settings.timeout_seconds)
    database = _cli.Database()
    run_id = None
    try:
        run_id = database.create_run(snapshot, status="provider_search")
        batch = ProviderIngestionService(database, run_id, snapshot).search(
            GitHubProvider(settings, http_client), query
        )
        database.finish_run(run_id, "completed")
        console.print(f"Stored {len(batch.results)} reference results for run {run_id}.")
        for result in batch.results:
            console.print(f"- {result.title}: {redact_url_for_log(result.url or '')}")
    except Exception as exc:
        if run_id:
            database.finish_run(run_id, "failed", f"{type(exc).__name__}: {exc}")
        raise
    finally:
        http_client.close()
        database.close()


def models_status() -> None:
    """Check Ollama health and show whether configured models are installed."""
    from prometheus import cli as _cli

    console = _cli.console
    app_config = _cli.load_app_config()
    client = _cli.OllamaClient(app_config.ollama)
    try:
        health = client.health()
        if not health.available:
            console.print(f"[red]Ollama unavailable:[/red] {health.error}")
            raise typer.Exit(code=2)
        console.print(f"Ollama is available (version {health.version}).")
        try:
            installed = set(client.list_models())
        except OllamaError as exc:
            console.print(f"[red]Could not list installed models:[/red] {exc}")
            raise typer.Exit(code=2) from exc
        roles = {
            "primary": app_config.models.chat.primary,
            "fallback": app_config.models.chat.fallback,
            "comparison": app_config.models.chat.comparison,
            "embeddings": app_config.models.embeddings.model,
        }
        for role, model_name in roles.items():
            state = "installed" if model_name in installed else "missing"
            style = "green" if state == "installed" else "yellow"
            console.print(f"{role}: [{style}]{model_name} ({state})[/{style}]")
    finally:
        client.close()


def analysis_run(
    run_id: str = typer.Option(..., "--run-id", help="Existing run that owns the artifact."),
    artifact_id: str = typer.Option(..., "--artifact-id", help="Saved raw artifact to analyze."),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
    data_root: Path = typer.Option(Path("recon_data"), "--data-root"),
    role: str = typer.Option("primary", "--role", help="primary, fallback, or comparison."),
    skill_id: str | None = typer.Option(
        None, "--skill", help="Explicit skill ID from skills/*.md; by default select from signals."
    ),
    no_fallback: bool = typer.Option(False, "--no-fallback", help="Do not try the configured backup model."),
) -> None:
    """Run local model analysis against one previously saved text artifact."""
    from prometheus import cli as _cli

    console = _cli.console
    app_config = _cli.load_app_config()
    if role not in {"primary", "fallback", "comparison"}:
        console.print("Role must be primary, fallback, or comparison.")
        raise typer.Exit(code=2)
    if not _cli._confirm_remote_source_transfer(
        app_config.ollama.base_url,
        "artifact source, its retrieval query, and any matching knowledge excerpts",
    ):
        console.print("Analysis cancelled. No artifact or knowledge content was sent.")
        return

    database = _cli.Database(database_path)
    ollama = _cli.OllamaClient(app_config.ollama)
    try:
        with database.transaction() as connection:
            row = connection.execute(
                """SELECT a.*, r.program_id, r.scope_hash,
                          p.source_url, p.normalized_url, q.response_headers_json
                   FROM artifacts AS a
                   JOIN runs AS r ON r.run_id=a.run_id AND r.scope_hash=a.scope_hash
                   LEFT JOIN artifact_provenance AS p
                     ON p.artifact_id=a.artifact_id AND p.run_id=a.run_id AND p.scope_hash=a.scope_hash
                   LEFT JOIN requests AS q
                     ON q.request_id=a.request_id AND q.run_id=a.run_id AND q.scope_hash=a.scope_hash
                   WHERE a.artifact_id=? AND a.run_id=?
                   ORDER BY p.retrieved_at LIMIT 1""",
                (artifact_id, run_id),
            ).fetchone()
        if row is None:
            console.print("Artifact was not found in that run.")
            raise typer.Exit(code=2)
        original_url = row["source_url"] or row["normalized_url"] or "https://unknown.invalid/"
        normalized_url = row["normalized_url"] or original_url
        encoding = _artifact_encoding(row["response_headers_json"])
        source = ArtifactRecord(
            artifact_id=row["artifact_id"],
            run_id=row["run_id"],
            scope_hash=row["scope_hash"],
            content_hash=row["content_hash"],
            original_url=original_url,
            normalized_url=normalized_url,
            media_type=row["media_type"],
            encoding=encoding,
            size_bytes=row["size_bytes"],
            storage_path=row["storage_path"],
            retrieved_at=row["retrieved_at"],
            parent_artifact_id=row["parent_artifact_id"],
        )
        body = ArtifactStore(data_root, row["program_id"], run_id).read(row["storage_path"])
        knowledge_service = _cli._knowledge_service(database, ollama, app_config)
        with database.transaction() as connection:
            active_index = connection.execute(
                "SELECT state_value FROM knowledge_state WHERE state_key='active_index_id'"
            ).fetchone()
        if active_index is None and knowledge_service.list_sources():
            raise AnalysisError(
                "Knowledge sources are present but not indexed. Run 'prometheus knowledge index' "
                "before analysis so the saved knowledge is used."
            )
        result = AnalysisEngine(
            app_config,
            ollama,
            database=database,
            knowledge_retriever=knowledge_service.search if active_index else None,
        ).analyze_source(source, body, role=role, allow_fallback=not no_fallback, skill_id=skill_id)
        console.print(
            f"Analysis {result.status}: {result.chunks_selected} of {result.chunks_considered} chunks selected."
        )
        for record in result.records:
            console.print(
                f"{record.status} [{record.skill_id}@{record.skill_version}]: {record.output.title} "
                f"({record.model_role}/{record.model_name}, {record.output.confidence_label} confidence, "
                f"{len(record.knowledge_citations)} knowledge citations)"
            )
        if result.skipped_reason:
            console.print(f"Skipped: {result.skipped_reason}")
    except (AnalysisError, OllamaError, OSError, ValueError) as exc:
        console.print(f"[red]Analysis failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        ollama.close()
        database.close()


def analysis_artifacts(
    run_id: str = typer.Option(..., "--run-id", help="Run whose saved artifacts should be listed."),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """List saved artifacts for a run so one can be selected for analysis."""
    from prometheus import cli as _cli

    console = _cli.console
    database = _cli.Database(database_path)
    try:
        with database.transaction() as connection:
            rows = connection.execute(
                """SELECT a.artifact_id, a.media_type, a.size_bytes,
                          p.source_url, a.content_hash
                   FROM artifacts AS a
                   LEFT JOIN artifact_provenance AS p
                     ON p.artifact_id=a.artifact_id AND p.run_id=a.run_id AND p.scope_hash=a.scope_hash
                   WHERE a.run_id=?
                   GROUP BY a.artifact_id
                   ORDER BY a.retrieved_at, a.artifact_id""",
                (run_id,),
            ).fetchall()
        if not rows:
            console.print("No saved artifacts found for that run.")
            return
        for row in rows:
            source = redact_url_for_log(row["source_url"] or "")
            console.print(
                f"{row['artifact_id']}  {row['media_type'] or 'unknown'}  "
                f"{row['size_bytes']} bytes  {row['content_hash'][:12]}  {source}"
            )
    finally:
        database.close()


def analysis_benchmark(
    fixtures: Path = typer.Option(
        Path("tests/fixtures/phase3_benchmark.json"),
        "--fixtures",
        exists=True,
        dir_okay=False,
        readable=True,
        help="Synthetic JSON fixture set.",
    ),
    output: Path | None = typer.Option(None, "--output", help="Optional new JSON report path."),
) -> None:
    """Run the same synthetic fixtures sequentially on all configured chat roles."""
    from prometheus import cli as _cli

    console = _cli.console
    app_config = _cli.load_app_config()
    if not _cli._confirm_remote_source_transfer(app_config.ollama.base_url, "synthetic benchmark fixtures"):
        console.print("Benchmark cancelled. No fixtures were sent.")
        return
    try:
        selected = load_benchmark_fixtures(fixtures)
    except ValueError as exc:
        console.print(f"[red]Invalid fixtures:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    client = _cli.OllamaClient(app_config.ollama)
    try:
        report = BenchmarkRunner(app_config, client).run(selected)
    except OllamaError as exc:
        console.print(f"[red]Benchmark failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        client.close()
    report_path = output or Path("evaluation/results") / f"phase3-{report.benchmark_id}.json"
    if report_path.exists():
        console.print(f"Report already exists and was not overwritten: {report_path}")
        raise typer.Exit(code=2)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(report.model_dump_json(indent=2) + "\n", encoding="utf-8")
    console.print(f"Benchmark report saved: {report_path}")
    for model in report.models:
        console.print(
            f"{model.role} ({model.model_name}): valid={model.valid_json_rate:.0%}, "
            f"citation={model.evidence_citation_accuracy:.0%}, "
            f"recall={_format_rate(model.recall)}, false positives={_format_rate(model.false_positive_rate)}"
        )


def recon_dossier(
    run_id: str = typer.Option(..., "--run-id", help="Assessment or recon run ID to summarize."),
    data_root: Path = typer.Option(Path("recon_data"), "--data-root", help="Directory containing saved raw artifacts."),
    save: bool = typer.Option(False, "--save", help="Save the redacted dossier JSON under state/intelligence."),
    json_output: bool = typer.Option(False, "--json", help="Print the full dossier as JSON."),
    database_path: Path = typer.Option(
        Path("state/prometheus.sqlite3"), "--database", help="SQLite state database path."
    ),
) -> None:
    """Build and display the distilled Target Intelligence Dossier for a run."""
    from prometheus import cli as _cli
    from prometheus.intelligence.target import TargetIntelligenceBuilder

    console = _cli.console
    app_config = _cli.load_app_config()
    database = _cli.Database(database_path)
    try:
        builder = TargetIntelligenceBuilder(
            database,
            data_root=data_root,
            pii_patterns=app_config.redaction.pii_patterns,
        )
        dossier = builder.build(run_id)
        saved_path = builder.save(dossier) if save else None
    except (ValueError, OSError) as exc:
        console.print(f"[red]Dossier build failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        database.close()
    if json_output:
        console.print_json(dossier.model_dump_json(indent=2))
    else:
        console.print(dossier.to_markdown(), markup=False)
    if saved_path is not None:
        console.print(f"Saved dossier: {saved_path}")


def recon_authz_diff(
    run_id: str = typer.Option(..., "--run-id", help="Active assessment run ID."),
    program_file: Path = typer.Option(
        ..., "--program", exists=True, dir_okay=False, readable=True, help="Frozen program YAML profile."
    ),
    auth_a_env: str = typer.Option(
        "PROMETHEUS_AUTH_A", "--auth-a-env", help="Environment variable holding primary user auth header value."
    ),
    auth_b_env: str = typer.Option(
        "PROMETHEUS_AUTH_B", "--auth-b-env", help="Environment variable holding optional second user auth header value."
    ),
    header_name: str = typer.Option(
        "Authorization", "--header-name", help="Allowlisted header name (e.g. Authorization or Cookie)."
    ),
    include_unauth: bool = typer.Option(
        True,
        "--include-unauth/--no-unauth",
        help="Compare authenticated responses against an unauthenticated baseline.",
    ),
    max_targets: int = typer.Option(
        12, "--max-targets", min=1, max=50, help="Maximum candidate GET endpoints to replay."
    ),
    data_root: Path = typer.Option(Path("recon_data"), "--data-root", help="Directory containing saved raw artifacts."),
    database_path: Path = typer.Option(
        Path("state/prometheus.sqlite3"), "--database", help="SQLite state database path."
    ),
) -> None:
    """Replay scoped GET endpoints across configured identities to flag AuthZ parity."""
    from prometheus import cli as _cli
    from prometheus.authz_diff import AuthzDiffRunner, resolve_identities

    console = _cli.console
    app_config = _cli.load_app_config()
    try:
        identities = resolve_identities(
            auth_a_env=auth_a_env,
            auth_b_env=auth_b_env,
            header_name=header_name,
            include_unauth=include_unauth,
        )
        snapshot = create_run_snapshot(_cli.load_program_config(program_file))
        database = _cli.Database(database_path)
        try:
            runner = AuthzDiffRunner(
                database,
                snapshot,
                data_root=str(data_root),
                pii_patterns=app_config.redaction.pii_patterns,
            )
            result = runner.run(run_id, identities, max_targets=max_targets)
        finally:
            database.close()
    except (ValueError, OSError, httpx.HTTPError) as exc:
        console.print(f"[red]AuthZ diff failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    console.print(
        f"AuthZ differential complete: tested={result.targets_tested} "
        f"requests={result.requests_sent} identities={','.join(result.identities_used)} "
        f"anomalies={len(result.anomalies)}"
    )
    for item in result.anomalies:
        console.print(
            f"  [{item.anomaly_kind}] {item.target_url} "
            f"({item.baseline_identity}={item.baseline_status}, {item.compared_identity}={item.compared_status}) "
            f"finding={item.finding_id}"
        )
    for reason in result.skipped_reasons:
        console.print(f"  Skipped: {reason}")


def register_recon_commands(
    app: typer.Typer,
    recon_app: typer.Typer,
    provider_app: typer.Typer,
    models_app: typer.Typer,
    analysis_app: typer.Typer,
) -> None:
    app.command("results")(results)
    app.command("analyze")(analyze)
    recon_app.command("run")(recon_run)
    recon_app.command("dossier")(recon_dossier)
    recon_app.command("authz-diff")(recon_authz_diff)
    provider_app.command("search")(provider_search)
    provider_app.command("github-code")(github_code_search)
    models_app.command("status")(models_status)
    analysis_app.command("run")(analysis_run)
    analysis_app.command("artifacts")(analysis_artifacts)
    analysis_app.command("benchmark")(analysis_benchmark)
