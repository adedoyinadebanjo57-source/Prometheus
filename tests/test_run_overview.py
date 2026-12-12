# SPDX-License-Identifier: AGPL-3.0-only
"""Operator-facing summaries are grounded in local run records."""

from dataclasses import replace
from pathlib import Path

import pytest
from typer.testing import CliRunner

from prometheus.cli import app
from prometheus.config import load_program_config
from prometheus.database import Database
from prometheus.run_overview import load_run_overview
from prometheus.scope import create_run_snapshot


def test_results_defaults_to_latest_without_ids_or_network(tmp_path: Path) -> None:
    path = tmp_path / "runs.sqlite3"
    with Database(path) as database:
        snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
        database.create_run(snapshot)

    result = CliRunner().invoke(app, ["results", "--database", str(path)])
    assert result.exit_code == 0, result.output
    assert "0 pages fetched" in result.output
    assert "No model analysis" in result.output
    assert "No active validation" in result.output
    assert "Assessment inconclusive" in result.output
    assert "Vulnerability presence is undetermined" in " ".join(result.output.split())
    assert "No verified vulnerability was found" not in result.output


@pytest.mark.parametrize("analysis_records,verified_findings", [(0, 0), (1, 0), (1, 1)])
def test_results_distinguish_failed_analysis_from_limited_assessment(
    tmp_path: Path,
    monkeypatch,
    analysis_records: int,
    verified_findings: int,
) -> None:
    from prometheus import cli

    path = tmp_path / "runs.sqlite3"
    with Database(path) as database:
        snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
        database.create_run(snapshot)
    overview = replace(
        load_run_overview(path),
        status="completed",
        pages_fetched=1,
        allowed_paths=("/login.jsp",),
        endpoints_discovered=33,
        paths_skipped=31,
        model_attempts=4,
        model_invalid_output=True,
        analysis_records=analysis_records,
        verified_findings=verified_findings,
        artifact_ids=("synthetic-artifact",),
    )
    monkeypatch.setattr(cli, "load_run_overview", lambda *_args: overview)
    result = CliRunner().invoke(app, ["results", "--database", str(path)])
    output = " ".join(result.output.split())
    assert result.exit_code == 0, result.output
    assert "Path scope: /login.jsp" in output
    assert "Crawl completion describes collection only" in output
    assert "No verified vulnerability was found" not in output
    if not analysis_records:
        assert "Assessment inconclusive: model analysis did not complete" in output
        assert "Vulnerability presence is undetermined" in output
        assert "model responses failed local validation" in output
        assert "fallback returned" not in output
    elif not verified_findings:
        assert "Verification: 0 confirmed findings" in output
        assert "Limited assessment; untested paths and vulnerability classes remain unresolved" in output
    else:
        assert "1 verified vulnerabilities" in output


@pytest.mark.parametrize(
    ("active", "low_impact", "expected"),
    [(2, 0, "2 active validation requests."), (0, 3, "3 low-impact validation requests")],
)
def test_results_report_low_impact_validation_separately(
    tmp_path: Path, monkeypatch, active: int, low_impact: int, expected: str
) -> None:
    from prometheus import cli

    path = tmp_path / "runs.sqlite3"
    with Database(path) as database:
        snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
        database.create_run(snapshot)
    overview = replace(
        load_run_overview(path),
        status="completed",
        pages_fetched=1,
        analysis_records=1,
        active_validations=active,
        low_impact_validations=low_impact,
    )
    monkeypatch.setattr(cli, "load_run_overview", lambda *_args: overview)
    result = CliRunner().invoke(app, ["results", "--database", str(path)])
    output = " ".join(result.output.split())
    assert result.exit_code == 0, result.output
    assert expected in output
    assert "No active validation was run." not in output


def test_results_say_no_validation_only_when_neither_class_ran(tmp_path: Path, monkeypatch) -> None:
    from prometheus import cli

    path = tmp_path / "runs.sqlite3"
    with Database(path) as database:
        snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
        database.create_run(snapshot)
    overview = replace(load_run_overview(path), status="completed", pages_fetched=1, analysis_records=1)
    monkeypatch.setattr(cli, "load_run_overview", lambda *_args: overview)
    result = CliRunner().invoke(app, ["results", "--database", str(path)])
    assert "No active validation was run." in " ".join(result.output.split())


def test_analyze_shortcut_reports_missing_saved_page_without_ids(tmp_path: Path) -> None:
    path = tmp_path / "runs.sqlite3"
    with Database(path) as database:
        snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
        database.create_run(snapshot)

    result = CliRunner().invoke(app, ["analyze", "--database", str(path)])
    assert result.exit_code == 2
    assert "No saved page" in result.output
    assert "run-id" not in result.output


def test_imported_artifacts_are_not_counted_as_fetched_pages(tmp_path: Path) -> None:
    path = tmp_path / "runs.sqlite3"
    with Database(path) as database:
        snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
        run = database.create_run(snapshot)
        database.save_artifact(
            run_id=run,
            scope_hash=snapshot.scope_hash,
            request_id=None,
            content_hash="a" * 64,
            storage_path="synthetic-import.har",
            media_type="application/har+json",
            size_bytes=12,
            source_url="caido://import/fixture",
            normalized_url="caido://import/fixture",
            parent_artifact_id=None,
            discovery_method="caido_har_import",
            depth=0,
        )
    overview = load_run_overview(path, run)
    assert overview.pages_fetched == 0
    assert overview.artifacts_saved == 1
    result = CliRunner().invoke(app, ["results", "--database", str(path), "--run", run])
    assert result.exit_code == 0
    assert "0 pages fetched" in result.output and "1 artifacts stored" in result.output


def test_actual_fetch_events_and_review_candidates_are_counted_separately(tmp_path: Path) -> None:
    path = tmp_path / "runs.sqlite3"
    with Database(path) as database:
        snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
        run = database.create_run(snapshot)
        for i, status in enumerate(
            ("candidate", "needs_review", "test_attempted", "verified", "rejected", "not_reproduced")
        ):
            with database.transaction() as connection:
                connection.execute(
                    "INSERT INTO findings(finding_id,run_id,scope_hash,status,title,record_json,created_at,updated_at) "
                    "VALUES(?,?,?,?,?,?,?,?)",
                    (
                        str(i),
                        run,
                        snapshot.scope_hash,
                        status,
                        "Synthetic metadata fixture",
                        "{}",
                        "2026-12-11",
                        "2026-12-11",
                    ),
                )
        for status in ("fetched", "fetched", "cache_hit", "skipped"):
            database.record_crawl_event(run, snapshot.scope_hash, status, "https://app.example.test/")
    overview = load_run_overview(path, run)
    assert overview.pages_fetched == 2
    assert overview.candidate_findings == 6  # Historical field keeps total-record semantics.
    assert overview.verified_findings == 1
    assert overview.findings_needing_review == 3
    result = CliRunner().invoke(app, ["results", "--database", str(path), "--run", run])
    assert result.exit_code == 0
    assert "3 unverified candidate findings need review." in " ".join(result.output.split())
