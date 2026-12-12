# SPDX-License-Identifier: AGPL-3.0-only
"""Local finding/evidence review using readable choices, never required IDs."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import TypeVar

import typer
from rich.console import Console

from prometheus.config import load_app_config
from prometheus.database import Database
from prometheus.evidence import EvidenceRecord
from prometheus.findings import FindingLedger, FindingRecord
from prometheus.redaction import redact_sensitive_text
from prometheus.scope import redact_url_for_log

console = Console()
T = TypeVar("T")


def _print(text: str) -> None:
    # Persisted text is untrusted; do not interpret Rich markup or show secrets.
    safe = redact_sensitive_text(text, pii_patterns=load_app_config().redaction.pii_patterns)
    console.print(safe, markup=False, highlight=False)


def _is_interactive() -> bool:
    return sys.stdin.isatty()


@contextmanager
def _database(path: Path) -> Iterator[Database]:
    database = None
    try:
        if not path.is_file():
            raise ValueError("No saved assessment database was found. Run an assessment first.")
        database = Database(path)
        yield database
    except (ValueError, OSError, sqlite3.Error) as exc:
        _print(f"Review blocked: {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        if database is not None:
            database.close()


def _assessment(database: Database, number: int) -> sqlite3.Row:
    with database.transaction() as connection:
        row = connection.execute(
            "SELECT run_id, scope_hash, snapshot_json, started_at FROM runs "
            "ORDER BY started_at DESC, rowid DESC LIMIT 1 OFFSET ?",
            (number - 1,),
        ).fetchone()
    if row is None:
        raise ValueError("No saved assessment was found for that assessment number.")
    program = json.loads(row["snapshot_json"])["program"]
    hosts = ", ".join(program["scope"]["in_scope_hosts"])
    _print(f"Assessment {number}: {program['program_name']} | {hosts} | {row['started_at']}")
    return row


def _findings(database: Database, run: sqlite3.Row) -> list[FindingRecord]:
    with database.transaction() as connection:
        rows = connection.execute(
            "SELECT record_json FROM findings WHERE run_id=? AND scope_hash=? ORDER BY created_at, finding_id",
            (run["run_id"], run["scope_hash"]),
        ).fetchall()
    records = [FindingRecord.model_validate_json(row[0]) for row in rows]
    if any(f.run_id != run["run_id"] or f.scope_hash != run["scope_hash"] for f in records):
        raise ValueError("Stored finding does not match the selected assessment.")
    return records


def _evidence(database: Database, run: sqlite3.Row) -> list[EvidenceRecord]:
    with database.transaction() as connection:
        rows = connection.execute(
            "SELECT record_json FROM evidence WHERE run_id=? AND scope_hash=? ORDER BY created_at, evidence_id",
            (run["run_id"], run["scope_hash"]),
        ).fetchall()
    records = [EvidenceRecord.model_validate_json(row[0]) for row in rows]
    if any(e.run_id != run["run_id"] or e.scope_hash != run["scope_hash"] for e in records):
        raise ValueError("Stored evidence does not match the selected assessment.")
    return records


def _finding_label(finding: FindingRecord) -> str:
    url = redact_url_for_log(f"https://{finding.asset.host}{finding.asset.path}").removeprefix("https://")
    return f"{finding.title} | {finding.status} | {finding.asset.method or 'HTTP'} {url}"


def _show_evidence(records: Sequence[EvidenceRecord]) -> None:
    for number, item in enumerate(records, 1):
        _print(
            f"{number}. {item.kind} | {item.epistemic_state} | {item.capture_method} | {item.captured_at.isoformat()}"
        )
        if item.source_url:
            _print(f"   URL: {item.source_url}")
        if item.start_line is not None:
            _print(f"   Lines: {item.start_line}-{item.end_line}; bytes: {item.start_byte}-{item.end_byte}")


def _choose(items: Sequence[T], number: int | None, label: str) -> T:
    if not items:
        raise ValueError(f"No {label}s found for this assessment.")
    if number is None:
        number = 1 if len(items) == 1 else typer.prompt(f"Choose {label} number", type=int)
    if number < 1 or number > len(items):
        raise ValueError(f"Invalid {label} number; choose 1 through {len(items)}.")
    return items[number - 1]


def _show_finding(finding: FindingRecord) -> None:
    _print(_finding_label(finding))
    _print(f"Summary: {finding.summary}")
    _print(f"Impact: {finding.impact_summary}")
    for claim in finding.claims:
        _print(f"Claim ({claim.epistemic_state}): {claim.text}")
    for missing in finding.missing_evidence:
        _print(f"Missing evidence: {missing}")


def _nonempty(label: str, value: str | None) -> str:
    while value is None or not value.strip():
        value = typer.prompt(label)
    return value.strip()


def _verify(
    database: Database,
    run: sqlite3.Row,
    finding: FindingRecord,
    numbers: list[int] | None,
    operator: str | None,
    rationale: str | None,
) -> None:
    if finding.status != "test_attempted":
        raise ValueError("Verification requires a recorded test attempt for this finding.")
    if not _is_interactive():
        raise ValueError("Verification requires an interactive terminal and personal confirmation.")
    attempted_ids = {
        item for event in finding.test_history if event.status == "test_attempted" for item in event.evidence_ids
    }
    linked = [
        item for item in _evidence(database, run) if item.evidence_id in attempted_ids and item.kind != "model_output"
    ]
    if not linked or not any(e.epistemic_state in {"attempted", "verified"} for e in linked):
        raise ValueError("No linked test-attempt evidence is available for this finding.")
    _print("Linked test evidence (review before confirming):")
    _show_evidence(linked)
    if numbers is None:
        if len(linked) == 1:
            numbers = [1]
        else:
            answer = typer.prompt("Evidence numbers (comma-separated, or all)", default="all")
            numbers = (
                list(range(1, len(linked) + 1))
                if answer.strip().lower() == "all"
                else [int(value.strip()) for value in answer.split(",")]
            )
    if not numbers:
        raise ValueError("Choose at least one evidence number.")
    selected = [_choose(linked, number, "evidence") for number in dict.fromkeys(numbers)]
    if not any(item.epistemic_state in {"attempted", "verified"} for item in selected):
        raise ValueError("Selected evidence must include a recorded test attempt.")
    for item in selected:
        _print(f"Review: {item.source_reference}")
        if item.excerpt and item.redaction_status != "restricted_unredacted":
            _print(f"Excerpt: {item.excerpt}")
    operator = _nonempty("Operator label", operator)
    rationale = _nonempty("Verification rationale", rationale)
    _print(f"Verify: {_finding_label(finding)}")
    _print(f"Operator: {operator}; rationale: {rationale}")
    if not typer.confirm("Did you personally reproduce this finding and demonstrate its impact?", default=False):
        _print("Verification cancelled; finding status was unchanged.")
        raise typer.Exit(code=2)
    # Recheck the exact record shown before any verification write.
    with database.transaction() as connection:
        current = connection.execute(
            "SELECT record_json FROM findings WHERE finding_id=?", (finding.finding_id,)
        ).fetchone()
    if current is None or FindingRecord.model_validate_json(current[0]) != finding:
        raise ValueError("Finding changed during review; run finding verify again.")
    note = EvidenceRecord(
        run_id=finding.run_id,
        scope_hash=finding.scope_hash,
        kind="operator_note",
        epistemic_state="verified",
        source_reference="Operator-reviewed reproduction and demonstrated impact",
        capture_method="operator_verification",
        operator_identity_label=operator,
        content_hash=hashlib.sha256(f"{operator}\n{rationale}".encode()).hexdigest(),
        related_evidence_ids=tuple(item.evidence_id for item in selected),
    )
    FindingLedger(database).verify(
        finding.finding_id,
        operator_identity_label=operator,
        rationale=rationale,
        evidence_ids=tuple(item.evidence_id for item in selected) + (note.evidence_id,),
        demonstrated_impact=True,
        operator_note=note,
        expected_finding=finding,
    )
    _print(f"Verified: {finding.title}. Human review and supporting evidence were recorded.")


def register_review_commands(finding_app: typer.Typer, evidence_app: typer.Typer) -> None:
    """Register local review commands without importing the main CLI module."""

    @finding_app.command("list")
    def finding_list(
        assessment: int = typer.Option(
            1, "--assessment", min=1, help="Assessment number, newest first; default: latest."
        ),
        database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
    ) -> None:
        """List numbered findings from the latest assessment."""
        with _database(database_path) as database:
            records = _findings(database, _assessment(database, assessment))
            if not records:
                _print("No findings found for this assessment.")
            for number, record in enumerate(records, 1):
                _print(f"{number}. {_finding_label(record)}")

    @finding_app.command("show")
    def finding_show(
        finding: int | None = typer.Option(
            None, "--finding", min=1, help="Finding number from finding list; otherwise choose interactively."
        ),
        assessment: int = typer.Option(
            1, "--assessment", min=1, help="Assessment number, newest first; default: latest."
        ),
        database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
    ) -> None:
        """Review a finding by a numbered choice, without internal IDs."""
        with _database(database_path) as database:
            run = _assessment(database, assessment)
            records = _findings(database, run)
            for number, record in enumerate(records, 1):
                _print(f"{number}. {_finding_label(record)}")
            selected = _choose(records, finding, "finding")
            _show_finding(selected)
            _show_evidence([e for e in _evidence(database, run) if e.evidence_id in selected.evidence_ids])

    @finding_app.command("verify")
    def finding_verify(
        finding: int | None = typer.Option(
            None, "--finding", min=1, help="Finding number; otherwise choose from readable findings."
        ),
        evidence: list[int] | None = typer.Option(
            None, "--evidence", min=1, help="Linked evidence number; repeat to select several, or choose interactively."
        ),
        assessment: int = typer.Option(
            1, "--assessment", min=1, help="Assessment number, newest first; default: latest."
        ),
        operator: str | None = typer.Option(None, "--operator", help="Operator label; prompted when omitted."),
        rationale: str | None = typer.Option(
            None, "--rationale", help="Reason for verification; prompted when omitted."
        ),
        database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
    ) -> None:
        """Select a finding and linked evidence, then personally confirm demonstrated impact."""
        with _database(database_path) as database:
            run = _assessment(database, assessment)
            records = _findings(database, run)
            for number, record in enumerate(records, 1):
                _print(f"{number}. {_finding_label(record)}")
            _verify(database, run, _choose(records, finding, "finding"), evidence, operator, rationale)

    @evidence_app.command("list")
    def evidence_list(
        assessment: int = typer.Option(
            1, "--assessment", min=1, help="Assessment number, newest first; default: latest."
        ),
        database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
    ) -> None:
        """List numbered evidence records from the latest assessment."""
        with _database(database_path) as database:
            records = _evidence(database, _assessment(database, assessment))
            if not records:
                _print("No evidence found for this assessment.")
            _show_evidence(records)

    @evidence_app.command("show")
    def evidence_show(
        evidence: int | None = typer.Option(
            None, "--evidence", min=1, help="Evidence number from evidence list; otherwise choose interactively."
        ),
        assessment: int = typer.Option(
            1, "--assessment", min=1, help="Assessment number, newest first; default: latest."
        ),
        database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
    ) -> None:
        """Review stored evidence using a numbered choice, without internal IDs."""
        with _database(database_path) as database:
            records = _evidence(database, _assessment(database, assessment))
            _show_evidence(records)
            selected = _choose(records, evidence, "evidence")
            _print(f"Source: {selected.source_reference}")
            _print(f"Redaction: {selected.redaction_status}")
            if selected.excerpt and selected.redaction_status != "restricted_unredacted":
                _print(f"Excerpt: {selected.excerpt}")
