# SPDX-License-Identifier: AGPL-3.0-only
"""Numbered review must resolve evidence without weakening human verification."""

import hashlib
import json

import pytest
from typer.testing import CliRunner

from prometheus.cli import app
from prometheus.config import load_program_config
from prometheus.database import Database
from prometheus.evidence import EvidenceLedger, EvidenceRecord
from prometheus.findings import (
    FindingAsset,
    FindingClaim,
    FindingConfidence,
    FindingLedger,
    FindingRecord,
    FindingTestEvent,
)
from prometheus.scope import create_run_snapshot


@pytest.fixture
def review_database(tmp_path):
    path = tmp_path / "review.sqlite3"
    db = Database(path)
    snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
    run = db.create_run(snapshot)
    evidence = EvidenceRecord(
        run_id=run,
        scope_hash=snapshot.scope_hash,
        kind="operator_note",
        epistemic_state="attempted",
        source_reference="Owned fixture reproduction",
        capture_method="synthetic_fixture",
        content_hash=hashlib.sha256(b"fixture").hexdigest(),
        excerpt="Researcher-controlled comparison returned the expected marker.",
    )
    EvidenceLedger(db).add(evidence)
    finding = FindingRecord(
        run_id=run,
        program_id=snapshot.program.program_id,
        scope_hash=snapshot.scope_hash,
        title="Owned fixture authorization comparison",
        vulnerability_type="IDOR_BOLA",
        asset=FindingAsset(host="app.example.test", method="GET", path="/profile"),
        status="test_attempted",
        confidence=FindingConfidence(label="low", score=0.2, rationale="Requires human review."),
        claims=(
            FindingClaim(
                claim_id="claim",
                text="Synthetic comparison was attempted.",
                evidence_ids=(evidence.evidence_id,),
                epistemic_state="attempted",
            ),
        ),
        evidence_ids=(evidence.evidence_id,),
        summary="Synthetic fixture only.",
        impact_summary="Pending review.",
        skill_id="idor",
        skill_version="0.1.0",
        skill_hash="a" * 64,
        test_history=(
            FindingTestEvent(
                status="test_attempted",
                evidence_ids=(evidence.evidence_id,),
                operator_identity_label="fixture",
                note="Recorded bounded fixture test.",
            ),
        ),
    )
    FindingLedger(db).add(finding)
    db.close()
    return path, snapshot, finding, evidence


def _invoke(path, command, *, input="", extra=()):
    return CliRunner().invoke(app, [*command, "--database", str(path), *extra], input=input)


def _stored(path, finding):
    db = Database(path)
    try:
        with db.transaction() as connection:
            record = json.loads(
                connection.execute(
                    "SELECT record_json FROM findings WHERE finding_id=?", (finding.finding_id,)
                ).fetchone()[0]
            )
            count = connection.execute("SELECT COUNT(*) FROM evidence").fetchone()[0]
        return record, count
    finally:
        db.close()


@pytest.mark.parametrize(
    "group,command",
    [
        ("finding", "list"),
        ("finding", "show"),
        ("finding", "verify"),
        ("evidence", "list"),
        ("evidence", "show"),
    ],
)
def test_review_help_requires_no_internal_ids(group, command):
    result = CliRunner().invoke(app, [group, command, "--help"])
    assert result.exit_code == 0
    assert "--finding-id" not in result.output
    assert "--evidence-id" not in result.output
    assert "--run-id" not in result.output
    assert "FINDING_ID" not in result.output
    assert "EVIDENCE_ID" not in result.output


def test_list_show_and_evidence_use_readable_choices(review_database):
    path, _, finding, evidence = review_database
    for command in [("finding", "list"), ("finding", "show"), ("evidence", "list"), ("evidence", "show")]:
        result = _invoke(path, command)
        assert result.exit_code == 0, result.output
        assert "app.example.test" in result.output
        assert finding.finding_id not in result.output
        assert finding.run_id not in result.output
        assert evidence.evidence_id not in result.output


def test_verify_resolves_selected_finding_and_evidence(review_database, monkeypatch):
    import prometheus.finding_review_cli as review

    monkeypatch.setattr(review, "_is_interactive", lambda: True)
    path, _, finding, evidence = review_database
    result = _invoke(path, ("finding", "verify"), input="researcher\nReproduced with owned accounts.\ny\n")
    assert result.exit_code == 0, result.output
    record, count = _stored(path, finding)
    assert record["status"] == "verified"
    assert record["operator_confirmation"]["operator_identity_label"] == "researcher"
    assert evidence.evidence_id in record["test_history"][-1]["evidence_ids"]
    assert count == 2
    assert finding.finding_id not in result.output
    assert evidence.evidence_id not in result.output


@pytest.mark.parametrize("answer", ["n\n", ""])
def test_cancel_or_eof_cannot_verify_or_add_evidence(review_database, monkeypatch, answer):
    import prometheus.finding_review_cli as review

    monkeypatch.setattr(review, "_is_interactive", lambda: True)
    path, _, finding, _ = review_database
    result = _invoke(
        path,
        ("finding", "verify"),
        input=answer,
        extra=("--operator", "researcher", "--rationale", "Reviewed owned fixture."),
    )
    assert result.exit_code != 0
    record, count = _stored(path, finding)
    assert record["status"] == "test_attempted"
    assert count == 1


def test_noninteractive_verification_is_blocked(review_database):
    path, _, finding, _ = review_database
    result = _invoke(
        path,
        ("finding", "verify"),
        input="y\n",
        extra=("--operator", "researcher", "--rationale", "Reviewed owned fixture."),
    )
    assert result.exit_code != 0
    assert "interactive terminal" in result.output
    assert _stored(path, finding)[0]["status"] == "test_attempted"


def test_latest_empty_assessment_does_not_fall_back_to_older_finding(review_database):
    path, snapshot, finding, _ = review_database
    db = Database(path)
    db.create_run(snapshot)
    db.close()
    result = _invoke(path, ("finding", "verify"))
    assert result.exit_code == 2
    assert "No findings" in result.output
    assert _stored(path, finding)[0]["status"] == "test_attempted"
    older = _invoke(path, ("finding", "list"), extra=("--assessment", "2"))
    assert older.exit_code == 0
    assert finding.title in older.output


def test_unrelated_evidence_cannot_be_selected_for_verification(review_database, monkeypatch):
    import prometheus.finding_review_cli as review

    monkeypatch.setattr(review, "_is_interactive", lambda: True)
    path, _, finding, evidence = review_database
    db = Database(path)
    unrelated = evidence.model_copy(update={"evidence_id": "unrelated", "source_reference": "Unrelated test"})
    EvidenceLedger(db).add(unrelated)
    db.close()
    result = _invoke(path, ("finding", "verify"), extra=("--evidence", "2"))
    assert result.exit_code == 2
    assert "evidence number" in result.output.lower()
    assert _stored(path, finding)[0]["status"] == "test_attempted"


def test_candidate_cannot_be_verified(review_database, monkeypatch):
    import prometheus.finding_review_cli as review

    monkeypatch.setattr(review, "_is_interactive", lambda: True)
    path, _, finding, _ = review_database
    db = Database(path)
    candidate = finding.model_copy(update={"status": "candidate", "test_history": ()})
    with db.transaction() as connection:
        connection.execute(
            "UPDATE findings SET status=?, record_json=? WHERE finding_id=?",
            ("candidate", candidate.model_dump_json(), finding.finding_id),
        )
    db.close()
    result = _invoke(path, ("finding", "verify"))
    assert result.exit_code == 2
    assert "recorded test attempt" in result.output
    assert _stored(path, finding)[1] == 1


def test_missing_database_does_not_create_one(tmp_path):
    path = tmp_path / "missing.sqlite3"
    result = _invoke(path, ("finding", "verify"))
    assert result.exit_code == 2
    assert "No saved assessment" in result.output
    assert not path.exists()


def test_multiple_findings_require_a_numbered_choice(review_database, monkeypatch):
    import prometheus.finding_review_cli as review

    monkeypatch.setattr(review, "_is_interactive", lambda: True)
    path, _, first, _ = review_database
    db = Database(path)
    second = first.model_copy(update={"finding_id": "second-finding", "title": "Second owned fixture"})
    FindingLedger(db).add(second)
    db.close()
    result = _invoke(path, ("finding", "verify"), input="2\nresearcher\nOwned reproduction.\ny\n")
    assert result.exit_code == 0, result.output
    assert "Choose finding number" in result.output
    assert _stored(path, first)[0]["status"] == "test_attempted"
    assert _stored(path, second)[0]["status"] == "verified"


def test_cross_run_evidence_fails_before_verification_write(review_database, monkeypatch):
    import prometheus.finding_review_cli as review

    monkeypatch.setattr(review, "_is_interactive", lambda: True)
    path, snapshot, finding, evidence = review_database
    db = Database(path)
    other_run = db.create_run(snapshot)
    other = evidence.model_copy(update={"run_id": other_run, "evidence_id": "other-run-evidence"})
    EvidenceLedger(db).add(other)
    broken = finding.model_copy(
        update={
            "test_history": (finding.test_history[0].model_copy(update={"evidence_ids": (other.evidence_id,)}),),
            "evidence_ids": finding.evidence_ids + (other.evidence_id,),
        }
    )
    with db.transaction() as connection:
        connection.execute(
            "UPDATE findings SET record_json=? WHERE finding_id=?", (broken.model_dump_json(), finding.finding_id)
        )
    db.close()
    result = _invoke(path, ("finding", "verify"), extra=("--assessment", "2"))
    assert result.exit_code == 2
    assert "No linked test-attempt evidence" in result.output
    record, count = _stored(path, finding)
    assert record["status"] == "test_attempted"
    assert count == 2


def test_failed_verification_rolls_back_note_and_finding(review_database, monkeypatch):
    import prometheus.finding_review_cli as review
    from prometheus.findings import FindingLedgerError

    monkeypatch.setattr(review, "_is_interactive", lambda: True)

    def fail(*args, **kwargs):
        raise FindingLedgerError("Synthetic transition failure")

    monkeypatch.setattr(FindingLedger, "transition", fail)
    path, _, finding, _ = review_database
    before = _stored(path, finding)
    result = _invoke(path, ("finding", "verify"), input="researcher\nOwned reproduction.\ny\n")
    assert result.exit_code == 2
    assert _stored(path, finding) == before


def test_evidence_excerpt_redacts_secrets_and_ignores_markup(review_database):
    path, _, _, evidence = review_database
    db = Database(path)
    changed = evidence.model_copy(update={"excerpt": "[bold]password=dummy-password[/bold]"})
    with db.transaction() as connection:
        connection.execute(
            "UPDATE evidence SET record_json=? WHERE evidence_id=?", (changed.model_dump_json(), evidence.evidence_id)
        )
    db.close()
    result = _invoke(path, ("evidence", "show"))
    assert result.exit_code == 0
    assert "dummy-password" not in result.output
    assert "[REDACTED]" in result.output
    assert "[bold]" in result.output


def test_invalid_operator_label_rolls_back_all_verification_writes(review_database, monkeypatch):
    import prometheus.finding_review_cli as review

    monkeypatch.setattr(review, "_is_interactive", lambda: True)
    path, _, finding, _ = review_database
    before = _stored(path, finding)
    result = _invoke(
        path,
        ("finding", "verify"),
        input="y\n",
        extra=(
            "--operator",
            "x" * 121,
            "--rationale",
            "Owned reproduction.",
        ),
    )
    assert result.exit_code == 2
    assert _stored(path, finding) == before


@pytest.mark.parametrize(
    "command",
    [("finding", "list"), ("finding", "show"), ("evidence", "list"), ("evidence", "show"), ("finding", "verify")],
)
def test_installed_public_entry_point_with_temporary_database(review_database, command):
    import shutil
    import subprocess
    import sys

    path, _, finding, _ = review_database
    executable = shutil.which("prometheus")
    launcher = [executable] if executable else [sys.executable, "-m", "prometheus"]
    result = subprocess.run(
        [*launcher, *command, "--database", str(path)], input="", capture_output=True, text=True, timeout=30
    )
    output = result.stdout + result.stderr
    assert "NameError" not in output
    if command[-1] == "verify":
        assert result.returncode != 0
        assert "interactive terminal" in output
        record, count = _stored(path, finding)
        assert record["status"] == "test_attempted" and count == 1
    else:
        assert result.returncode == 0, output
        assert "app.example.test" in output
    assert finding.finding_id not in output
