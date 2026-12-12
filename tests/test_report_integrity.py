# SPDX-License-Identifier: AGPL-3.0-only
"""Local report integrity; synthetic attestations are not independent review."""

import json
import os
import sqlite3
import subprocess
import sys

import pytest

from prometheus.reports import ReportError, ReportService
from tests.test_reports import _complete_inputs, _report_fixture


@pytest.fixture
def ready_report(tmp_path):
    database, run, finding, *_ = _report_fixture(tmp_path)
    service = ReportService(database, report_root=tmp_path / "reports")
    draft = service.create_draft(finding.finding_id, inputs=_complete_inputs())
    service.signoff(
        draft.document.report_id,
        operator_identity_label="synthetic-operator",
        rationale="Controlled fixture only.",
        duplicate_review_note="Synthetic duplicate review.",
        scope_confirmed=True,
        reproducibility_confirmed=True,
        duplicate_reviewed=True,
        redaction_reviewed=True,
    )
    yield database, service, draft
    database.close()


@pytest.mark.parametrize(
    "mutation",
    [
        {"report_id": "foreign-report"},
        {"scope_confirmed": False},
        {"reproducibility_confirmed": False},
        {"duplicate_reviewed": False},
        {"redaction_reviewed": False},
        {"scope_confirmed": "true"},
    ],
)
@pytest.mark.parametrize("recover", [False, True])
def test_persisted_signoff_cannot_lose_its_exact_confirmations(ready_report, mutation, recover):
    db, service, draft = ready_report
    with db.transaction() as con:
        row = con.execute("SELECT signoff_json FROM reports WHERE report_id=?", (draft.document.report_id,)).fetchone()
        value = {**json.loads(row[0]), **mutation}
        con.execute(
            "UPDATE reports SET signoff_json=? WHERE report_id=?", (json.dumps(value), draft.document.report_id)
        )
    assert not service.check(draft.document.report_id).signed_off
    with pytest.raises(ReportError):
        service.export(draft.document.report_id, recover=recover)
    assert not (draft.markdown_path.parent / "report.md").exists()


@pytest.mark.parametrize("filename", ["report.md", "report.json"])
def test_export_collision_preserves_other_writer_file(ready_report, monkeypatch, filename):
    db, service, draft = ready_report
    original = service._write_new_file

    def concurrent_file(path, text):
        if path.name == filename:
            path.write_text("OTHER WRITER - MUST SURVIVE", encoding="utf-8")
        original(path, text)

    monkeypatch.setattr(service, "_write_new_file", concurrent_file)
    with pytest.raises(FileExistsError):
        service.export(draft.document.report_id)
    foreign = draft.markdown_path.parent / filename
    assert foreign.read_text(encoding="utf-8") == "OTHER WRITER - MUST SURVIVE"
    assert db._connection.execute("SELECT status FROM reports").fetchone()[0] == "ready"


def test_export_database_failure_rolls_back_its_own_files(ready_report):
    db, service, draft = ready_report
    with db.transaction() as con:
        con.execute(
            "CREATE TRIGGER reject_export BEFORE UPDATE ON reports WHEN NEW.status='exported' "
            "BEGIN SELECT RAISE(ABORT,'controlled database failure'); END"
        )
    with pytest.raises(sqlite3.IntegrityError):
        service.export(draft.document.report_id)
    assert not (draft.markdown_path.parent / "report.md").exists()
    assert not (draft.markdown_path.parent / "report.json").exists()
    assert service.check(draft.document.report_id).signed_off


def test_report_rejects_foreign_identity_inside_evidence_json(ready_report):
    db, service, draft = ready_report
    with db.transaction() as con:
        row = con.execute("SELECT evidence_id,record_json FROM evidence LIMIT 1").fetchone()
        record = json.loads(row["record_json"])
        record["run_id"] = "foreign-run"
        con.execute("UPDATE evidence SET record_json=? WHERE evidence_id=?", (json.dumps(record), row["evidence_id"]))
    with pytest.raises(ReportError):
        service.check(draft.document.report_id)
    with pytest.raises(ReportError):
        service.export(draft.document.report_id)


def test_report_json_identity_is_bound_even_when_content_hash_is_unchanged(ready_report):
    db, service, draft = ready_report
    with db.transaction() as con:
        row = con.execute("SELECT report_json FROM reports").fetchone()
        payload = json.loads(row[0])
        payload["report_id"] = "foreign-report"
        con.execute("UPDATE reports SET report_json=?", (json.dumps(payload),))
    with pytest.raises(ReportError):
        service.check(draft.document.report_id)
    with pytest.raises(ReportError):
        service.export(draft.document.report_id)


def test_export_keeps_its_source_snapshot_locked(ready_report, monkeypatch):
    db, service, draft = ready_report
    check = service.check
    protected = []

    def check_with_other_writer(report_id):
        result = check(report_id)
        with sqlite3.connect(db.path, timeout=0) as other:
            try:
                record = json.loads(other.execute("SELECT record_json FROM findings LIMIT 1").fetchone()[0])
                record["title"] = "concurrent edit"
                other.execute("UPDATE findings SET record_json=?", (json.dumps(record),))
                protected.append(False)
            except sqlite3.OperationalError as exc:
                assert "locked" in str(exc).lower()
                protected.append(True)
        return result

    monkeypatch.setattr(service, "check", check_with_other_writer)
    service.export(draft.document.report_id)
    assert protected == [True]


def test_cancelled_export_removes_only_its_partial_output(ready_report, monkeypatch):
    db, service, draft = ready_report
    write = service._write_new_file

    def interrupted(path, text):
        if path.name == "report.json":
            raise KeyboardInterrupt("controlled cancellation")
        write(path, text)

    monkeypatch.setattr(service, "_write_new_file", interrupted)
    with pytest.raises(KeyboardInterrupt):
        service.export(draft.document.report_id)
    assert not (draft.markdown_path.parent / "report.md").exists()
    assert not (draft.markdown_path.parent / "report.json").exists()
    assert service.check(draft.document.report_id).signed_off


@pytest.mark.parametrize("failure_phase", ["write", "close"])
def test_partial_file_write_is_removed_by_its_creator(tmp_path, monkeypatch, failure_phase):
    from pathlib import Path

    target = tmp_path / "partial.json"
    original = Path.open

    class FailedWrite:
        def __init__(self, handle):
            self.handle = handle

        def __enter__(self):
            return self

        def __exit__(self, *args):
            result = self.handle.__exit__(*args)
            if failure_phase == "close":
                raise OSError("controlled partial write")
            return result

        def close(self):
            self.handle.close()

        def write(self, text):
            self.handle.write(text[:8])
            if failure_phase == "write":
                raise OSError("controlled partial write")

    def open_file(path, *args, **kwargs):
        handle = original(path, *args, **kwargs)
        return FailedWrite(handle) if path == target else handle

    monkeypatch.setattr(Path, "open", open_file)
    with pytest.raises(OSError, match="controlled partial write"):
        ReportService._write_new_file(target, "synthetic report content")
    assert not target.exists()


def test_public_cli_draft_review_export_and_restart_with_simulated_operator(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from prometheus import cli
    from prometheus.cli import app

    database, run, finding, *_ = _report_fixture(tmp_path)
    path = database.path
    before = database._connection.execute("SELECT COUNT(*) FROM requests").fetchone()[0]
    runner = CliRunner()
    inputs = _complete_inputs()
    command = [
        "report",
        "draft",
        "--finding-id",
        finding.finding_id,
        "--database",
        path,
        "--report-root",
        str(tmp_path / "reports"),
        "--threat-model",
        inputs.threat_model,
        "--severity",
        "low",
        "--severity-rationale",
        inputs.severity_rationale,
    ]
    for option, values in [
        ("precondition", inputs.preconditions),
        ("role", inputs.roles),
        ("test-account-label", inputs.test_account_labels),
        ("expected-outcome", inputs.expected_outcomes),
        ("remediation", inputs.remediation),
        ("limitation", inputs.limitations),
    ]:
        for value in values:
            command.extend(["--" + option, value])
    try:
        result = runner.invoke(app, command)
        assert result.exit_code == 0, result.output
        report = database._connection.execute("SELECT report_id FROM reports").fetchone()[0]
        common = ["--report-id", report, "--database", path]
        assert runner.invoke(app, ["report", "export", *common]).exit_code == 2
        prompts = []

        # Explicit test-only simulated UI. Production interactive confirmations
        # stay mandatory and their non-TTY rejection has separate regression coverage.
        def confirm(prompt):
            prompts.append(prompt)
            return True

        monkeypatch.setattr(cli, "_confirm_report_signoff", confirm)
        signed = runner.invoke(
            app,
            [
                "report",
                "signoff",
                *common,
                "--operator",
                "synthetic-test-operator",
                "--rationale",
                "Simulated operator acceptance, not independent human review.",
                "--duplicate-review",
                "Synthetic fixture only.",
            ],
        )
        assert signed.exit_code == 0, signed.output
        assert len(prompts) == 4
        exported = runner.invoke(app, ["report", "export", *common])
        assert exported.exit_code == 0, exported.output
        assert "nothing was submitted" in exported.output
        checked = runner.invoke(app, ["report", "check", *common])
        assert checked.exit_code == 0 and json.loads(checked.output)["signed_off"]
        assert runner.invoke(app, ["report", "export", *common]).exit_code == 2
        assert database._connection.execute("SELECT COUNT(*) FROM requests").fetchone()[0] == before
    finally:
        database.close()


def _saved_export_before_commit(ready_report, keep):
    """Model a lost commit using actual saved service output, not invented bytes."""
    database, service, draft = ready_report
    result = service.export(draft.document.report_id)
    outputs = {path.name: path.read_bytes() for path in (result.markdown_path, result.json_path)}
    with database.transaction() as connection:
        connection.execute(
            "UPDATE reports SET status='ready', exported_at=NULL WHERE report_id=?", (draft.document.report_id,)
        )
    for filename in outputs:
        if filename not in keep:
            (draft.markdown_path.parent / filename).unlink()
    return database, service, draft, outputs


@pytest.mark.parametrize("keep", [("report.md",), ("report.json",), ("report.md", "report.json")])
def test_recovery_reuses_exact_output_and_creates_only_missing_files(ready_report, monkeypatch, keep):
    database, service, draft, outputs = _saved_export_before_commit(ready_report, keep)
    before = database._connection.execute("SELECT signoff_json FROM reports").fetchone()[0]
    created = []
    write = service._write_new_file

    def write_missing(path, text):
        created.append(path.name)
        write(path, text)

    monkeypatch.setattr(service, "_write_new_file", write_missing)
    result = service.export(draft.document.report_id, recover=True)
    assert set(created) == set(outputs) - set(keep)
    assert result.markdown_path.read_bytes() == outputs["report.md"]
    assert result.json_path.read_bytes() == outputs["report.json"]
    row = database._connection.execute("SELECT status,signoff_json FROM reports").fetchone()
    assert row["status"] == "exported" and row["signoff_json"] == before


@pytest.mark.parametrize("filename", ["report.md", "report.json"])
@pytest.mark.parametrize("conflict", ["modified", "partial", "appended", "directory", "symlink"])
def test_recovery_preserves_conflicting_and_nonregular_output(ready_report, tmp_path, filename, conflict):
    database, service, draft, outputs = _saved_export_before_commit(ready_report, (filename,))
    path = draft.markdown_path.parent / filename
    outside = tmp_path / "unrelated.txt"
    outside.write_bytes(b"unrelated fixture; never replace or import")
    if conflict in {"directory", "symlink"}:
        path.unlink()
        if conflict == "directory":
            path.mkdir()
        else:
            path.symlink_to(outside)
    elif conflict == "partial":
        path.write_bytes(outputs[filename][:10])
    elif conflict == "appended":
        path.write_bytes(outputs[filename] + b"\nEXTRA")
    else:
        path.write_bytes(b"different content")
    before = None if path.is_dir() else path.read_bytes()
    with pytest.raises(ReportError, match="preserved"):
        service.export(draft.document.report_id, recover=True)
    if conflict == "directory":
        assert path.is_dir()
    else:
        assert path.read_bytes() == before
    assert path.is_symlink() == (conflict == "symlink")
    assert outside.read_bytes() == b"unrelated fixture; never replace or import"
    other = "report.json" if filename == "report.md" else "report.md"
    assert not (path.parent / other).exists()
    assert database._connection.execute("SELECT status FROM reports").fetchone()[0] == "ready"


def test_default_export_does_not_silently_recover_saved_output(ready_report):
    database, service, draft, outputs = _saved_export_before_commit(ready_report, ("report.md", "report.json"))
    with pytest.raises(ReportError, match="--recover"):
        service.export(draft.document.report_id)
    for filename, content in outputs.items():
        assert (draft.markdown_path.parent / filename).read_bytes() == content
    assert database._connection.execute("SELECT status FROM reports").fetchone()[0] == "ready"


def test_recovery_rechecks_reused_output_before_commit(ready_report, monkeypatch):
    database, service, draft, outputs = _saved_export_before_commit(ready_report, ("report.md",))
    markdown = draft.markdown_path.parent / "report.md"
    write = service._write_new_file

    def changed_during_recovery(path, text):
        write(path, text)
        markdown.write_bytes(b"changed by another writer")

    monkeypatch.setattr(service, "_write_new_file", changed_during_recovery)
    with pytest.raises(ReportError, match="preserved"):
        service.export(draft.document.report_id, recover=True)
    assert markdown.read_bytes() == b"changed by another writer"
    assert not (markdown.parent / "report.json").exists()
    assert database._connection.execute("SELECT status FROM reports").fetchone()[0] == "ready"


def test_recovery_is_idempotent_for_already_committed_exact_output(ready_report, monkeypatch):
    database, service, draft = ready_report
    exported = service.export(draft.document.report_id)
    before = tuple(database._connection.execute("SELECT * FROM reports").fetchone())

    def never_write(*args):
        pytest.fail("committed recovery must not write any output")

    monkeypatch.setattr(service, "_write_new_file", never_write)
    result = service.export(draft.document.report_id, recover=True)
    assert result == exported
    assert tuple(database._connection.execute("SELECT * FROM reports").fetchone()) == before


def test_recovery_of_committed_but_missing_output_requires_review(ready_report):
    database, service, draft = ready_report
    exported = service.export(draft.document.report_id)
    exported.json_path.unlink()
    before = exported.markdown_path.read_bytes()
    with pytest.raises(ReportError, match="missing"):
        service.export(draft.document.report_id, recover=True)
    assert not exported.json_path.exists()
    assert exported.markdown_path.read_bytes() == before
    assert database._connection.execute("SELECT status FROM reports").fetchone()[0] == "exported"


def test_recovery_requires_saved_export_output(ready_report):
    database, service, draft = ready_report
    with pytest.raises(ReportError, match="no saved export"):
        service.export(draft.document.report_id, recover=True)
    assert not (draft.markdown_path.parent / "report.md").exists()
    assert not (draft.markdown_path.parent / "report.json").exists()
    assert database._connection.execute("SELECT status FROM reports").fetchone()[0] == "ready"


def test_recovery_rejects_file_substitution_before_read(tmp_path, monkeypatch):
    path = tmp_path / "report.json"
    other = tmp_path / "unrelated.json"
    path.write_bytes(b"expected output")
    other.write_bytes(b"unrelated content")
    open_file = os.open

    def substitute(name, flags):
        return open_file(other if str(name) == str(path) else name, flags)

    monkeypatch.setattr(os, "open", substitute)
    with pytest.raises(ReportError, match="preserved"):
        ReportService._existing_export_matches(path, "expected output")
    assert path.read_bytes() == b"expected output"
    assert other.read_bytes() == b"unrelated content"


def test_recovery_rollback_preserves_reused_files(ready_report):
    database, service, draft, outputs = _saved_export_before_commit(ready_report, ("report.md",))
    with database.transaction() as connection:
        connection.execute(
            "CREATE TRIGGER reject_recovery BEFORE UPDATE ON reports WHEN NEW.status='exported' "
            "BEGIN SELECT RAISE(ABORT,'controlled recovery failure'); END"
        )
    with pytest.raises(sqlite3.IntegrityError):
        service.export(draft.document.report_id, recover=True)
    assert (draft.markdown_path.parent / "report.md").read_bytes() == outputs["report.md"]
    assert not (draft.markdown_path.parent / "report.json").exists()
    assert database._connection.execute("SELECT status FROM reports").fetchone()[0] == "ready"


def test_recovery_does_not_accept_unsigned_report(tmp_path):
    database, run, finding, *_ = _report_fixture(tmp_path)
    try:
        service = ReportService(database, report_root=tmp_path / "reports")
        draft = service.create_draft(finding.finding_id, inputs=_complete_inputs())
        with pytest.raises(ReportError, match="not signed off"):
            service.export(draft.document.report_id, recover=True)
        assert not (draft.markdown_path.parent / "report.md").exists()
    finally:
        database.close()


def test_recovery_does_not_reuse_stale_signed_output(ready_report):
    database, service, draft, outputs = _saved_export_before_commit(ready_report, ("report.md", "report.json"))
    with database.transaction() as connection:
        value = json.loads(connection.execute("SELECT record_json FROM findings").fetchone()[0])
        value["title"] = "Changed after the original sign-off"
        connection.execute("UPDATE findings SET record_json=?", (json.dumps(value),))
    with pytest.raises(ReportError, match="stale"):
        service.export(draft.document.report_id, recover=True)
    for filename, content in outputs.items():
        assert (draft.markdown_path.parent / filename).read_bytes() == content


@pytest.mark.parametrize("boundary", ["report.md", "report.json"])
def test_recovery_after_child_exit_before_database_commit(ready_report, boundary):
    """Local-only crash harness, authored for the operator's subsequent Kali run."""
    database, service, draft = ready_report
    before = database._connection.execute("SELECT COUNT(*) FROM requests").fetchone()[0]
    child = """
import os
import sys
from prometheus.database import Database
from prometheus.reports import ReportService
database = Database(sys.argv[1])
service = ReportService(database)
write = service._write_new_file
def interrupted(path, text):
    write(path, text)
    if path.name == sys.argv[3]:
        os._exit(73)
service._write_new_file = interrupted
service.export(sys.argv[2])
"""
    result = subprocess.run(
        [sys.executable, "-c", child, str(database.path), draft.document.report_id, boundary],
        shell=False,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 73, result.stderr
    assert database._connection.execute("SELECT status FROM reports").fetchone()[0] == "ready"
    exported = ReportService(database).export(draft.document.report_id, recover=True)
    assert exported.markdown_path.is_file() and exported.json_path.is_file()
    assert database._connection.execute("SELECT status FROM reports").fetchone()[0] == "exported"
    assert database._connection.execute("SELECT COUNT(*) FROM requests").fetchone()[0] == before


def test_public_cli_can_explicitly_recover_saved_output(ready_report):
    from typer.testing import CliRunner

    from prometheus.cli import app

    database, service, draft, outputs = _saved_export_before_commit(ready_report, ("report.md",))
    result = CliRunner().invoke(
        app,
        ["report", "export", "--report-id", draft.document.report_id, "--database", str(database.path), "--recover"],
    )
    assert result.exit_code == 0, result.output
    assert "Recovered local report export" in result.output
    assert (draft.markdown_path.parent / "report.md").read_bytes() == outputs["report.md"]
    assert (draft.markdown_path.parent / "report.json").read_bytes() == outputs["report.json"]
