# SPDX-License-Identifier: AGPL-3.0-only
"""Tier 2 review is a warning/consent boundary, never execution authority."""

import io
import json
from pathlib import Path
from urllib.parse import quote

import pytest
from rich.console import Console
from typer.testing import CliRunner

from prometheus.config import load_app_config
from prometheus.payload_synthesis import PayloadProposal, PayloadSynthesizer
from prometheus.validators import (
    BoundedReadOnlyValidator,
    CustomOperatorProbeValidator,
    ValidatorPolicyError,
    check_custom_probe_safety,
)
from prometheus.workflow import ApprovalError, ApprovalWorkflow, WorkflowError
from prometheus.workflow_models import ActionPreview
from tests.test_payload_synthesis import _setup_tier2


def _preview(method="POST", body='{"role": "viewer"}', content_type="application/json"):
    return ActionPreview(
        run_id="synthetic-run",
        finding_id="synthetic-finding",
        scope_hash="a" * 64,
        validator_id="custom_operator_probe_v1",
        method=method,
        normalized_url="https://app.example.test/api/fixture",
        headers=(("accept", "application/json"),),
        body_text=body,
        body_content_type=content_type if body is not None else None,
        purpose="Review a synthetic owned-fixture request; no network.",
        expected_impact="A possible state change requires exact operator review.",
        risk="Synthetic consent fixture only.",
        evidence_plan=("Retain the observed response.",),
        stop_conditions=CustomOperatorProbeValidator.spec.stop_conditions,
    )


def test_custom_validator_has_state_changing_semantics():
    assert not issubclass(CustomOperatorProbeValidator, BoundedReadOnlyValidator)
    spec = CustomOperatorProbeValidator.spec
    assert "state" in spec.possible_side_effects.lower()
    assert "unexpected application state change" in spec.stop_conditions
    assert "unexpected privilege, ownership or identity change" in spec.stop_conditions
    assert spec.maximum_requests == 1
    assert spec.methods == ("GET", "HEAD", "POST", "PUT", "PATCH")


@pytest.mark.parametrize("method,body", [("POST", "{}"), ("PUT", None), ("PATCH", "{}")])
def test_each_mutating_method_has_a_prominent_warning(method, body):
    from prometheus.action_preview_display import custom_probe_warnings

    text = "\n".join(custom_probe_warnings(_preview(method, body)))
    assert "WARNING" in text and method in text
    assert "state" in text.lower()


@pytest.mark.parametrize("field", ["role", "permissions", "is_admin", "owner", "email", "password", "user_id"])
def test_each_security_or_identity_field_has_a_stronger_warning(field):
    from prometheus.action_preview_display import custom_probe_warnings

    text = "\n".join(custom_probe_warnings(_preview(body=json.dumps({field: "synthetic-value"}))))
    assert "HIGH RISK" in text
    expected = {"is_admin": "admin", "user_id": "another identity"}.get(field, field.rstrip("s"))
    assert expected in text.lower()


@pytest.mark.parametrize(
    "body,content_type,expected",
    [
        ('{"nested": [{"isAdmin": false}]}', "application/json", "admin"),
        ("%72ole=viewer", "application/x-www-form-urlencoded", "role"),
        ("owner_id = 17", "text/plain", "owner"),
    ],
)
def test_field_warnings_cover_nested_json_form_and_text(body, content_type, expected):
    from prometheus.action_preview_display import custom_probe_warnings

    text = "\n".join(custom_probe_warnings(_preview(body=body, content_type=content_type)))
    assert "HIGH RISK" in text and expected in text.lower()


def test_display_preserves_exact_nonsensitive_request_and_hash():
    from prometheus.action_preview_display import preview_display_payload

    body = '{\n  "role" : "viewer"\n}\n'
    preview = _preview("PATCH", body)
    before = preview.model_dump_json(), preview.action_hash
    payload = preview_display_payload(preview)
    assert payload["method"] == "PATCH"
    assert payload["normalized_url"] == preview.normalized_url
    assert payload["headers"] == [["accept", "application/json"]]
    # The existing contract canonicalizes outer whitespace before hashing.
    # Display must preserve the immutable request rather than reformat it.
    assert payload["body_text"] == preview.body_text
    assert (preview.model_dump_json(), preview.action_hash) == before


def test_display_redacts_sensitive_values_without_mutating_request():
    from prometheus.action_preview_display import preview_display_payload

    preview = _preview(body='{"password": "synthetic-body-secret"}')
    # Defense in depth for a malformed historical/view object. Such headers
    # remain forbidden by normal construction and can never gain authority here.
    preview = preview.model_copy(update={"headers": (("Authorization", "Bearer synthetic-header-secret"),)})
    before = preview.model_dump_json(), preview.action_hash
    text = json.dumps(preview_display_payload(preview))
    assert "synthetic-header-secret" not in text and "synthetic-body-secret" not in text
    assert "REDACTED" in text
    assert (preview.model_dump_json(), preview.action_hash) == before


@pytest.mark.parametrize("name", ["legacy", "pre19"])
def test_review_does_not_change_historical_action_hashes(name):
    from prometheus.action_preview_display import custom_probe_warnings, preview_display_payload

    row = json.loads(Path("tests/fixtures/action_preview_golden.json").read_text(encoding="utf-8"))[name]
    preview = ActionPreview.from_record_json(row["preview_json"])
    before = preview.model_dump_json()
    preview_display_payload(preview)
    custom_probe_warnings(preview)
    assert preview.action_hash == row["action_hash"]
    assert preview.model_dump_json() == before


DENIED = [
    "DROP TABLE fixture",
    "DROP DATABASE fixture",
    "DROP SCHEMA fixture",
    "DROP INDEX fixture",
    "DROP VIEW fixture",
    "TRUNCATE TABLE fixture",
    "DELETE FROM fixture",
    "ALTER TABLE fixture",
    "SHUTDOWN",
    "INTO OUTFILE",
    "INTO DUMPFILE",
    "LOAD_FILE",
    "XP_CMDSHELL",
    "SP_CONFIGURE",
    "rm -rf fixture",
    "mkfs",
    "dd if=fixture",
    ":() {",
    "chmod -R 777 fixture",
    "shutdown -h",
    "reboot",
    "del /f",
    "format c:",
    "x" * 1025,
]


@pytest.mark.parametrize("payload", DENIED, ids=[f"backstop-{index}" for index in range(len(DENIED))])
@pytest.mark.parametrize("surface", ["url", "body", "header"])
def test_existing_denylist_still_rejects_every_reviewed_pattern(payload, surface):
    arguments = {"target_url": "https://app.example.test/", "method": "POST"}
    if surface == "url":
        arguments["target_url"] += "?q=" + quote(quote(payload, safe=""), safe="")
    elif surface == "body":
        arguments["body_text"] = payload
    else:
        arguments["headers"] = (("accept", payload),)
    with pytest.raises(ValidatorPolicyError):
        check_custom_probe_safety(**arguments)


def _propose(database, snapshot, run, path):
    proposal = PayloadProposal(
        method="POST",
        target_url="https://app.example.test/" + path,
        body_text='{"role": "viewer"}',
        body_content_type="application/json",
        vulnerability_type="IDOR_BOLA",
        purpose="Synthetic operator review fixture.",
        expected_impact="May change a synthetic test record.",
        risk="Requires explicit consent.",
        expected_signal="Capture the observed response for human review.",
    )
    return PayloadSynthesizer(None, load_app_config()).propose_to_workflow(database, snapshot, run, proposal)


def test_each_custom_action_requires_its_own_approval_and_honors_stop(tmp_path, monkeypatch):
    database, snapshot, run = _setup_tier2(tmp_path, individual_action_approval=False)

    def forbidden(*args, **kwargs):
        pytest.fail("Unapproved or stopped custom action reached target transport")

    monkeypatch.setattr("prometheus.workflow.ScopeAwareClient", forbidden)
    try:
        first = _propose(database, snapshot, run, "first")
        second = _propose(database, snapshot, run, "second")
        workflow = ApprovalWorkflow(database, validator=CustomOperatorProbeValidator())
        with pytest.raises(ApprovalError):
            workflow.execute(first.action_id, snapshot=snapshot)
        approval = workflow.approve(first.action_id, operator_identity_label="synthetic-operator", rationale="Fixture.")
        with pytest.raises(ApprovalError):
            workflow.execute(second.action_id, approval, snapshot=snapshot)
        workflow.stop_run(
            run, operator_identity_label="synthetic-operator", reason="Unexpected application state change."
        )
        with pytest.raises(WorkflowError):
            workflow.execute(first.action_id, approval, snapshot=snapshot)
        assert database._connection.execute("SELECT COUNT(*) FROM requests").fetchone()[0] == 0
    finally:
        database.close()


def test_public_approval_cli_shows_risk_before_asking_for_consent(tmp_path, monkeypatch):
    from prometheus import cli

    database, snapshot, run = _setup_tier2(tmp_path, individual_action_approval=False)
    stream = io.StringIO()
    console = Console(file=stream, record=True, width=160, force_terminal=False)
    monkeypatch.setattr(cli, "console", console)
    prompted = []

    def decline(prompt):
        text = console.export_text(clear=False)
        assert "HIGH RISK" in text and "POST" in text and "role" in text
        assert "https://app.example.test/first" in text
        prompted.append(prompt)
        return False

    monkeypatch.setattr(cli, "_confirm_active_action", decline)
    try:
        preview = _propose(database, snapshot, run, "first")
        result = CliRunner().invoke(
            cli.app,
            [
                "action",
                "approve",
                "--action-id",
                preview.action_id,
                "--operator",
                "synthetic-operator",
                "--rationale",
                "Synthetic review only.",
                "--database",
                str(database.path),
            ],
        )
        assert result.exit_code == 0, result.exception
        assert len(prompted) == 1
        assert database._connection.execute("SELECT COUNT(*) FROM approvals").fetchone()[0] == 0
        assert database._connection.execute("SELECT COUNT(*) FROM requests").fetchone()[0] == 0
    finally:
        database.close()
