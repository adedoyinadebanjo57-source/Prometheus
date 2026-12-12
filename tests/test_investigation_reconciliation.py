# SPDX-License-Identifier: AGPL-3.0-only
"""Saved workflow records, not reconciler-generated results, drive feedback."""

import json
from contextlib import contextmanager
from types import SimpleNamespace

import httpx
import pytest
from typer.testing import CliRunner

from prometheus.investigation import investigation_view
from prometheus.investigation_flow.reconcile import bind_action, reconcile_results
from tests.test_investigation_integration import engagement, hypothesis, make_action  # noqa: F401 - pytest fixtures
from tests.test_workflow import _install_mock_client


def complete(hypothesis, monkeypatch, *, status=200, failure=None, linked=True):
    db, snapshot, run, store, endpoint, evidence, question = hypothesis
    flow, preview = make_action(hypothesis)
    if linked:
        bind_action(
            db, snapshot, run, question, preview.action_id, operator="reviewer", rationale="Review exact preview."
        )

    def handler(request):
        if failure:
            raise failure
        return httpx.Response(
            status,
            headers={"content-type": "text/html", "x-content-type-options": "nosniff"},
            content=b"<html>Owned response metadata.</html>",
        )

    _install_mock_client(monkeypatch, handler)
    result = flow.execute(preview.action_id, snapshot=snapshot)
    return preview, result


def current(hypothesis):
    db, snapshot, run, _, _, _, question = hypothesis
    return next(
        h for h in investigation_view(db, snapshot, run, include_manual=True).hypotheses if h.hypothesis_id == question
    )


@pytest.mark.parametrize("status,expected", [(200, "completed_observation"), (404, "inconclusive")])
def test_actual_record_reconciles_once_survives_restart_and_suppresses_repeat(
    hypothesis, monkeypatch, status, expected
):
    from prometheus.database import Database

    db, snapshot, run, store, endpoint, evidence, question = hypothesis
    preview, result = complete(hypothesis, monkeypatch, status=status)
    with db.transaction() as c:
        before = c.execute("SELECT record_json FROM findings WHERE finding_id=?", (preview.finding_id,)).fetchone()[0]
    first = reconcile_results(db, snapshot, run)
    assert first["new_reconciliations"] == 1
    assert first["outcomes"][0]["investigation_status"] == expected
    assert set(first["outcomes"][0]["evidence_ids"]) == set(result.evidence_ids)
    assert reconcile_results(db, snapshot, run)["new_reconciliations"] == 0
    h = current(hypothesis)
    assert h.investigation_status == expected and h.repeat_suppressed and not h.recommended
    with db.transaction() as c:
        assert (
            c.execute("SELECT record_json FROM findings WHERE finding_id=?", (preview.finding_id,)).fetchone()[0]
            == before
        )
        path = c.execute("PRAGMA database_list").fetchone()[2]
    with Database(path) as reopened:
        assert reconcile_results(reopened, snapshot, run)["new_reconciliations"] == 0
        assert any(h.prior_results for h in investigation_view(reopened, snapshot, run, include_manual=True).hypotheses)


def test_authoritative_negative_retains_earlier_observation_without_verifying(hypothesis, monkeypatch):
    from prometheus.findings import FindingLedger, FindingTestEvent

    db, snapshot, run, *_ = hypothesis
    preview, result = complete(hypothesis, monkeypatch)
    reconcile_results(db, snapshot, run)
    FindingLedger(db).transition(
        preview.finding_id,
        "not_reproduced",
        test_event=FindingTestEvent(
            status="not_reproduced",
            evidence_ids=result.evidence_ids,
            operator_identity_label="reviewer",
            note="Operator records that the reviewed candidate was not reproduced.",
        ),
    )
    assert reconcile_results(db, snapshot, run)["outcomes"][0]["investigation_status"] == "negative_observation"
    h = current(hypothesis)
    assert h.investigation_status == "negative_observation" and len(h.prior_results) == 2
    assert all(r["verified_finding_id"] is None for r in h.prior_results)


@pytest.mark.parametrize(
    "failure,expected", [(httpx.ReadTimeout("fixture"), "timeout"), (httpx.ConnectError("fixture"), "execution_failed")]
)
def test_failed_attempt_is_never_a_negative_result(hypothesis, monkeypatch, failure, expected):
    db, snapshot, run, *_ = hypothesis
    preview, result = complete(hypothesis, monkeypatch, failure=failure)
    assert result.status == "blocked"
    outcome = reconcile_results(db, snapshot, run)["outcomes"][0]
    assert outcome["investigation_status"] == expected
    assert current(hypothesis).repeat_suppressed


def test_posthoc_or_url_similarity_alone_cannot_attach_result(hypothesis, monkeypatch):
    db, snapshot, run, _, _, _, question = hypothesis
    preview, result = complete(hypothesis, monkeypatch, linked=False)
    assert reconcile_results(db, snapshot, run)["outcomes"] == []
    with pytest.raises(ValueError):
        bind_action(db, snapshot, run, question, preview.action_id, operator="owned", rationale="Too late.")
    assert not current(hypothesis).prior_results


def test_pending_and_interrupted_execution_are_not_successful(hypothesis):
    db, snapshot, run, _, _, _, question = hypothesis
    flow, preview = make_action(hypothesis)
    bind_action(db, snapshot, run, question, preview.action_id, operator="owned", rationale="Link before request.")
    with db.transaction() as c:
        c.execute("UPDATE workflow_actions SET status='executing' WHERE action_id=?", (preview.action_id,))
    result = reconcile_results(db, snapshot, run)
    assert result["pending_actions"] == 1 and not result["outcomes"]
    assert current(hypothesis).investigation_status == "investigation_in_progress"


@pytest.mark.parametrize("tamper", ["missing", "foreign", "hash", "verdict"])
def test_reconciliation_rejects_bad_provenance_or_preserves_missing_evidence(hypothesis, monkeypatch, tamper):
    db, snapshot, run, *_ = hypothesis
    preview, result = complete(hypothesis, monkeypatch)
    if tamper == "verdict":
        reconcile_results(db, snapshot, run)
        with db.transaction() as c:
            rows = c.execute("SELECT item_id,record_json FROM engagement_inventory").fetchall()
            row = next(r for r in rows if json.loads(r[1]).get("review_record_type") == "investigation_reconciliation")
            record = json.loads(row[1])
            record["investigation_status"] = "verified_finding"
            c.execute("UPDATE engagement_inventory SET record_json=? WHERE item_id=?", (json.dumps(record), row[0]))
    else:
        with db.transaction() as c:
            row = c.execute(
                "SELECT evidence_id,record_json FROM evidence WHERE request_id=? AND kind='http_response'",
                (result.request_id,),
            ).fetchone()
            if tamper == "missing":
                c.execute("DELETE FROM evidence WHERE evidence_id=?", (row[0],))
            else:
                record = json.loads(row[1])
                record["run_id" if tamper == "foreign" else "content_hash"] = (
                    "foreign" if tamper == "foreign" else "b" * 64
                )
                c.execute("UPDATE evidence SET record_json=? WHERE evidence_id=?", (json.dumps(record), row[0]))
    if tamper == "missing":
        assert reconcile_results(db, snapshot, run)["outcomes"][0]["investigation_status"] == "missing_evidence"
    else:
        with pytest.raises(ValueError):
            reconcile_results(db, snapshot, run)


class OperatorClient:
    lifecycle_metrics = {}

    def __init__(self, h, *, failure=None, change=None, tool_calls=()):
        self.h = h
        self.failure = failure
        self.change = change
        self.calls = 0
        self.tool_calls = tool_calls
        self.closed = False

    @contextmanager
    def model_session(self, **kwargs):
        try:
            yield self
        finally:
            self.closed = True

    def chat(self, model, messages, **kwargs):
        self.calls += 1
        assert kwargs["tools"] == () and "untrusted" in messages[0]["content"]
        context = json.loads(messages[1]["content"])
        assert context["available_choices"] == [] and context["workflow_mode"] == "operator_review"
        if self.failure:
            raise self.failure
        if self.change:
            self.change()
        selected = next(h for h in context["skill_hypotheses"] if h["hypothesis_id"] == self.h.hypothesis_id)
        body = {
            "decision": "review" if selected["recommended"] else "stop",
            "hypothesis_ids": [self.h.hypothesis_id] if selected["recommended"] else [],
            "expected_information_gain": "Review recorded metadata.",
            "review_reason": "Operator evidence review.",
            "uncertainty": "No verified vulnerability.",
        }
        return SimpleNamespace(
            content=json.dumps(body), tool_calls=self.tool_calls, elapsed_ms=5, prompt_tokens=50, completion_tokens=20
        )


@pytest.mark.parametrize("mode", ["normal", "timeout", "tool_call", "paused", "changed"])
def test_operator_planning_journals_decision_errors_cleanup_and_never_dispatches(hypothesis, mode):
    from prometheus.config import load_app_config
    from prometheus.investigation_flow.planning import review_with_model

    db, snapshot, run, store, *_ = hypothesis
    h = current(hypothesis)
    projection = investigation_view(db, snapshot, run, include_manual=True)

    def change():
        if mode == "paused":
            db.transition_assessment(
                run, snapshot, transition="pause", operator_identity_label="owned", rationale="fixture"
            )
        else:
            store._put(run, "observation", "concurrent-change", {"source": "operator-update"})

    client = OperatorClient(
        h,
        failure=TimeoutError("fixture") if mode == "timeout" else None,
        change=change if mode in {"paused", "changed"} else None,
        tool_calls=({"name": "shell"},) if mode == "tool_call" else (),
    )
    if mode == "normal":
        assert (
            review_with_model(db, snapshot, projection, client, load_app_config())["proposal"]["decision"] == "review"
        )
    else:
        with pytest.raises((TimeoutError, ValueError)):
            review_with_model(db, snapshot, projection, client, load_app_config())
    assert client.closed
    with db.transaction() as c:
        row = c.execute("SELECT status,proposal_json,action_fingerprint,step_id FROM ai_planning_cycles").fetchone()
        assert row[0] == ("needs_review" if mode == "normal" else "failed") and row[2] is None and row[3] is None
        assert c.execute("SELECT COUNT(*) FROM requests").fetchone()[0] == 0


def test_replanning_uses_saved_result_and_cli_is_readable(hypothesis, monkeypatch):
    from prometheus.cli import app
    from prometheus.config import load_app_config
    from prometheus.investigation_flow.planning import review_with_model

    db, snapshot, run, *_ = hypothesis
    complete(hypothesis, monkeypatch)
    reconcile_results(db, snapshot, run)
    projection = investigation_view(db, snapshot, run, include_manual=True)
    result = review_with_model(db, snapshot, projection, OperatorClient(current(hypothesis)), load_app_config())
    assert result["proposal"]["decision"] == "stop"
    with db.transaction() as c:
        path = c.execute("PRAGMA database_list").fetchone()[2]
    shown = CliRunner().invoke(app, ["assessment", "investigations", "--database", path, "--include-manual"])
    assert (
        shown.exit_code == 0 and "completed_observation" in shown.stdout and "repeat suppressed: True" in shown.stdout
    )
    reconciled = CliRunner().invoke(app, ["assessment", "investigation-reconcile", "--database", path, "--json"])
    assert reconciled.exit_code == 0 and json.loads(reconciled.stdout)["new_reconciliations"] == 0


@pytest.mark.parametrize("engagement", [{"maximum_requests": 1}], indirect=True)
def test_compatibility_uses_actual_recorded_request_budget(hypothesis, monkeypatch):
    from prometheus.investigation_flow.compatibility import compatibility_for

    db, snapshot, run, *_ = hypothesis
    complete(hypothesis, monkeypatch)
    readiness = compatibility_for(
        db,
        snapshot,
        current(hypothesis),
        operator_confirmed=True,
        arguments={"target_url": "https://app.example.test/search?q=owned", "method": "GET"},
    )
    assert readiness.status == "denied_by_policy" and readiness.remaining_budget == 0


@pytest.mark.parametrize("mutation", ["source_evidence", "endpoint", "action_hash", "decision_hash"])
def test_foreign_or_altered_source_and_preview_fail_closed(hypothesis, mutation):
    db, snapshot, run, store, endpoint, evidence, question = hypothesis
    flow, preview = make_action(hypothesis)
    with db.transaction() as c:
        if mutation == "source_evidence":
            row = c.execute("SELECT record_json FROM evidence WHERE evidence_id=?", (evidence,)).fetchone()
            value = json.loads(row[0])
            value["scope_hash"] = "b" * 64
            c.execute("UPDATE evidence SET record_json=? WHERE evidence_id=?", (json.dumps(value), evidence))
        elif mutation == "endpoint":
            rows = c.execute("SELECT item_id,record_json FROM engagement_inventory").fetchall()
            row = next(r for r in rows if json.loads(r[1]).get("source") == "owned-recorded-headers")
            value = json.loads(row[1])
            value["endpoint_id"] = "foreign"
            c.execute("UPDATE engagement_inventory SET record_json=? WHERE item_id=?", (json.dumps(value), row[0]))
        elif mutation == "action_hash":
            c.execute("UPDATE workflow_actions SET action_hash=? WHERE action_id=?", ("b" * 64, preview.action_id))
        else:
            c.execute(
                "UPDATE policy_decisions SET proposal_hash=? WHERE decision_id=(SELECT policy_decision_id FROM workflow_actions WHERE action_id=?)",
                ("b" * 64, preview.action_id),
            )
    with pytest.raises(ValueError):
        bind_action(
            db, snapshot, run, question, preview.action_id, operator="owned", rationale="Reject foreign source."
        )


def test_deferred_action_is_unsupported_interpretation_and_never_negative(hypothesis):
    db, snapshot, run, _, _, _, question = hypothesis
    flow, preview = make_action(hypothesis)
    bind_action(db, snapshot, run, question, preview.action_id, operator="owned", rationale="Reviewed preview only.")
    flow.defer(preview.action_id, operator_identity_label="owned", rationale="Operator deferred.")
    outcome = reconcile_results(db, snapshot, run)["outcomes"][0]
    assert outcome["investigation_status"] == "unsupported_interpretation" and outcome["evidence_ids"] == []


def test_oversized_projection_fails_before_model_or_journal(hypothesis):
    db, snapshot, run, store, *_ = hypothesis
    from prometheus.engagement_ops.planner import planning_context

    projection = investigation_view(db, snapshot, run, include_manual=True)
    excessive = projection.hypotheses[0].model_copy(update={"guidance": ("x" * 24000,)})
    with pytest.raises(ValueError):
        planning_context(
            store.read(run), [], [], operator_review=projection.model_copy(update={"hypotheses": (excessive,)})
        )


def test_pending_result_reconciliation_remains_read_only_after_assessment_stop(hypothesis, monkeypatch):
    db, snapshot, run, *_ = hypothesis
    complete(hypothesis, monkeypatch)
    db.transition_assessment(
        run, snapshot, transition="stop", operator_identity_label="owned", rationale="Fixture finished."
    )
    assert reconcile_results(db, snapshot, run)["outcomes"][0]["investigation_status"] == "completed_observation"
    assert current(hypothesis).compatibility.status == "denied_by_policy"


def test_invalid_structured_model_output_leaves_failed_cycle_without_execution(hypothesis):
    from prometheus.config import load_app_config
    from prometheus.investigation_flow.planning import review_with_model

    db, snapshot, run, *_ = hypothesis

    class InvalidClient(OperatorClient):
        def chat(self, *args, **kwargs):
            response = super().chat(*args, **kwargs)
            response.content = "not valid JSON"
            return response

    projection = investigation_view(db, snapshot, run, include_manual=True)
    client = InvalidClient(current(hypothesis))
    with pytest.raises(ValueError):
        review_with_model(db, snapshot, projection, client, load_app_config())
    assert client.closed
    with db.transaction() as c:
        assert c.execute("SELECT status FROM ai_planning_cycles").fetchone()[0] == "failed"
        assert c.execute("SELECT COUNT(*) FROM workflow_actions").fetchone()[0] == 0


@pytest.mark.parametrize("kind", ["allowed", "approval"])
@pytest.mark.parametrize("decision", ["defer", "reject"])
def test_operator_decision_keeps_action_and_finding_lifecycle_consistent(hypothesis, kind, decision):
    db, snapshot, run, *_ = hypothesis
    flow, preview = make_action(hypothesis)
    getattr(flow, decision)(preview.action_id, operator_identity_label="owned", rationale="Operator decision.")
    with db.transaction() as c:
        action = c.execute("SELECT status FROM workflow_actions WHERE action_id=?", (preview.action_id,)).fetchone()[0]
        finding = c.execute("SELECT status FROM findings WHERE finding_id=?", (preview.finding_id,)).fetchone()[0]
    assert action == ("deferred" if decision == "defer" else "rejected")
    assert finding == (
        "rejected" if decision == "reject" else "needs_review" if kind == "approval" else "operator_input_required"
    )


def test_failed_operator_decision_rolls_back_action_and_event(hypothesis, monkeypatch):
    from prometheus.findings import FindingLedger, FindingLedgerError
    from prometheus.workflow import WorkflowBlocked

    db, snapshot, run, *_ = hypothesis
    flow, preview = make_action(hypothesis)
    with db.transaction() as c:
        count = c.execute("SELECT COUNT(*) FROM workflow_events WHERE action_id=?", (preview.action_id,)).fetchone()[0]

    def broken(*args, **kwargs):
        raise FindingLedgerError("Fixture transition failed")

    monkeypatch.setattr(FindingLedger, "transition", broken)
    with pytest.raises(WorkflowBlocked):
        flow.defer(preview.action_id, operator_identity_label="owned", rationale="Fixture rollback.")
    with db.transaction() as c:
        assert (
            c.execute("SELECT status FROM workflow_actions WHERE action_id=?", (preview.action_id,)).fetchone()[0]
            == "approved"
        )
        assert (
            c.execute("SELECT COUNT(*) FROM workflow_events WHERE action_id=?", (preview.action_id,)).fetchone()[0]
            == count
        )
