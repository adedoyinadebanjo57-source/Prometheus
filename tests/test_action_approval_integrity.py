"""Reject mutated approval snapshots before any target transport is built."""

import json

import pytest

from prometheus.workflow import ApprovalWorkflow, WorkflowError
from tests.test_workflow import _approve, _propose, _setup


@pytest.mark.parametrize(
    "tamper", ["approval_preview", "action_identity", "unknown_format", "approval_reference", "approval_actor"]
)
def test_exact_current_approval_and_identity_are_required(tmp_path, monkeypatch, tamper):
    db, snapshot, run, finding = _setup(tmp_path)
    flow = ApprovalWorkflow(db)
    preview = _propose(flow, snapshot, finding)
    approval = _approve(flow, preview.action_id)
    with db.transaction() as c:
        before = c.execute("SELECT status FROM findings WHERE finding_id=?", (finding,)).fetchone()[0]
        if tamper == "approval_preview":
            row = c.execute("SELECT preview_json FROM approvals WHERE approval_id=?", (approval,)).fetchone()
            raw = json.loads(row[0])
            raw["normalized_url"] = "https://app.example.test/changed"
            c.execute("UPDATE approvals SET preview_json=? WHERE approval_id=?", (json.dumps(raw), approval))
        elif tamper in {"action_identity", "unknown_format"}:
            raw = json.loads(preview.model_dump_json())
            raw["action_id" if tamper == "action_identity" else "canonicalization_version"] = (
                "forged" if tamper == "action_identity" else 99
            )
            c.execute(
                "UPDATE workflow_actions SET preview_json=? WHERE action_id=?", (json.dumps(raw), preview.action_id)
            )
        elif tamper == "approval_actor":
            c.execute("UPDATE workflow_events SET operator_identity_label='' WHERE event_type='approved'")
        else:
            approval = "forged"

    def forbidden(*args, **kwargs):
        raise AssertionError("Mutated consent reached the target client")

    monkeypatch.setattr("prometheus.workflow.ScopeAwareClient", forbidden)
    with pytest.raises(WorkflowError):
        flow.execute(preview.action_id, approval, snapshot=snapshot)
    with db.transaction() as c:
        assert c.execute("SELECT COUNT(*) FROM requests").fetchone()[0] == 0
        assert c.execute("SELECT status FROM findings WHERE finding_id=?", (finding,)).fetchone()[0] == before
    db.close()
