# SPDX-License-Identifier: AGPL-3.0-only
"""Operator-only planning data cannot create execution authority."""

import json
import uuid

import pytest

from prometheus.engagement_ops.state import digest
from prometheus.skill_ops.review import review_engagement
from prometheus.skills import SkillLoader


@pytest.fixture
def engagement(tmp_path, request):
    # Freeze approval requirements before creating the assessment, never mutate
    # its stored policy to obtain a desired compatibility result.
    import hashlib

    from prometheus.engagement_ops.state import EngagementStore
    from prometheus.evidence import EvidenceLedger, EvidenceRecord
    from tests.test_workflow import _setup

    case = getattr(request.node, "callspec", None)
    kind = case.params.get("kind") if case else None
    settings = getattr(request, "param", {})
    db, snapshot, run, _ = _setup(
        tmp_path,
        individual_action_approval=kind == "approval",
        active=kind != "policy",
        maximum_requests=settings.get("maximum_requests", 100),
    )
    evidence = EvidenceRecord(
        run_id=run,
        scope_hash=snapshot.scope_hash,
        kind="operator_note",
        epistemic_state="observed",
        source_reference="owned fixture",
        capture_method="synthetic_fixture",
        excerpt="Recorded response metadata.",
        content_hash=hashlib.sha256(b"owned").hexdigest(),
    )
    EvidenceLedger(db).add(evidence)
    store = EngagementStore(db, snapshot)
    asset, endpoint = store._endpoint(run, "https://app.example.test/search?q=owned", "GET", "owned-fixture", ("q",))
    store._put(
        run,
        "observation",
        "owned-facts",
        {
            "source": "owned-fixture",
            "endpoint_id": endpoint,
            "asset_id": asset,
            "content_type": "text/html",
            "status_code": 200,
            "evidence_ids": [evidence.evidence_id],
        },
    )
    yield db, snapshot, run, store, endpoint, evidence.evidence_id
    db.close()


@pytest.fixture
def hypothesis(engagement):
    db, snapshot, run, store, endpoint, evidence = engagement
    store._put(
        run,
        "observation",
        "header-observation",
        {
            "source": "owned-recorded-headers",
            "endpoint_id": endpoint,
            "evidence_ids": [evidence],
            "security_headers": {"observed": True, "present": {}},
        },
    )
    rows = review_engagement(db, snapshot, run, include_manual=True, save=True)
    selected = next(row for row in rows if row.skill_id == "security-misconfiguration")
    question = digest((run, snapshot.scope_hash, endpoint, selected.skill_id))
    return (*engagement, question)


def test_hypothesis_is_validated_and_visible_only_in_operator_planning_context(hypothesis):
    from prometheus.engagement_ops.planner import planning_context
    from prometheus.investigation import investigation_view

    db, snapshot, run, store, endpoint, evidence, question = hypothesis
    projection = investigation_view(db, snapshot, run, include_manual=True)
    context = planning_context(store.read(run), [], [], operator_review=projection)
    assert any(h["hypothesis_id"] == question for h in context["skill_hypotheses"])
    assert context["available_choices"] == [] and context["execution_authorized"] is False
    assert context["workflow_mode"] == "operator_review"
    normal = planning_context(store.read(run), [], [])
    assert "skill_hypotheses" not in normal
    with pytest.raises(ValueError):
        planning_context(store.read(run), [object()], [], operator_review=projection)


def test_manual_questions_do_not_become_automatically_eligible(hypothesis):
    from prometheus.investigation import investigation_view

    db, snapshot, run, store, endpoint, evidence, question = hypothesis
    default = investigation_view(db, snapshot, run)
    assert question not in {h.hypothesis_id for h in default.hypotheses}
    explicit = investigation_view(db, snapshot, run, include_manual=True)
    row = next(h for h in explicit.hypotheses if h.hypothesis_id == question)
    assert row.compatibility.status == "analysis_only" and not row.compatibility.execution_authorized


def test_operator_context_uses_validated_catalog_when_configuration_home_has_no_skills(
    hypothesis, tmp_path, monkeypatch
):
    from prometheus.engagement_ops.planner import planning_context
    from prometheus.investigation import investigation_view

    db, snapshot, run, store, *_ = hypothesis
    projection = investigation_view(db, snapshot, run, include_manual=True)
    view = store.read(run)
    monkeypatch.chdir(tmp_path)
    assert planning_context(view, [], [], operator_review=projection)["skill_hypotheses"]


@pytest.mark.parametrize(
    "change",
    [
        {"endpoint_id": "foreign"},
        {"evidence_ids": ["foreign"]},
        {"supporting_observation_ids": ["foreign"]},
        {"contradicting_observation_ids": ["foreign"]},
        {"skill_hash": "b" * 64},
    ],
)
def test_foreign_or_stale_hypothesis_fails_closed(hypothesis, change):
    from prometheus.investigation import investigation_view

    db, snapshot, run, store, endpoint, evidence, question = hypothesis
    with db.transaction() as c:
        rows = c.execute("SELECT item_id,record_json FROM engagement_inventory WHERE run_id=?", (run,)).fetchall()
        row = next(r for r in rows if json.loads(r["record_json"]).get("review_question_id") == question)
        value = json.loads(row["record_json"])
        value["recommendation"].update(change)
        c.execute("UPDATE engagement_inventory SET record_json=? WHERE item_id=?", (json.dumps(value), row["item_id"]))
    with pytest.raises(ValueError):
        investigation_view(db, snapshot, run, include_manual=True)


def select_hypothesis(hypothesis):
    from prometheus.investigation import investigation_view

    db, snapshot, run, store, endpoint, evidence, question = hypothesis
    return next(
        h for h in investigation_view(db, snapshot, run, include_manual=True).hypotheses if h.hypothesis_id == question
    )


@pytest.mark.parametrize(
    "kind,expected",
    [
        ("allowed", "available_and_permitted"),
        ("approval", "available_requires_approval"),
        ("unavailable", "registered_unavailable"),
        ("target", "incompatible_target"),
        ("arguments", "incompatible_arguments"),
        ("denied", "denied_by_policy"),
        ("unsupported", "unsupported"),
        ("manual", "analysis_only"),
        ("policy", "denied_by_policy"),
    ],
)
def test_every_compatibility_outcome_is_non_authoritative(hypothesis, kind, expected):
    from prometheus.investigation_flow.compatibility import compatibility_for

    db, snapshot, run, store, endpoint, evidence, question = hypothesis
    h = select_hypothesis(hypothesis)
    args = {"target_url": "https://app.example.test/search?q=owned", "method": "GET"}
    kwargs = {"arguments": args, "operator_confirmed": kind != "manual"}
    if kind == "unavailable":
        kwargs["adapter_provider"] = lambda _: None
    elif kind == "target":
        kwargs["arguments"] = {**args, "target_url": "https://outside.example.test/"}
    elif kind == "arguments":
        kwargs["arguments"] = {**args, "shell": "unrestricted"}
    elif kind == "denied":
        db.transition_assessment(
            run, snapshot, transition="pause", operator_identity_label="owned", rationale="fixture"
        )
    elif kind == "unsupported":
        kwargs["capability"] = "invented"
    result = compatibility_for(db, snapshot, h, **kwargs)
    assert result.status == expected and result.execution_authorized is False


def test_operator_recommendations_cannot_dispatch_or_accept_executable_arguments(hypothesis, monkeypatch):
    from prometheus.engagement_ops.planner import operator_planning_response_schema, validate_operator_response
    from prometheus.investigation import investigation_view

    db, snapshot, run, store, endpoint, evidence, question = hypothesis
    projection = investigation_view(db, snapshot, run, include_manual=True)
    schema = operator_planning_response_schema(projection)
    assert schema and projection.execution_authorized is False
    valid = {
        "decision": "review",
        "hypothesis_ids": [question],
        "expected_information_gain": "Review recorded headers.",
        "review_reason": "Operator context is required.",
        "uncertainty": "No vulnerability is verified.",
    }
    assert validate_operator_response(json.dumps(valid), projection).decision == "review"
    for bad in [{"decision": "execute"}, {"hypothesis_ids": ["foreign"]}, {"arguments": {"command": "shell"}}]:
        with pytest.raises(ValueError):
            validate_operator_response(json.dumps({**valid, **bad}), projection)


def make_action(hypothesis):
    from prometheus.findings import FindingAsset, FindingLedger
    from prometheus.validators import HeaderSecurityObservationValidator
    from prometheus.workflow import ApprovalWorkflow

    db, snapshot, run, store, endpoint, evidence, question = hypothesis
    original = store.read(run).findings[0]
    skill = SkillLoader("skills").load("security-misconfiguration")
    finding = original.model_copy(
        update={
            "finding_id": str(uuid.uuid4()),
            "skill_id": skill.skill_id,
            "skill_version": skill.version,
            "skill_hash": skill.sha256,
            "vulnerability_type": skill.vulnerability_type,
            "evidence_ids": tuple(set(original.evidence_ids) | {evidence}),
            "asset": FindingAsset(host="app.example.test", path="/search", parameters=("q",)),
        }
    )
    FindingLedger(db).add(finding)
    flow = ApprovalWorkflow(db, validator=HeaderSecurityObservationValidator())
    preview = flow.propose(
        snapshot,
        finding_id=finding.finding_id,
        method="GET",
        target_url="https://app.example.test/search?q=owned",
        purpose="Record response metadata.",
        expected_impact="Observation only.",
        risk="Owned fixture reviewed.",
        evidence_plan=("request", "response"),
    )
    return flow, preview


def test_binding_requires_active_fresh_action_and_never_approves_it(hypothesis):
    from prometheus.investigation_flow.reconcile import bind_action

    db, snapshot, run, store, endpoint, evidence, question = hypothesis
    flow, preview = make_action(hypothesis)
    with db.transaction() as c:
        previous = c.execute("SELECT status FROM workflow_actions WHERE action_id=?", (preview.action_id,)).fetchone()[
            0
        ]
    linked = bind_action(
        db,
        snapshot,
        run,
        question,
        preview.action_id,
        operator="reviewer",
        rationale="Explicit existing action association.",
    )
    assert linked["action_hash"] == preview.action_hash
    assert (
        bind_action(db, snapshot, run, question, preview.action_id, operator="reviewer", rationale="Repeat.")[
            "intent_id"
        ]
        == linked["intent_id"]
    )
    with db.transaction() as c:
        assert (
            c.execute("SELECT status FROM workflow_actions WHERE action_id=?", (preview.action_id,)).fetchone()[0]
            == previous
        )
    db.transition_assessment(run, snapshot, transition="pause", operator_identity_label="owned", rationale="fixture")
    with pytest.raises(ValueError):
        bind_action(db, snapshot, run, question, preview.action_id, operator="reviewer", rationale="No grant.")


def test_completed_hypotheses_decoder_and_local_validator_both_require_stop(hypothesis):
    from prometheus.engagement_ops.planner import operator_planning_response_schema, validate_operator_response
    from prometheus.investigation import investigation_view

    db, snapshot, run, *_ = hypothesis
    projection = investigation_view(db, snapshot, run, include_manual=True)
    projection = projection.model_copy(
        update={
            "hypotheses": tuple(
                h.model_copy(update={"recommended": False, "repeat_suppressed": True}) for h in projection.hypotheses
            )
        }
    )
    schema = operator_planning_response_schema(projection)
    assert schema["properties"]["decision"]["enum"] == ["stop"]
    assert schema["properties"]["hypothesis_ids"]["maxItems"] == 0
    body = {
        "decision": "stop",
        "hypothesis_ids": [],
        "expected_information_gain": "No further uncompleted review.",
        "review_reason": "Completed observation is retained.",
        "uncertainty": "No vulnerability verified.",
    }
    assert validate_operator_response(json.dumps(body), projection).decision == "stop"
    with pytest.raises(ValueError):
        validate_operator_response(json.dumps({**body, "decision": "review"}), projection)
