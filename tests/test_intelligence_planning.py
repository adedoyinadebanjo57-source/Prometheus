# SPDX-License-Identifier: AGPL-3.0-only
"""Enriched saved context reaches only the existing non-executing review path."""

import json

import pytest

from prometheus.engagement_ops.planner import planning_context
from prometheus.intelligence.target import TargetIntelligenceBuilder
from prometheus.investigation import investigation_view
from tests.test_intelligence_evidence import request
from tests.test_investigation_integration import engagement, hypothesis  # noqa: F401 - pytest fixtures


def test_actual_operator_context_contains_evidence_linked_intelligence(hypothesis):
    db, snapshot, run, store, *_ = hypothesis
    request(db, snapshot, run, "req-observed", "https://app.example.test/search?q=owned")
    projection = investigation_view(db, snapshot, run, include_manual=True)
    dossier = TargetIntelligenceBuilder(db).build(run).to_review_context()
    context = planning_context(store.read(run), [], [], operator_review=projection, target_dossier=dossier)
    assert context["target_intelligence"]["run_id"] == run
    assert any("request:req-observed" in item["evidence"] for item in context["target_intelligence"]["observations"])
    assert context["available_choices"] == [] and context["execution_authorized"] is False


@pytest.mark.parametrize(
    "change",
    [
        {"run_id": "foreign"},
        {"scope_hash": "a" * 64},
        {"execution_authorized": True},
        {"untrusted_observations": False},
        {"junk": "x" * 4000},
    ],
)
def test_review_planner_rejects_foreign_or_oversized_dossier(hypothesis, change):
    db, snapshot, run, store, *_ = hypothesis
    projection = investigation_view(db, snapshot, run, include_manual=True)
    context = TargetIntelligenceBuilder(db).build(run).to_review_context()
    with pytest.raises(ValueError, match="provenance|budget"):
        planning_context(store.read(run), [], [], operator_review=projection, target_dossier={**context, **change})


def test_existing_choices_and_original_dossier_do_not_crash_context_builder(hypothesis):
    from prometheus.engagement_ops.planner import choices_for

    db, snapshot, run, store, *_ = hypothesis
    view = store.read(run)
    choices, gaps = choices_for(view, snapshot)
    # The historical implementation assigned into context before creating it.
    if not choices:
        from prometheus.engagement_ops.planner import CapabilityChoice

        choices = [CapabilityChoice(1, "existing-fixed-contract", None, ("evidence:owned",), {}, 1)]
    context = planning_context(view, choices, gaps, target_dossier={"legacy_summary": True})
    assert context["target_intelligence"] == {"legacy_summary": True}
    assert context["available_choices"] == [c.public() for c in choices]


def test_real_review_function_has_no_executor_and_uses_current_dossier(hypothesis, tmp_path):
    from contextlib import contextmanager

    from prometheus.config import load_app_config
    from prometheus.investigation_flow.planning import review_with_model
    from prometheus.ollama import OllamaChatResult

    db, snapshot, run, store, *_ = hypothesis
    projection = investigation_view(db, snapshot, run, include_manual=True)
    requests_before = db._connection.execute("SELECT COUNT(*) FROM requests").fetchone()[0]

    class Client:
        lifecycle_metrics = {}

        @contextmanager
        def model_session(self, **kwargs):
            yield self

        def chat(self, model, messages, **kwargs):
            context = json.loads(messages[1]["content"])
            assert context["target_intelligence"]["execution_authorized"] is False
            assert context["available_choices"] == []
            return OllamaChatResult(
                model=model,
                content=json.dumps(
                    {
                        "decision": "review",
                        "hypothesis_ids": [h.hypothesis_id for h in projection.hypotheses if h.recommended][:1],
                        "expected_information_gain": "Inspect recorded response relationships.",
                        "review_reason": "Saved evidence requires human interpretation.",
                        "uncertainty": "No vulnerability or authorization is established.",
                    }
                ),
                ollama_version="fixture",
                prompt_tokens=1,
                completion_tokens=1,
                elapsed_ms=1,
                total_duration_ms=1,
                raw_metadata={},
            )

    result = review_with_model(db, snapshot, projection, Client(), load_app_config(), data_root=tmp_path)
    assert result["status"] == "reviewed"
    assert db._connection.execute("SELECT COUNT(*) FROM requests").fetchone()[0] == requests_before


def test_large_review_defers_whole_hypotheses_without_losing_evidence(hypothesis, tmp_path):
    from contextlib import contextmanager

    from prometheus.config import load_app_config
    from prometheus.investigation_flow.planning import review_with_model
    from prometheus.ollama import OllamaChatResult

    db, snapshot, run, store, *_ = hypothesis
    original = investigation_view(db, snapshot, run, include_manual=True)
    selected = original.hypotheses[0]
    projection = original.model_copy(
        update={
            "hypotheses": tuple(
                selected.model_copy(
                    update={
                        "hypothesis_id": f"owned-question-{i}",
                        "guidance": ("Human review of saved observations. " * 10,),
                    }
                )
                for i in range(8)
            )
        }
    )
    seen = {}

    class Client:
        lifecycle_metrics = {}

        @contextmanager
        def model_session(self, **kwargs):
            yield self

        def chat(self, model, messages, **kwargs):
            context = json.loads(messages[1]["content"])
            seen.update(context)
            assert len(json.dumps(context).encode()) <= context["review_window"]["input_byte_budget"]
            for h in context["skill_hypotheses"]:
                assert h["evidence_ids"] == list(selected.evidence_ids)
                assert h["observation_refs"] == list(selected.observation_refs)
            return OllamaChatResult(
                model=model,
                content=json.dumps(
                    dict(
                        decision="review",
                        hypothesis_ids=[context["skill_hypotheses"][0]["hypothesis_id"]],
                        expected_information_gain="Review original evidence.",
                        review_reason="Operator review only.",
                        uncertainty="No vulnerability is established.",
                    )
                ),
                ollama_version="fixture",
                prompt_tokens=1,
                completion_tokens=1,
                elapsed_ms=1,
                total_duration_ms=1,
                raw_metadata={},
            )

    result = review_with_model(db, snapshot, projection, Client(), load_app_config(), data_root=tmp_path)
    assert result["review_window"]["deferred_hypotheses"] > 0
    assert len(projection.hypotheses) == 8
    assert seen["available_choices"] == []
