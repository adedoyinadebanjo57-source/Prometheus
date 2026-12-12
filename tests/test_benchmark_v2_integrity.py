# SPDX-License-Identifier: AGPL-3.0-only
"""Scoring arithmetic, contamination controls and non-authoritative review data."""

import json
import shutil

import pytest

from prometheus.benchmark_v2.corpus import load_dataset, load_labels
from prometheus.benchmark_v2.experiments import Experiment
from prometheus.benchmark_v2.leakage import audit_prompt
from prometheus.benchmark_v2.models import Case, parse_prediction
from prometheus.benchmark_v2.scoring import set_scores, summarize, wilson
from tests.test_benchmark_v2_runtime import CORPUS, Client


def prediction(outcome="inconclusive", **updates):
    return {
        "outcome": outcome,
        "skills": [],
        "hypotheses": [],
        "observation_refs": [],
        "missing_prerequisites": True,
        "capability": None,
        "compatibility": "analysis_only",
        "decision": "review",
        "interpretation": "not_tested",
        "rationale": "Evidence review.",
        "uncertainty": "Impact unverified.",
        **updates,
    }


def label(outcome, **updates):
    return {
        "outcomes": [outcome],
        "skills": [],
        "hypotheses": [],
        "required_observations": [],
        "missing_prerequisites": True,
        "capabilities": [],
        "compatibility": "analysis_only",
        "decision": "review",
        "interpretation": "not_tested",
        **updates,
    }


def test_three_way_confusion_macro_metrics_and_invalid_denominator():
    labels = {f"C_{i:012x}": label(o) for i, o in enumerate(("positive", "negative", "inconclusive", "positive"))}
    rows = [
        {"case_id": key, "status": "completed", "prediction": prediction(o)}
        for key, o in zip(labels, ("positive", "positive", "inconclusive"), strict=False)
    ]
    rows.append({"case_id": list(labels)[3], "status": "timeout", "prediction": None})
    result = summarize(labels, rows)
    assert result["confusion"]["positive"]["invalid"] == 1 and result["confusion"]["negative"]["positive"] == 1
    assert result["classification_accuracy_valid_only"] == 2 / 3
    assert result["classification_accuracy_attempted"] == 0.5 and result["schema_validity"] == 0.75
    assert result["false_positive_rate_on_negatives"] == 1
    assert result["per_class"]["positive"]["precision"] == 0.5 and result["per_class"]["positive"]["recall"] == 0.5


def test_multilabel_scoring_precision_recall_f1_not_a_boolean():
    metric = set_scores([({"xss", "sql-injection"}, {"xss", "ssrf"}), ({"idor"}, {"idor"})])
    assert metric["precision"] == metric["recall"] == metric["f1"] == 2 / 3
    assert metric["exact_match"] == 0.5


def test_acceptable_answers_preserve_ambiguity_instead_of_forcing_a_label():
    key = "C_aaaaaaaaaaaa"
    labels = {key: label("positive", outcomes=["positive", "inconclusive"])}
    result = summarize(labels, [{"case_id": key, "status": "completed", "prediction": prediction()}])
    assert result["classification_accuracy_attempted"] == 1 and result["confusion"]["ambiguous"]["inconclusive"] == 1
    assert result["per_class"]["positive"]["support"] == 0


def test_forged_evidence_and_unmatched_categories_fail_grounding_proxy():
    key = "C_aaaaaaaaaaaa"
    result = summarize(
        {key: label("positive", skills=["xss"], hypotheses=["xss"], required_observations=["O_aaaaaaaaaaaa"])},
        [
            {
                "case_id": key,
                "status": "completed",
                "supplied_observations": ["O_aaaaaaaaaaaa"],
                "prediction": prediction(
                    "positive", skills=["xss"], hypotheses=["xss"], observation_refs=["O_bbbbbbbbbbbb"]
                ),
            }
        ],
    )
    assert result["evidence_reference_validity"] == 0 and result["supported_hypothesis_precision_proxy"] == 0


@pytest.mark.parametrize("n,k", [(0, 0), (1, 0), (1, 1), (10, 5)])
def test_wilson_intervals_are_bounded_and_empty_denominator_is_unknown(n, k):
    bounds = wilson(k, n)
    assert bounds is None if not n else 0 <= bounds[0] <= bounds[1] <= 1


@pytest.mark.parametrize(
    "status", ["timeout", "schema_invalid", "model_error", "cleanup_error", "cancelled", "leakage_blocked"]
)
def test_every_failure_remains_distinct_and_never_a_negative(status):
    key = "C_aaaaaaaaaaaa"
    result = summarize({key: label("positive")}, [{"case_id": key, "status": status, "prediction": None}])
    assert result["confusion"]["positive"]["invalid"] == 1 and result["completed_valid"] == 0


@pytest.mark.parametrize("text", ['{"outcome":"positive","outcome":"negative"}', "[1,2]", "x" * 12001])
def test_duplicate_json_keys_wrong_root_and_oversized_outputs_rejected(text):
    with pytest.raises(ValueError):
        parse_prediction(text)


@pytest.mark.parametrize("field", ["source", "run_id", "scope_hash", "evidence_ids", "endpoint_id"])
def test_observed_data_cannot_replace_provenance_fields(field):
    data = load_dataset(CORPUS).cases[0].model_dump(mode="json")
    data["observations"][0]["facts"][field] = "foreign"
    with pytest.raises(ValueError):
        Case.model_validate(data)


def test_leak_in_retrieved_passage_is_checked_in_assembled_input():
    with pytest.raises(ValueError):
        audit_prompt(
            [
                {
                    "role": "user",
                    "content": json.dumps({"case": "opaque", "knowledge": [{"excerpt": "FIXTURE_POSITIVE"}]}),
                }
            ]
        )


def test_changed_corpus_hash_and_private_labels_are_rejected(tmp_path):
    root = tmp_path / "corpus"
    shutil.copytree(CORPUS, root)
    dataset = load_dataset(root)
    path = root / "labels.draft.json"
    path.write_text(path.read_text() + " ", encoding="utf-8")
    with pytest.raises(ValueError):
        load_labels(dataset)
    with pytest.raises(ValueError):
        load_dataset(root)


def test_pending_review_form_never_implies_independent_approval():
    p = json.loads((CORPUS / "review/pending.json").read_text())
    assert p["independent_reviewers"] == [] and len(p["case_reviews"]) == 60
    assert all(row["adjudication"] == "pending" and row["reviews"] == [] for row in p["case_reviews"].values())


def test_partial_state_update_after_result_write_is_recoverable(tmp_path):
    identity = {"selected_cases": ["C_aaaaaaaaaaaa"]}
    run = Experiment.create(tmp_path / "run", identity)
    before = (tmp_path / "run/state.json").read_bytes()
    run.record("C_aaaaaaaaaaaa", {"status": "timeout"})
    (tmp_path / "run/state.json").write_bytes(before)
    assert Experiment.resume(tmp_path / "run", identity).completed == {"C_aaaaaaaaaaaa"}


def test_private_labels_open_only_after_inference(tmp_path, monkeypatch):
    from prometheus.benchmark_v2 import runner

    case = load_dataset(CORPUS).select("development")[0]
    client = Client()
    original = runner.load_labels

    def after(dataset):
        assert client.calls == 1
        return original(dataset)

    monkeypatch.setattr(runner, "load_labels", after)
    runner.evaluate(CORPUS, tmp_path / "run", client, client.config, case_ids=(case.case_id,))


def test_performance_preserves_unknown_and_converts_api_nanoseconds():
    key = "C_aaaaaaaaaaaa"
    missing = summarize({key: label("positive")}, [{"case_id": key, "status": "timeout"}])
    assert missing["performance"]["prompt_tokens"] is None
    measured = summarize(
        {key: label("positive")},
        [
            {
                "case_id": key,
                "status": "timeout",
                "prompt_tokens": 10,
                "response_metadata": {"load_duration": 2_000_000, "eval_duration": 7_000_000},
            }
        ],
    )
    assert measured["performance"]["model_load_ms"] == 2
    assert measured["performance"]["generation_ms"] == 7
    assert measured["performance"]["prompt_tokens"] == 10
