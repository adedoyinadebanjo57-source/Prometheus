"""Synthetic contract tests are never persisted as actual reviewer approvals."""

from copy import deepcopy
from pathlib import Path

import pytest

from prometheus.benchmark_v2.corpus import load_dataset, load_labels


@pytest.fixture
def review_packet():
    data = load_dataset(Path("evaluation/benchmark_v2"))
    case = data.cases[0]
    label = load_labels(data)[case.case_id].model_dump(mode="json")
    # Fixture identities have no relationship to genuine reviewer provenance.
    reviewers = [
        {
            "reviewer_id": name,
            "actor_type": "human",
            "qualified": True,
            "identity_reference": "fixture identity attestation",
            "authored_cases": [],
        }
        for name in ("fixture-one", "fixture-two", "fixture-adjudicator")
    ]
    reviews = [
        {
            "review_id": name,
            "reviewer_id": reviewer,
            "case_id": case.case_id,
            "case_hash": data.manifest["files"][f"cases/{case.case_id}.json"],
            "dataset_hash": data.manifest_hash,
            "reviewed_at": "2026-12-10T00:00:00Z",
            "blind_to_author_labels": True,
            "blind_to_model_outputs": True,
            "independence_attested": True,
            "judgement": deepcopy(label),
            "contradicting_observations": [],
            "leakage_objections": [],
            "technical_assessment": "supported",
        }
        for name, reviewer in [("R-one", "fixture-one"), ("R-two", "fixture-two")]
    ]
    packet = {
        "version": "1.0",
        "dataset_hash": data.manifest_hash,
        "reviewers": reviewers,
        "reviews": reviews,
        "adjudications": [
            {
                "case_id": case.case_id,
                "review_ids": ["R-one", "R-two"],
                "adjudicator_id": "fixture-adjudicator",
                "judgement": label,
                "rationale": "Fixture contract adjudication only.",
                "provenance_reference": "fixture attestation",
                "adjudicated_at": "2026-12-10T01:00:00Z",
            }
        ],
    }
    return data, packet


def test_existing_pending_forms_remain_zero_and_unchanged():
    from prometheus.benchmark_v2.review import review_status

    data = load_dataset(Path("evaluation/benchmark_v2"))
    p = data.root / "review/pending.json"
    before = p.read_bytes()
    status = review_status(data)
    assert status["completed_cases"] == 0 and status["pending_cases"] == 60
    assert p.read_bytes() == before and not status["independently_certified"]


def test_two_distinct_human_attestations_need_operator_trust_and_adjudication(review_packet):
    from prometheus.benchmark_v2.review import review_status

    data, packet = review_packet
    assert review_status(data, packet)["completed_cases"] == 0
    trust = frozenset(r["reviewer_id"] for r in packet["reviewers"])
    status = review_status(data, packet, trusted_reviewers=trust)
    assert status["completed_cases"] == 1 and not status["independently_certified"]
    without = deepcopy(packet)
    without["adjudications"] = []
    assert review_status(data, without, trusted_reviewers=trust)["completed_cases"] == 0


@pytest.mark.parametrize(
    "change", ["dataset", "case_hash", "duplicate", "model", "author", "foreign_evidence", "unblinded", "unknown_field"]
)
def test_invalid_review_provenance_is_not_counted(review_packet, change):
    from prometheus.benchmark_v2.review import review_status

    data, packet = review_packet
    if change == "dataset":
        packet["dataset_hash"] = "f" * 64
    elif change == "case_hash":
        packet["reviews"][0]["case_hash"] = "f" * 64
    elif change == "duplicate":
        packet["reviews"].append(deepcopy(packet["reviews"][0]))
    elif change == "model":
        packet["reviewers"][0]["actor_type"] = "model"
    elif change == "author":
        packet["reviewers"][0]["authored_cases"] = [packet["reviews"][0]["case_id"]]
    elif change == "foreign_evidence":
        packet["reviews"][0]["contradicting_observations"] = ["O_aaaaaaaaaaaa"]
    elif change == "unblinded":
        packet["reviews"][0]["blind_to_author_labels"] = False
    else:
        packet["reviews"][0]["generated_approval"] = True
    with pytest.raises(ValueError):
        review_status(data, packet)


def test_disagreement_requires_distinct_adjudicator_and_preserves_labels(review_packet):
    from prometheus.benchmark_v2.review import review_status

    data, packet = review_packet
    original = (data.root / "labels.draft.json").read_bytes()
    packet["reviews"][0]["judgement"]["outcomes"] = ["inconclusive"]
    packet["adjudications"][0]["adjudicator_id"] = "fixture-one"
    with pytest.raises(ValueError):
        review_status(data, packet)
    packet["adjudications"][0]["adjudicator_id"] = "fixture-adjudicator"
    trust = frozenset(r["reviewer_id"] for r in packet["reviewers"])
    status = review_status(data, packet, trusted_reviewers=trust)
    assert status["disagreements"] == 1 and status["completed_cases"] == 1
    assert (data.root / "labels.draft.json").read_bytes() == original


def test_exposure_uses_validated_saved_attempts_and_never_calls_model(tmp_path):
    from prometheus.benchmark_v2.experiments import Experiment
    from prometheus.benchmark_v2.review import exposure_status

    data = load_dataset(Path("evaluation/benchmark_v2"))
    case = data.select("holdout")[0]
    identity = {"dataset_manifest": data.manifest_hash, "selected_cases": [case.case_id]}
    run = Experiment.create(tmp_path / "run", identity)
    run.record(case.case_id, {"status": "timeout", "prompt_hash": "a" * 64})
    before = (tmp_path / "run/state.json").read_bytes()
    result = exposure_status(data, [tmp_path / "run"])
    assert result["exposed_holdout_cases"] == 1 and result["blind_holdout_cases"] == 14
    assert (tmp_path / "run/state.json").read_bytes() == before
    record = next((tmp_path / "run/results").glob("*.json"))
    record.write_text("{}")
    with pytest.raises(ValueError):
        exposure_status(data, [tmp_path / "run"])


def test_public_review_status_is_read_only(tmp_path, monkeypatch):
    import json

    from typer.testing import CliRunner

    from prometheus import cli

    root = Path.cwd()
    p = root / "evaluation/benchmark_v2/review/pending.json"
    before = p.read_bytes()
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(
        cli.app, ["benchmark-v2", "review-status", "--dataset", str(root / "evaluation/benchmark_v2")]
    )
    assert result.exit_code == 0, result.stdout
    assert json.loads(result.stdout)["completed_cases"] == 0
    assert p.read_bytes() == before and not (tmp_path / "state").exists()


@pytest.mark.parametrize("disposition", ["revise", "exclude"])
def test_adjudication_never_rewrites_labels_or_certifies_ground_truth(review_packet, disposition):
    from prometheus.benchmark_v2.review import review_status

    data, packet = review_packet
    before = (data.root / "labels.draft.json").read_bytes()
    packet["adjudications"][0]["disposition"] = disposition
    trust = frozenset(r["reviewer_id"] for r in packet["reviewers"])
    status = review_status(data, packet, trusted_reviewers=trust)
    assert status["completed_cases"] == 1 and not status["independently_certified"]
    assert status["revised_cases_requiring_new_dataset"] == int(disposition == "revise")
    assert status["excluded_cases"] == int(disposition == "exclude")
    assert (data.root / "labels.draft.json").read_bytes() == before


def test_one_reviewer_cannot_override_both_judgements_as_consensus(review_packet):
    from prometheus.benchmark_v2.review import review_status

    data, packet = review_packet
    packet["adjudications"][0]["adjudicator_id"] = "fixture-one"
    packet["adjudications"][0]["judgement"]["outcomes"] = ["inconclusive"]
    with pytest.raises(ValueError):
        review_status(data, packet)


@pytest.mark.parametrize("change", ["blank_identity", "numeric_attestation"])
def test_empty_or_coerced_attestation_cannot_become_human_provenance(review_packet, change):
    from prometheus.benchmark_v2.review import review_status

    data, packet = review_packet
    if change == "blank_identity":
        packet["reviewers"][0]["identity_reference"] = " "
    else:
        packet["reviews"][0]["independence_attested"] = 1
    with pytest.raises(ValueError):
        review_status(data, packet)
