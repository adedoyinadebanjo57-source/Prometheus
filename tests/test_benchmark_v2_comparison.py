"""Matched benchmark comparisons must preserve case and prompt identity."""

import json
from pathlib import Path

import pytest

from prometheus.benchmark_v2.comparison import compare
from prometheus.benchmark_v2.corpus import load_dataset
from prometheus.benchmark_v2.runner import evaluate
from tests.test_benchmark_v2_runtime import Client

CORPUS = Path("evaluation/benchmark_v2")


def test_comparison_rejects_different_case_sets_without_explicit_subset(tmp_path):
    cases = load_dataset(CORPUS).select("development")[:2]
    for name, selected in [("one", cases[:1]), ("two", cases)]:
        client = Client()
        evaluate(CORPUS, tmp_path / name, client, client.config, case_ids=tuple(c.case_id for c in selected))
    with pytest.raises(ValueError, match="case"):
        compare(CORPUS, [tmp_path / "one", tmp_path / "two"])
    result = compare(CORPUS, [tmp_path / "one", tmp_path / "two"], case_ids=(cases[0].case_id,))
    assert len(result["comparison_cases"]) == 1


def test_same_model_context_ablation_is_explicit(tmp_path):
    case = load_dataset(CORPUS).select("development")[0]
    for mode in ("raw", "integrated"):
        client = Client()
        evaluate(CORPUS, tmp_path / mode, client, client.config, case_ids=(case.case_id,), mode=mode)
    runs = [tmp_path / "raw", tmp_path / "integrated"]
    with pytest.raises(ValueError, match="conditions"):
        compare(CORPUS, runs)
    assert compare(CORPUS, runs, ablation=True)["comparison_kind"] == "explicit_context_ablation"


def test_missing_git_records_source_tree_identity(tmp_path, monkeypatch):
    from prometheus.benchmark_v2 import runner

    monkeypatch.setattr(runner, "git_output", lambda arguments: None)
    client = Client()
    case = load_dataset(CORPUS).select("development")[0]
    evaluate(CORPUS, tmp_path / "run", client, client.config, case_ids=(case.case_id,))
    identity = json.loads((tmp_path / "run/identity.json").read_text())
    assert identity["git_commit"] is None
    assert identity["code_identity_method"] == "source-tree-hash"
    assert len(identity["runtime_code_hash"]) == 64
    tracked = json.loads((tmp_path / "run/working-tree-start.json").read_text())
    assert tracked["method"] == "source-tree-hash" and tracked["status"] is None
    assert tracked["code_hash"] == identity["runtime_code_hash"]


def test_runtime_drift_refuses_scoring_and_retains_attempt(tmp_path, monkeypatch):
    from prometheus.benchmark_v2 import runner

    client = Client()
    original = client.chat

    def changed(*args, **kwargs):
        response = original(*args, **kwargs)
        monkeypatch.setattr(runner, "code_identity", lambda: "changed")
        return response

    client.chat = changed
    case = load_dataset(CORPUS).select("development")[0]
    with pytest.raises(ValueError, match="identity"):
        evaluate(CORPUS, tmp_path / "run", client, client.config, case_ids=(case.case_id,))
    assert json.loads((tmp_path / "run/state.json").read_text())["status"] == "failed"
    assert list((tmp_path / "run/results").glob("*.json"))
    assert not list((tmp_path / "run").glob("report-*"))
