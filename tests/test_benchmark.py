# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import json
import re
from pathlib import Path

import httpx

from prometheus.benchmark import BenchmarkFixture, BenchmarkRunner, load_benchmark_fixtures
from prometheus.config import load_app_config
from prometheus.ollama import OllamaClient

FIXTURE_FILE = Path(__file__).parent / "fixtures" / "phase3_benchmark.json"


def test_phase11_model_cases_reach_the_idor_analysis_skill() -> None:
    from prometheus.chunker import ChunkConfig, chunk_source
    from prometheus.indicators import select_candidate_chunks
    from prometheus.skills import SkillLoader

    fixtures = load_benchmark_fixtures(Path(__file__).parent / "fixtures" / "phase11_model_benchmark.json")
    skill = next(item for item in SkillLoader().load_all() if item.skill_id == "idor")
    assert len(fixtures) == 3
    for fixture in fixtures:
        chunks = chunk_source(fixture.source_id, fixture.text, ChunkConfig()).chunks
        selection = select_candidate_chunks(chunks)
        assert selection.selected_chunks, fixture.fixture_id
        rules = {signal.rule_id for signal in selection.signals}
        assert skill.selection.matches(rules), fixture.fixture_id


def test_all_chat_roles_use_the_same_synthetic_fixture_set_sequentially() -> None:
    app = load_app_config()
    fixtures = load_benchmark_fixtures(FIXTURE_FILE)
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "0.9.0-test"})
        payload = json.loads(request.content)
        requests.append((payload["model"], payload["keep_alive"]))
        prompt = payload["messages"][-1]["content"]
        chunk_id = re.search(r"Chunk ID: ([a-f0-9]+)", prompt).group(1)
        candidate = "FIXTURE_POSITIVE" in prompt
        result = {
            "candidate_detected": candidate,
            "outcome": "CANDIDATE" if candidate else "NO_BUG_FOUND",
            "title": "Synthetic possible issue" if candidate else "No candidate identified",
            "vulnerability_type": "IDOR_BOLA" if candidate else "unknown",
            "summary": "Synthetic analysis only.",
            "confidence_label": "low",
            "confidence_score": 0.2,
            "confidence_rationale": "Fixture output.",
            "claims": (
                [
                    {
                        "claim_id": "C-1",
                        "text": "A synthetic ownership condition appears.",
                        "chunk_ids": [chunk_id],
                        "epistemic_state": "inferred",
                    }
                ]
                if candidate
                else []
            ),
            "missing_evidence": ["Authorized test evidence"] if candidate else [],
        }
        return httpx.Response(
            200,
            json={
                "model": payload["model"],
                "message": {"role": "assistant", "content": json.dumps(result)},
                "prompt_eval_count": 80,
                "eval_count": 25,
                "total_duration": 300000000,
            },
        )

    # Embed fixture identifiers in the source while keeping every fixture synthetic.
    selected = (
        BenchmarkFixture(
            fixture_id=fixtures[0].fixture_id,
            source_id=fixtures[0].source_id,
            text="FIXTURE_POSITIVE\n" + fixtures[0].text,
            expected_candidate=True,
        ),
        BenchmarkFixture(
            fixture_id=fixtures[1].fixture_id,
            source_id=fixtures[1].source_id,
            text="FIXTURE_NEGATIVE\n" + fixtures[1].text,
            expected_candidate=False,
        ),
    )
    client = OllamaClient(app.ollama, _test_transport=httpx.MockTransport(handler))
    try:
        report = BenchmarkRunner(app, client).run(selected)
    finally:
        client.close()

    assert len(report.models) == 3
    expected_fixture_ids = tuple(item.fixture_id for item in selected)
    assert all(item.fixture_ids == expected_fixture_ids for item in report.models)
    assert all(item.valid_json_rate == 1.0 for item in report.models)
    assert all(item.evidence_citation_accuracy == 1.0 for item in report.models)
    assert all(item.recall == 1.0 and item.false_positive_rate == 0.0 for item in report.models)
    assert len(requests) == 6
    assert [model for model, _ in requests] == [
        app.models.chat.primary,
        app.models.chat.primary,
        app.models.chat.fallback,
        app.models.chat.fallback,
        app.models.chat.comparison,
        app.models.chat.comparison,
    ]
    assert all(keep_alive == 0 for _, keep_alive in requests)


def test_fixture_loader_rejects_duplicate_fixture_ids(tmp_path) -> None:
    path = tmp_path / "dupes.json"
    path.write_text(
        json.dumps(
            [
                {"fixture_id": "same", "source_id": "a", "expected_candidate": True, "text": "x"},
                {"fixture_id": "same", "source_id": "b", "expected_candidate": False, "text": "y"},
            ]
        ),
        encoding="utf-8",
    )
    import pytest

    from prometheus.benchmark import BenchmarkFixtureError

    with pytest.raises(BenchmarkFixtureError):
        load_benchmark_fixtures(path)
