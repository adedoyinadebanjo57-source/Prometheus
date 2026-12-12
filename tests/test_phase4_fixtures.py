# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import httpx

from prometheus.analysis import AnalysisEngine
from prometheus.config import load_app_config
from prometheus.models import ArtifactRecord
from prometheus.ollama import OllamaClient
from prometheus.skills import SkillLoader

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "phase4_skill_cases.json"


def test_all_skill_fixtures_return_expected_outcomes_with_traceable_skill_hashes() -> None:
    fixtures = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    app = load_app_config()
    skills = {skill.skill_id: skill for skill in SkillLoader("skills").load_all()}
    by_fixture = {item["fixture_id"]: item for item in fixtures}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "0.9.0-test"})
        payload = json.loads(request.content)
        prompt = payload["messages"][-1]["content"]
        fixture_id = next(identifier for identifier in by_fixture if identifier in prompt)
        fixture = by_fixture[fixture_id]
        chunk_id = re.search(r"Chunk ID: ([a-f0-9]+)", prompt).group(1)
        is_candidate = fixture["expected_outcome"] == "CANDIDATE"
        response = {
            "candidate_detected": is_candidate,
            "outcome": fixture["expected_outcome"],
            "title": f"Synthetic {fixture['skill_id']} review",
            "vulnerability_type": {"idor": "IDOR_BOLA", "ssrf": "SSRF", "xss": "XSS"}[fixture["skill_id"]],
            "summary": "Synthetic fixture classification only.",
            "confidence_label": fixture["expected_confidence"],
            "confidence_score": 0.2,
            "confidence_rationale": "Fixture provides limited source evidence.",
            "claims": (
                [
                    {
                        "claim_id": "C-1",
                        "text": "A synthetic source pattern needs authorized review.",
                        "chunk_ids": [chunk_id],
                        "epistemic_state": "inferred",
                    }
                ]
                if is_candidate
                else []
            ),
            "missing_evidence": ["Authorized, operator-approved evidence"] if is_candidate else [],
        }
        return httpx.Response(
            200,
            json={
                "model": payload["model"],
                "message": {"role": "assistant", "content": json.dumps(response)},
            },
        )

    client = OllamaClient(app.ollama, _test_transport=httpx.MockTransport(handler))
    try:
        engine = AnalysisEngine(app, client)
        for fixture in fixtures:
            body = fixture["text"].encode("utf-8")
            source = ArtifactRecord(
                artifact_id=fixture["fixture_id"],
                run_id=f"run-{fixture['fixture_id']}",
                scope_hash="a" * 64,
                content_hash=hashlib.sha256(body).hexdigest(),
                original_url="https://fixture.example.test/source.txt",
                normalized_url="https://fixture.example.test/source.txt",
                media_type="text/plain",
                size_bytes=len(body),
                storage_path=f"fixtures/{fixture['fixture_id']}.txt",
            )
            result = engine.analyze_source(source, body, skill_id=fixture["skill_id"])
            assert result.status == "analyzed", fixture["fixture_id"]
            assert len(result.records) == 1, fixture["fixture_id"]
            record = result.records[0]
            assert record.output.outcome == fixture["expected_outcome"]
            assert record.skill_id == fixture["skill_id"]
            assert record.skill_version == skills[fixture["skill_id"]].version
            assert record.skill_hash == skills[fixture["skill_id"]].sha256
            if fixture["expected_outcome"] != "CANDIDATE":
                assert record.output.confidence_label != "high"
                assert record.output.claims == ()
    finally:
        client.close()
