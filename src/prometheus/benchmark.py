# SPDX-License-Identifier: AGPL-3.0-only
"""Sequential, same-fixture evaluation for configured chat model roles."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from prometheus.analysis import AnalysisEngine
from prometheus.config import AppConfig
from prometheus.models import ArtifactRecord
from prometheus.ollama import OllamaClient, OllamaError


class BenchmarkFixtureError(ValueError):
    pass


class BenchmarkFixture(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    fixture_id: str = Field(min_length=1, max_length=100)
    source_id: str = Field(min_length=1, max_length=100)
    expected_candidate: bool
    text: str = Field(min_length=1, max_length=500_000)


class BenchmarkCaseResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    fixture_id: str
    expected_candidate: bool
    predicted_candidate: bool | None
    valid_output: bool
    citation_accuracy: float
    latency_ms: int | None = None
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    error: str | None = None


class ModelBenchmarkReport(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    role: Literal["primary", "fallback", "comparison"]
    model_name: str
    ollama_versions: tuple[str, ...]
    fixture_ids: tuple[str, ...]
    valid_json_rate: float
    evidence_citation_accuracy: float
    recall: float | None
    false_positive_rate: float | None
    mean_latency_ms: float | None
    total_prompt_tokens: int
    total_completion_tokens: int
    cases: tuple[BenchmarkCaseResult, ...]


class BenchmarkReport(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    benchmark_id: str
    fixture_set_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    fixture_ids: tuple[str, ...]
    created_at: datetime
    models: tuple[ModelBenchmarkReport, ...]


def load_benchmark_fixtures(path: str | Path) -> tuple[BenchmarkFixture, ...]:
    try:
        payload = json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
        if not isinstance(payload, list) or not payload:
            raise BenchmarkFixtureError("benchmark fixture file must contain a non-empty JSON list")
        fixtures = tuple(BenchmarkFixture.model_validate(item) for item in payload)
    except BenchmarkFixtureError:
        raise
    except Exception as exc:
        raise BenchmarkFixtureError(f"invalid benchmark fixtures: {exc}") from exc
    ids = [fixture.fixture_id for fixture in fixtures]
    sources = [fixture.source_id for fixture in fixtures]
    if len(ids) != len(set(ids)):
        raise BenchmarkFixtureError("benchmark fixture IDs must be unique")
    if len(sources) != len(set(sources)):
        raise BenchmarkFixtureError("benchmark source IDs must be unique")
    return fixtures


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise BenchmarkFixtureError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


class BenchmarkRunner:
    def __init__(self, app_config: AppConfig, ollama: OllamaClient) -> None:
        self.app_config = app_config
        self.ollama = ollama

    def run(self, fixtures: tuple[BenchmarkFixture, ...] | list[BenchmarkFixture]) -> BenchmarkReport:
        selected = tuple(fixtures)
        if not selected:
            raise BenchmarkFixtureError("at least one benchmark fixture is required")
        if len({fixture.fixture_id for fixture in selected}) != len(selected):
            raise BenchmarkFixtureError("benchmark fixture IDs must be unique")
        engine = AnalysisEngine(self.app_config, self.ollama)
        roles: tuple[Literal["primary", "fallback", "comparison"], ...] = ("primary", "fallback", "comparison")
        model_reports: list[ModelBenchmarkReport] = []
        fixture_ids = tuple(fixture.fixture_id for fixture in selected)
        for role in roles:
            model_name = engine._model_for_role(role)
            cases: list[BenchmarkCaseResult] = []
            versions: set[str] = set()
            latencies: list[int] = []
            prompt_tokens = 0
            completion_tokens = 0
            for fixture in selected:
                content = fixture.text.encode("utf-8")
                source = ArtifactRecord(
                    artifact_id=fixture.source_id,
                    run_id=f"benchmark-{fixture.fixture_id}",
                    scope_hash="0" * 64,
                    content_hash=hashlib.sha256(content).hexdigest(),
                    original_url=f"https://fixture.example.test/{fixture.fixture_id}",
                    normalized_url=f"https://fixture.example.test/{fixture.fixture_id}",
                    media_type="text/plain",
                    size_bytes=len(content),
                    storage_path=f"fixtures/{fixture.source_id}.txt",
                )
                try:
                    execution = engine.analyze_source(source, content, role=role, allow_fallback=False)
                    records = execution.records
                    predicted = any(record.output.candidate_detected for record in records)
                    valid = execution.status == "analyzed" and bool(records)
                    references = [
                        chunk_id for record in records for claim in record.output.claims for chunk_id in claim.chunk_ids
                    ]
                    known_ids = {chunk_id for record in records for chunk_id in record.source_chunk_ids}
                    citation_accuracy = (
                        sum(chunk_id in known_ids for chunk_id in references) / len(references) if references else 1.0
                    )
                    for record in records:
                        versions.add(record.ollama_version)
                        latencies.append(record.latency_ms)
                        prompt_tokens += record.prompt_tokens or 0
                        completion_tokens += record.completion_tokens or 0
                    cases.append(
                        BenchmarkCaseResult(
                            fixture_id=fixture.fixture_id,
                            expected_candidate=fixture.expected_candidate,
                            predicted_candidate=predicted if valid else None,
                            valid_output=valid,
                            citation_accuracy=citation_accuracy,
                            latency_ms=sum(record.latency_ms for record in records) if records else None,
                            prompt_tokens=sum(record.prompt_tokens or 0 for record in records) if records else None,
                            completion_tokens=sum(record.completion_tokens or 0 for record in records)
                            if records
                            else None,
                        )
                    )
                except (OllamaError, RuntimeError, ValueError) as exc:
                    cases.append(
                        BenchmarkCaseResult(
                            fixture_id=fixture.fixture_id,
                            expected_candidate=fixture.expected_candidate,
                            predicted_candidate=None,
                            valid_output=False,
                            citation_accuracy=0.0,
                            error=f"{type(exc).__name__}: {exc}"[:500],
                        )
                    )
            valid_count = sum(case.valid_output for case in cases)
            positives = [case for case in cases if case.expected_candidate]
            negatives = [case for case in cases if not case.expected_candidate]
            true_positives = sum(case.valid_output and case.predicted_candidate is True for case in positives)
            false_positives = sum(case.valid_output and case.predicted_candidate is True for case in negatives)
            citation_values = [case.citation_accuracy for case in cases if case.valid_output]
            model_reports.append(
                ModelBenchmarkReport(
                    role=role,
                    model_name=model_name,
                    ollama_versions=tuple(sorted(versions)),
                    fixture_ids=fixture_ids,
                    valid_json_rate=valid_count / len(cases),
                    evidence_citation_accuracy=(
                        sum(citation_values) / len(citation_values) if citation_values else 0.0
                    ),
                    recall=(true_positives / len(positives) if positives else None),
                    false_positive_rate=(false_positives / len(negatives) if negatives else None),
                    mean_latency_ms=(sum(latencies) / len(latencies) if latencies else None),
                    total_prompt_tokens=prompt_tokens,
                    total_completion_tokens=completion_tokens,
                    cases=tuple(cases),
                )
            )
        fixture_manifest = json.dumps(
            [
                {
                    "fixture_id": item.fixture_id,
                    "source_id": item.source_id,
                    "expected_candidate": item.expected_candidate,
                    "source_hash": hashlib.sha256(item.text.encode("utf-8")).hexdigest(),
                }
                for item in selected
            ],
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return BenchmarkReport(
            benchmark_id=hashlib.sha256(fixture_manifest).hexdigest()[:24],
            fixture_set_hash=hashlib.sha256(fixture_manifest).hexdigest(),
            fixture_ids=fixture_ids,
            created_at=datetime.now(UTC),
            models=tuple(model_reports),
        )
