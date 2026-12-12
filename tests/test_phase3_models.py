# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import pytest
from pydantic import ValidationError

from prometheus.config import AnalysisConfig, load_app_config, load_program_config
from prometheus.extraction import Endpoint
from prometheus.models import (
    AnalysisOutput,
    ArtifactRecord,
    Claim,
    EndpointRecord,
    normalize_artifact_url,
)
from prometheus.normalization import canonicalize_endpoint
from prometheus.scope import create_run_snapshot

SCOPE_HASH = "a" * 64


def test_normalized_url_keeps_original_mapping_and_parameter_names() -> None:
    mapping = normalize_artifact_url("https://APP.example.test/a/../profile?user_id=7&api_key=do-not-log#details")

    assert mapping.original_url.endswith("#details")
    assert mapping.normalized_url == ("https://app.example.test/profile?user_id=7&api_key=do-not-log")
    assert mapping.parameter_names == ("user_id", "api_key")
    assert "do-not-log" not in mapping.redacted_url


def test_canonical_artifact_and_endpoint_contracts_are_strict() -> None:
    artifact = ArtifactRecord(
        artifact_id="artifact-1",
        run_id="run-1",
        scope_hash=SCOPE_HASH,
        content_hash="b" * 64,
        original_url="https://app.example.test/profile?id=7",
        normalized_url="https://app.example.test/profile?id=7",
        media_type="text/html",
        size_bytes=20,
        storage_path="example/run/raw/body.raw",
    )
    endpoint = EndpointRecord(
        endpoint_id="endpoint-1",
        run_id="run-1",
        scope_hash=SCOPE_HASH,
        source_artifact_id=artifact.artifact_id,
        source_url="https://app.example.test/",
        original_url="https://app.example.test/profile?id=7",
        normalized_url="https://app.example.test/profile?id=7",
        path="/profile",
        method="GET",
        parameter_names=("id",),
        discovery_method="link",
        confidence="observed",
        in_scope=True,
    )
    assert endpoint.parameter_names == ("id",)
    with pytest.raises(ValidationError):
        ArtifactRecord.model_validate({**artifact.model_dump(), "unexpected": "field"})


def test_endpoint_normalization_records_scope_decision() -> None:
    snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
    endpoint = Endpoint(
        url="https://outside.example.test/api/items?id=7",
        path="/api/items",
        method="GET",
        parameter_names=("id",),
        discovery_method="javascript_fetch",
        source_line=4,
    )
    normalized = canonicalize_endpoint(
        endpoint,
        endpoint_id="endpoint-2",
        run_id="run-2",
        scope_hash=snapshot.scope_hash,
        source_artifact_id="artifact-2",
        source_url="https://app.example.test/app.js",
        snapshot=snapshot,
    )
    assert normalized.in_scope is False
    assert normalized.scope_reason
    assert normalized.normalized_url.startswith("https://outside.example.test/")


def test_analysis_output_cannot_mark_claims_verified_or_add_tools() -> None:
    with pytest.raises(ValidationError):
        Claim(
            claim_id="C-1",
            text="Model says this is proven.",
            chunk_ids=("chunk-1",),
            epistemic_state="verified",
        )
    with pytest.raises(ValidationError):
        AnalysisOutput.model_validate(
            {
                "candidate_detected": True,
                "outcome": "CANDIDATE",
                "title": "Potential access-control gap",
                "vulnerability_type": "IDOR_BOLA",
                "summary": "A synthetic route references an object identifier.",
                "confidence_label": "low",
                "confidence_score": 0.2,
                "confidence_rationale": "Needs authorized test evidence.",
                "claims": [{"claim_id": "C-1", "text": "x", "chunk_ids": ["chunk-1"], "epistemic_state": "inferred"}],
                "missing_evidence": [],
                "tool_call": {"command": "curl"},
            }
        )


def test_analysis_outcomes_are_explicit_and_non_candidates_cannot_be_high_confidence() -> None:
    with pytest.raises(ValidationError):
        AnalysisOutput.model_validate(
            {
                "candidate_detected": False,
                "outcome": "INSUFFICIENT_EVIDENCE",
                "title": "Unresolved source flow",
                "vulnerability_type": "XSS",
                "summary": "The rendering helper is missing.",
                "confidence_label": "high",
                "confidence_score": 0.95,
                "confidence_rationale": "The context is incomplete.",
                "claims": [],
                "missing_evidence": ["Rendering helper"],
            }
        )

    with pytest.raises(ValidationError):
        AnalysisOutput.model_validate(
            {
                "candidate_detected": True,
                "title": "Candidate",
                "vulnerability_type": "IDOR_BOLA",
                "summary": "A candidate is present.",
                "confidence_label": "low",
                "confidence_score": 0.2,
                "confidence_rationale": "Source review only.",
                "claims": [
                    {
                        "claim_id": "C-1",
                        "text": "A source claim.",
                        "chunk_ids": ["chunk-1"],
                        "epistemic_state": "inferred",
                    }
                ],
                "missing_evidence": [],
            }
        )

    with pytest.raises(ValidationError):
        AnalysisOutput.model_validate(
            {
                "candidate_detected": True,
                "outcome": "CANDIDATE",
                "title": "High-confidence source-only candidate",
                "vulnerability_type": "IDOR_BOLA",
                "summary": "No approved verification evidence exists.",
                "confidence_label": "high",
                "confidence_score": 0.99,
                "confidence_rationale": "The source appears suspicious.",
                "claims": [
                    {
                        "claim_id": "C-1",
                        "text": "A source claim.",
                        "chunk_ids": ["chunk-1"],
                        "epistemic_state": "inferred",
                    }
                ],
                "missing_evidence": ["Approved verification"],
            }
        )


def test_analysis_json_schema_excludes_high_confidence() -> None:
    schema = AnalysisOutput.model_json_schema()
    assert schema["properties"]["confidence_label"]["enum"] == ["low", "medium"]


def test_analysis_config_bounds_chunking_and_context() -> None:
    app = load_app_config()
    assert app.analysis.temperature == 0.1
    with pytest.raises(ValidationError):
        AnalysisConfig(chunk_max_tokens=100, chunk_overlap_tokens=100)
