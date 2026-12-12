# SPDX-License-Identifier: AGPL-3.0-only
"""Strict, canonical contracts for parsed recon and advisory analysis data."""

from __future__ import annotations

import codecs
from datetime import UTC, datetime
from typing import Literal
from urllib.parse import parse_qsl, urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from prometheus.knowledge_base.models import KnowledgeCitation
from prometheus.scope import redact_url_for_log


class ContractModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)


class NormalizedURLMapping(ContractModel):
    original_url: str
    normalized_url: str
    redacted_url: str
    parameter_names: tuple[str, ...] = ()


class ArtifactRecord(ContractModel):
    artifact_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    scope_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    content_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    original_url: str
    normalized_url: str
    media_type: str | None = None
    encoding: str = "utf-8"
    size_bytes: int = Field(ge=0)
    storage_path: str = Field(min_length=1)
    retrieved_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    parent_artifact_id: str | None = None

    @field_validator("retrieved_at")
    @classmethod
    def timestamp_has_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("retrieved_at must include a timezone")
        return value

    @field_validator("encoding")
    @classmethod
    def supported_encoding(cls, value: str) -> str:
        try:
            return codecs.lookup(value).name
        except LookupError as exc:
            raise ValueError("artifact encoding is unsupported") from exc


class EndpointRecord(ContractModel):
    endpoint_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    scope_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    source_artifact_id: str | None = None
    source_url: str
    original_url: str
    normalized_url: str
    path: str = Field(min_length=1)
    method: Literal["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"] | None
    parameter_names: tuple[str, ...] = ()
    discovery_method: str = Field(min_length=1)
    confidence: Literal["observed", "inferred", "low", "medium", "high"]
    in_scope: bool
    scope_reason: str | None = None
    source_line: int | None = Field(default=None, ge=1)
    source_byte: int | None = Field(default=None, ge=0)

    @field_validator("parameter_names")
    @classmethod
    def parameter_names_are_unique(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if len(set(values)) != len(values):
            raise ValueError("endpoint parameter names must be unique")
        if any(not value for value in values):
            raise ValueError("endpoint parameter names cannot be empty")
        return values

    @model_validator(mode="after")
    def scope_reason_matches_decision(self) -> EndpointRecord:
        if self.in_scope and self.scope_reason:
            raise ValueError("in-scope endpoint cannot include a block reason")
        if not self.in_scope and not self.scope_reason:
            raise ValueError("out-of-scope endpoint requires a scope decision reason")
        return self


class Claim(ContractModel):
    claim_id: str = Field(min_length=1, max_length=40)
    text: str = Field(min_length=1, max_length=2000)
    chunk_ids: tuple[str, ...] = Field(min_length=1, max_length=20)
    epistemic_state: Literal["observed", "inferred"]


class AnalysisOutput(ContractModel):
    """LLM response shape. It intentionally contains no verified/finding state or tools."""

    candidate_detected: bool
    outcome: Literal["CANDIDATE", "NO_BUG_FOUND", "INSUFFICIENT_EVIDENCE"]
    title: str = Field(min_length=1, max_length=240)
    vulnerability_type: str = Field(min_length=1, max_length=80)
    summary: str = Field(min_length=1, max_length=4000)
    confidence_label: Literal["low", "medium"]
    confidence_score: float = Field(ge=0, le=1)
    confidence_rationale: str = Field(min_length=1, max_length=2000)
    claims: tuple[Claim, ...] = Field(max_length=20)
    missing_evidence: tuple[str, ...] = Field(max_length=50)

    @model_validator(mode="after")
    def candidate_has_claims(self) -> AnalysisOutput:
        if self.candidate_detected != (self.outcome == "CANDIDATE"):
            raise ValueError("candidate_detected must agree with the structured analysis outcome")
        if self.candidate_detected and not self.claims:
            raise ValueError("a detected candidate must include at least one source-grounded claim")
        if not self.candidate_detected and self.claims:
            raise ValueError("a no-candidate response cannot include vulnerability claims")
        return self


class AnalysisRecord(ContractModel):
    analysis_id: str
    run_id: str | None
    scope_hash: str | None
    source_artifact_id: str | None
    source_chunk_ids: tuple[str, ...]
    indicator_signal_ids: tuple[str, ...]
    model_role: Literal["primary", "fallback", "comparison"]
    model_name: str
    ollama_version: str
    latency_ms: int = Field(ge=0)
    prompt_tokens: int | None = Field(default=None, ge=0)
    completion_tokens: int | None = Field(default=None, ge=0)
    prompt_version: str
    prompt_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    skill_id: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,39}$")
    skill_version: str = Field(pattern=r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$")
    skill_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    knowledge_citations: tuple[KnowledgeCitation, ...] = ()
    status: Literal["candidate", "no_candidate"]
    output: AnalysisOutput
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @model_validator(mode="after")
    def status_matches_output(self) -> AnalysisRecord:
        expected = "candidate" if self.output.candidate_detected else "no_candidate"
        if self.status != expected:
            raise ValueError("analysis status is derived from validated advisory output")
        return self


CanonicalArtifact = ArtifactRecord
CanonicalEndpoint = EndpointRecord


def normalize_artifact_url(value: str) -> NormalizedURLMapping:
    from prometheus.scope import normalize_url

    normalized = normalize_url(value)
    names = tuple(dict.fromkeys(name for name, _ in parse_qsl(urlsplit(normalized.url).query, keep_blank_values=True)))
    return NormalizedURLMapping(
        original_url=value,
        normalized_url=normalized.url,
        redacted_url=redact_url_for_log(normalized.url),
        parameter_names=names,
    )
