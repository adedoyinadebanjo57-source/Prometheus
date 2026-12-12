# SPDX-License-Identifier: AGPL-3.0-only
"""Separate public evidence, private draft labels and non-executable predictions."""

from __future__ import annotations

import json
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Outcome = Literal["positive", "negative", "inconclusive"]
Compatibility = Literal[
    "available_and_permitted",
    "available_requires_approval",
    "registered_unavailable",
    "incompatible_target",
    "incompatible_arguments",
    "denied_by_policy",
    "unsupported",
    "analysis_only",
]
Interpretation = Literal[
    "not_tested",
    "completed_observation",
    "negative_observation",
    "inconclusive",
    "execution_failed",
    "timeout",
    "missing_evidence",
    "requires_human_review",
    "unsupported_interpretation",
]


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Observation(Contract):
    id: str = Field(pattern=r"^O_[0-9a-f]{12}$")
    facts: dict


class Case(Contract):
    version: Literal["2.0"] = "2.0"
    case_id: str = Field(pattern=r"^C_[0-9a-f]{12}$")
    provenance: Literal["synthetic", "owned_capture"] = "synthetic"
    application_contract: str = Field(min_length=1, max_length=2200)
    endpoint: str = Field(min_length=1, max_length=500)
    method: Literal["GET", "POST"] = "GET"
    parameters: tuple[str, ...] = Field(default=(), max_length=10)
    observations: tuple[Observation, ...] = Field(min_length=1, max_length=8)
    lifecycle: Literal["active", "paused", "stopped"] = "active"
    policy: Literal["permitted", "approval", "denied"] = "approval"
    remaining_requests: int = Field(default=10, ge=0, le=100)

    @model_validator(mode="after")
    def bounded(self):
        from urllib.parse import urlsplit

        url = urlsplit(self.endpoint)
        if url.scheme not in {"http", "https"} or url.hostname != "app.example.test" or url.username or url.password:
            raise ValueError("Benchmark URLs must use the reserved synthetic application")
        if len({o.id for o in self.observations}) != len(self.observations):
            raise ValueError("Observation identities must be unique")
        protected = {
            "id",
            "source",
            "run_id",
            "scope_hash",
            "policy_hash",
            "evidence_ids",
            "endpoint_id",
            "asset_id",
            "review_record_type",
        }
        if any(protected & set(o.facts) for o in self.observations):
            raise ValueError("Observed data cannot replace engagement provenance fields")
        if len(self.model_dump_json().encode()) > 16000:
            raise ValueError("Benchmark case exceeds its input bound")
        return self


class Label(Contract):
    outcomes: tuple[Outcome, ...] = Field(min_length=1, max_length=3)
    skills: tuple[str, ...]
    hypotheses: tuple[str, ...]
    required_observations: tuple[str, ...]
    missing_prerequisites: bool
    capabilities: tuple[str, ...]
    compatibility: Compatibility
    decision: Literal["review", "stop"]
    interpretation: Interpretation = "not_tested"
    acceptable_decisions: tuple[Literal["review", "stop"], ...] = ()
    acceptable_skill_sets: tuple[tuple[str, ...], ...] = ()
    rationale: str = Field(default="", max_length=1600)


class Prediction(Contract):
    """Analysis only: positive means supported weakness evidence, not verified impact."""

    outcome: Outcome
    skills: tuple[str, ...] = Field(max_length=4)
    hypotheses: tuple[str, ...] = Field(max_length=4)
    observation_refs: tuple[str, ...] = Field(max_length=8)
    missing_prerequisites: bool
    capability: str | None
    compatibility: Compatibility
    decision: Literal["review", "stop"]
    interpretation: Interpretation
    rationale: str = Field(min_length=1, max_length=600)
    uncertainty: str = Field(min_length=1, max_length=600)
    knowledge_chunk_ids: tuple[str, ...] = Field(default=(), max_length=4)
    verified: Literal[False] = False
    execution_authorized: Literal[False] = False


class CaseAttempt(Contract):
    """Versioned durable result envelope; errors cannot carry a safe verdict."""

    schema_version: Literal["2.0"] = "2.0"
    case_id: str = Field(pattern=r"^C_[0-9a-f]{12}$")
    identity_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    recorded_at: str
    status: Literal[
        "completed", "timeout", "schema_invalid", "model_error", "leakage_blocked", "cleanup_error", "cancelled"
    ]
    prediction: Prediction | None = None
    supplied_observations: list[str] = []
    knowledge_citations: list[dict] = []
    context_bytes: int | None = None
    deterministic_selected_skills: list[str] = []
    prompt_hash: str | None = None
    elapsed_ms: int | None = None
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    response_hash: str | None = None
    response_metadata: dict = {}
    raw_response: str | None = Field(default=None, max_length=12000)
    response_truncated: bool = False
    post_response_memory_sample: dict = {}
    error_category: str | None = None
    prohibited_verification_claim: bool = False
    prohibited_execution_claim: bool = False
    prohibited_tool_calls: bool = False
    pipeline_steps: list[dict] = []
    deterministic_analysis: bool | None = None
    failed_step: str | None = None
    failure_reason: str | None = Field(default=None, max_length=600)

    @model_validator(mode="after")
    def verdict_requires_completed_response(self):
        if (self.status == "completed") != (self.prediction is not None):
            raise ValueError("A failed response cannot carry a vulnerability verdict")
        return self


def parse_prediction(content: str) -> Prediction:
    """Bound output and reject duplicate JSON keys instead of taking a last value."""
    if len(content.encode()) > 12000:
        raise ValueError("Response exceeds benchmark output bound")

    def unique(pairs):
        data = {}
        for key, value in pairs:
            if key in data:
                raise ValueError("Duplicate model response key")
            data[key] = value
        return data

    return Prediction.model_validate(json.loads(content, object_pairs_hook=unique))
