# SPDX-License-Identifier: AGPL-3.0-only
"""Optional advisory skill metadata. Content never grants execution authority."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

EVIDENCE_FEATURES = frozenset(
    {
        "api_endpoint",
        "object_path",
        "input_parameter",
        "html_response",
        "url_parameter",
        "auth_required",
        "session_observation",
        "security_headers_observation",
        "sensitive_content_observation",
        "filesystem_parameter",
        "redirect_observation",
        "state_changing_method",
        "technology_observation",
        "static_resource",
        "sql_context",
    }
)


class SkillIntelligenceMetadata(BaseModel):
    """Human-review guidance and applicability, with no command/argument fields."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)
    schema_version: Literal["1.0"] = "1.0"
    content_version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    review_status: Literal["unreviewed", "author_reviewed"] = "unreviewed"
    execution_readiness: Literal["analysis_only"] = "analysis_only"
    relevant_observations: tuple[str, ...] = Field(min_length=1, max_length=12)
    endpoint_patterns: tuple[str, ...] = ()
    parameter_patterns: tuple[str, ...] = ()
    http_methods: tuple[Literal["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"], ...] = ()
    content_types: tuple[str, ...] = ()
    authentication_context: tuple[
        Literal["unknown", "authenticated", "unauthenticated", "comparison_required"], ...
    ] = ()
    detection_triggers: tuple[str, ...] = ()
    required_preconditions: tuple[str, ...] = ()
    supporting_evidence: tuple[str, ...] = ()
    contradicting_evidence: tuple[str, ...] = ()
    false_positive_conditions: tuple[str, ...] = ()
    uncertainty_conditions: tuple[str, ...] = ()
    compatible_capabilities: tuple[str, ...] = ()
    required_activity_classes: tuple[
        Literal["passive_collection", "low_impact_validation", "active_validation"], ...
    ] = ()
    required_permissions: tuple[str, ...] = ()
    required_evidence: tuple[str, ...] = ()
    verification_criteria: tuple[str, ...] = ()
    reporting_guidance: tuple[str, ...] = ()
    mitigation_guidance: tuple[str, ...] = ()
    source_attribution: tuple[str, ...] = ()

    @field_validator("*")
    @classmethod
    def bounded_tuple(cls, value):
        if isinstance(value, tuple):
            if len(value) > 16 or len(set(value)) != len(value):
                raise ValueError("Skill guidance lists must be bounded and unique")
            if any(
                not isinstance(x, str) or not x.strip() or len(x) > 500 or any(ord(c) < 32 for c in x) for x in value
            ):
                raise ValueError("Skill guidance entries must be bounded single-line text")
        return value

    @field_validator("relevant_observations")
    @classmethod
    def known_features(cls, value):
        if not set(value) <= EVIDENCE_FEATURES:
            raise ValueError("Unknown structured evidence feature")
        return value

    @field_validator("compatible_capabilities")
    @classmethod
    def registered_references(cls, value):
        # Reuse the current native verification contracts; no second registry.
        from prometheus.verification.contracts import CONTRACTS

        known = {contract.validator_id for contract in CONTRACTS.values()}
        if not set(value) <= known:
            raise ValueError("Unknown capability reference in advisory skill metadata")
        return value

    @model_validator(mode="after")
    def review_is_explicit(self):
        if self.review_status == "author_reviewed":
            required = (
                "required_preconditions",
                "supporting_evidence",
                "contradicting_evidence",
                "false_positive_conditions",
                "uncertainty_conditions",
                "required_evidence",
                "verification_criteria",
                "reporting_guidance",
                "mitigation_guidance",
                "source_attribution",
            )
            if any(not getattr(self, key) for key in required):
                raise ValueError("Author-reviewed analysis requires complete evidence and editorial guidance")
        return self
