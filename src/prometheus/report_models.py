# SPDX-License-Identifier: AGPL-3.0-only
"""Pydantic contracts for evidence-bound report drafts, checks, and exports."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator, model_validator

from prometheus.knowledge_base.models import KnowledgeCitation


class ReportError(RuntimeError):
    """Raised when a report is invalid, stale, incomplete, or not signed off."""


class ReportModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)


class ReportInputs(ReportModel):
    """Validated, redacted operator context not available in source records."""

    threat_model: str = Field(default="", max_length=2000)
    preconditions: tuple[str, ...] = Field(default=(), max_length=20)
    roles: tuple[str, ...] = Field(default=(), max_length=20)
    test_account_labels: tuple[str, ...] = Field(default=(), max_length=20)
    expected_outcomes: tuple[str, ...] = Field(default=(), max_length=50)
    severity_recommendation: Literal["informational", "low", "medium", "high", "critical"] | None = None
    severity_rationale: str = Field(default="", max_length=2000)
    remediation: tuple[str, ...] = Field(default=(), max_length=30)
    limitations: tuple[str, ...] = Field(default=(), max_length=30)

    @field_validator("preconditions", "roles", "test_account_labels", "expected_outcomes", "remediation", "limitations")
    @classmethod
    def unique_nonempty_values(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        normalized = tuple(value.strip() for value in values)
        if any(not value for value in normalized) or len(set(normalized)) != len(normalized):
            raise ValueError("report lists must contain unique non-empty values")
        return normalized


class ReportReadiness(ReportModel):
    ready_for_signoff: bool
    missing_fields: tuple[str, ...] = ()
    scope_in_scope: bool
    reproducible: bool
    operator_verified: bool
    claims_mapped: bool
    redaction_passed: bool


class ReportEvidence(ReportModel):
    evidence_id: str
    kind: str
    epistemic_state: str
    source_reference: str
    source_url: str | None = None
    request_id: str | None = None
    request_method: str | None = None
    request_url: str | None = None
    response_status: int | None = None
    approval_id: str | None = None
    policy_decision_id: str | None = None
    execution_id: str | None = None
    tool_server: str | None = None
    tool_name: str | None = None
    tool_version: str | None = None
    tool_schema_hash: str | None = None
    execution_status: str | None = None
    excerpt: str | None = None
    redaction_status: Literal["not_required", "redacted", "restricted_unredacted"]


class ReportClaim(ReportModel):
    claim_id: str
    text: str
    epistemic_state: str
    evidence_ids: tuple[str, ...]


class ReportStep(ReportModel):
    number: int = Field(ge=1)
    action: str
    request_details: tuple[str, ...] = ()
    expected_outcome: str
    observed_outcome: str
    evidence_ids: tuple[str, ...] = ()


class ReportDocument(ReportModel):
    report_id: str
    finding_id: str
    run_id: str
    program_id: str
    scope_hash: str
    generated_at: datetime
    draft_status: str
    title: str
    vulnerability_class: str
    component: str
    program_name: str
    affected_target: str
    location: str
    summary: str
    threat_model: str
    preconditions: tuple[str, ...]
    roles: tuple[str, ...]
    test_account_labels: tuple[str, ...]
    reproduction_steps: tuple[ReportStep, ...]
    demonstrated_impact: str
    theoretical_impact: str | None
    evidence: tuple[ReportEvidence, ...]
    evidence_ids: tuple[str, ...]
    claims: tuple[ReportClaim, ...]
    severity_recommendation: str
    severity_rationale: str
    severity_taxonomy_note: str
    remediation: tuple[str, ...]
    scope_authorization_note: str
    limitations: tuple[str, ...]
    missing_information: tuple[str, ...]
    inputs: ReportInputs
    readiness: ReportReadiness
    knowledge_references: tuple[KnowledgeCitation, ...] = ()

    @field_validator("generated_at")
    @classmethod
    def timestamp_is_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("report timestamp must include a timezone")
        return value

    @property
    def content_hash(self) -> str:
        payload = self.model_dump(mode="json", exclude={"report_id", "generated_at", "draft_status"})
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ReportSignoff(ReportModel):
    report_id: str
    report_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    operator_identity_label: str = Field(min_length=1, max_length=120)
    rationale: str = Field(min_length=1, max_length=2000)
    duplicate_review_note: str = Field(min_length=1, max_length=1000)
    scope_confirmed: StrictBool
    reproducibility_confirmed: StrictBool
    duplicate_reviewed: StrictBool
    redaction_reviewed: StrictBool
    signed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @model_validator(mode="after")
    def confirmations_are_affirmative(self) -> ReportSignoff:
        if not all(
            (self.scope_confirmed, self.reproducibility_confirmed, self.duplicate_reviewed, self.redaction_reviewed)
        ):
            raise ValueError("report sign-off requires all four affirmative operator confirmations")
        return self

    @field_validator("signed_at")
    @classmethod
    def signoff_time_is_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("report sign-off timestamp must include a timezone")
        return value


class ReportCheck(ReportModel):
    report_id: str
    status: Literal["draft", "ready", "exported", "stale"]
    content_current: bool
    ready_for_signoff: bool
    missing_fields: tuple[str, ...]
    signed_off: bool


class ReportDraftResult(ReportModel):
    document: ReportDocument
    markdown_path: Path
    json_path: Path


class ReportExport(ReportModel):
    report_id: str
    markdown_path: Path
    json_path: Path
    status: Literal["exported"] = "exported"
