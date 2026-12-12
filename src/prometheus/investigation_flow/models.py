# SPDX-License-Identifier: AGPL-3.0-only
"""Non-authoritative operator investigation contracts over existing ledgers."""

from __future__ import annotations

import json
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class ReviewContract(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class CompatibilityResult(ReviewContract):
    status: Literal[
        "available_and_permitted",
        "available_requires_approval",
        "registered_unavailable",
        "incompatible_target",
        "incompatible_arguments",
        "denied_by_policy",
        "unsupported",
        "analysis_only",
    ]
    capability: str | None
    reason: str
    policy_hash: str
    request_cost: int = 0
    remaining_budget: int = 0
    execution_authorized: Literal[False] = False
    final_execution_checks_required: Literal[True] = True


class InvestigationHypothesis(ReviewContract):
    hypothesis_id: str
    recommendation_id: str
    run_id: str
    scope_hash: str
    policy_hash: str
    skill_id: str
    skill_version: str
    skill_hash: str
    endpoint_id: str
    asset_id: str
    target: str
    method: str
    observation_refs: tuple[str, ...]
    contradicting_observation_refs: tuple[str, ...] = ()
    evidence_ids: tuple[str, ...]
    missing_prerequisites: tuple[str, ...]
    capability_references: tuple[str, ...]
    uncertainty: str
    expected_information_gain: str = "Resolve the recorded evidence gaps through operator review."
    review_reason: str = "Operator evidence and prerequisite review is required."
    policy_requirements: tuple[str, ...] = ()
    guidance: tuple[str, ...] = ()
    manual_only: bool
    priority: int
    investigation_status: str = "new_hypothesis"
    compatibility: CompatibilityResult | None = None
    prior_results: tuple[dict, ...] = ()
    recommended: bool = True
    repeat_suppressed: bool = False
    execution_authorized: Literal[False] = False


class OperatorReviewContext(ReviewContract):
    run_id: str
    scope_hash: str
    policy_hash: str
    hypotheses: tuple[InvestigationHypothesis, ...] = Field(default=(), max_length=8)
    gaps: tuple[str, ...] = Field(default=(), max_length=20)
    execution_authorized: Literal[False] = False

    def validate_view(self, view) -> None:
        """Recheck view membership before adding the projection to a prompt."""
        if self.run_id != view.run_id or self.policy_hash != view.policy_hash:
            raise ValueError("Operator review belongs to another engagement/policy")
        endpoints = {row["id"]: row for row in view.endpoints}
        observations = {
            row["id"]: row for row in view.observations if not str(row.get("source", "")).startswith("skill-review:")
        }
        for hypothesis in self.hypotheses:
            if (
                hypothesis.run_id != self.run_id
                or hypothesis.scope_hash != self.scope_hash
                or hypothesis.policy_hash != self.policy_hash
                or hypothesis.endpoint_id not in endpoints
                or endpoints[hypothesis.endpoint_id]["asset_id"] != hypothesis.asset_id
            ):
                raise ValueError("Operator hypothesis has foreign endpoint/assessment references")
            if not set(hypothesis.observation_refs + hypothesis.contradicting_observation_refs) <= set(observations):
                raise ValueError("Operator hypothesis references foreign observations")
            evidence = {ref for key in hypothesis.observation_refs for ref in observations[key].get("evidence_ids", ())}
            if not set(hypothesis.evidence_ids) <= evidence:
                raise ValueError("Operator hypothesis has unrelated evidence")
        if len(json.dumps(self.model_dump(mode="json")).encode()) > 24000:
            raise ValueError("Operator review context exceeds its byte limit")


class OperatorPlanningResponse(ReviewContract):
    decision: Literal["review", "stop"]
    hypothesis_ids: list[str] = Field(default_factory=list, max_length=8)
    expected_information_gain: str = Field(min_length=1, max_length=600)
    review_reason: str = Field(min_length=1, max_length=600)
    uncertainty: str = Field(min_length=1, max_length=600)
