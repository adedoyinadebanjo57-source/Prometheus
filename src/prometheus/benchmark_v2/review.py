# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only human-review readiness and exposure accounting, never certification.

Operator-trusted identities are external attestations. Structural validation
cannot prove that a human, rather than a model, supplied a judgement. No function
here changes draft labels, review records, model inputs or historical results.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import Field, StrictBool, field_validator

from prometheus.benchmark_v2.corpus import Dataset, read_json, safe_file
from prometheus.benchmark_v2.experiments import Experiment
from prometheus.benchmark_v2.models import Contract, Label


class ReviewIntegrityError(ValueError):
    """A review or exposure record does not belong to the frozen inputs."""


class ReviewProvenanceError(ValueError):
    """Independent-human provenance is incomplete, duplicated or conflicting."""


class HumanReviewer(Contract):
    reviewer_id: str = Field(min_length=1, max_length=120)
    actor_type: Literal["human"]
    qualified: StrictBool
    identity_reference: str = Field(min_length=1, max_length=500)
    authored_cases: tuple[str, ...] = ()

    @field_validator("reviewer_id", "identity_reference")
    @classmethod
    def nonblank(cls, value: str) -> str:
        if not value.strip():
            raise ReviewProvenanceError("Human reviewer identity provenance is blank")
        return value


class HumanReview(Contract):
    review_id: str = Field(min_length=1, max_length=120)
    reviewer_id: str = Field(min_length=1, max_length=120)
    dataset_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    case_id: str = Field(pattern=r"^C_[0-9a-f]{12}$")
    case_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    reviewed_at: datetime
    blind_to_author_labels: Literal[True]
    blind_to_model_outputs: Literal[True]
    independence_attested: Literal[True]
    judgement: Label
    contradicting_observations: tuple[str, ...] = Field(default=(), max_length=8)
    leakage_objections: tuple[str, ...] = Field(default=(), max_length=20)
    technical_assessment: Literal["supported", "correction_needed", "uncertain"]

    @field_validator("blind_to_author_labels", "blind_to_model_outputs", "independence_attested", mode="before")
    @classmethod
    def explicit_attestation(cls, value: Any) -> bool:
        if value is not True:
            raise ReviewProvenanceError("Independent review requires explicit boolean attestations")
        return True

    @field_validator("reviewed_at")
    @classmethod
    def aware(cls, value: datetime) -> datetime:
        if value.utcoffset() is None:
            raise ReviewProvenanceError("Human review timestamp requires a timezone")
        return value


class Adjudication(Contract):
    case_id: str = Field(pattern=r"^C_[0-9a-f]{12}$")
    review_ids: tuple[str, ...] = Field(min_length=2, max_length=20)
    adjudicator_id: str = Field(min_length=1, max_length=120)
    judgement: Label
    rationale: str = Field(min_length=1, max_length=2000)
    provenance_reference: str = Field(min_length=1, max_length=500)
    adjudicated_at: datetime
    disposition: Literal["accept", "revise", "exclude"] = "accept"

    @field_validator("adjudicated_at")
    @classmethod
    def aware(cls, value: datetime) -> datetime:
        return HumanReview.aware(value)


class ReviewPacket(Contract):
    version: Literal["1.0"]
    dataset_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    reviewers: tuple[HumanReviewer, ...] = Field(max_length=500)
    reviews: tuple[HumanReview, ...] = Field(max_length=400)
    adjudications: tuple[Adjudication, ...] = Field(max_length=200)


def _judgement(value: Label) -> tuple:
    """Compare semantic sets independently of order and free-text phrasing."""
    fields = ("outcomes", "skills", "hypotheses", "required_observations", "capabilities", "acceptable_decisions")
    return tuple(tuple(sorted(set(getattr(value, name)))) for name in fields) + (
        value.missing_prerequisites,
        value.compatibility,
        value.decision,
        value.interpretation,
        tuple(sorted(tuple(sorted(set(item))) for item in value.acceptable_skill_sets)),
    )


def review_status(
    dataset: Dataset,
    packet: dict | ReviewPacket | None = None,
    *,
    trusted_reviewers: frozenset[str] = frozenset(),
    author_ids: frozenset[str] = frozenset(),
) -> dict:
    """Validate attestations and adjudication; never approve or relabel a corpus."""
    cases = {case.case_id: case for case in dataset.cases}
    if packet is None:
        pending = read_json(safe_file(dataset.root, "review/pending.json"))
        if (
            set(pending) != {"independent_reviewers", "case_reviews", "source_manifest_sha256"}
            or pending["source_manifest_sha256"] != dataset.manifest_hash
            or set(pending["case_reviews"]) != set(cases)
        ):
            raise ReviewIntegrityError("Pending-review checkpoint differs from the corpus")
        if pending["independent_reviewers"] or any(
            set(row) != {"reviews", "adjudication"} or row["reviews"] or row["adjudication"] != "pending"
            for row in pending["case_reviews"].values()
        ):
            raise ReviewProvenanceError(
                "Existing nonempty reviewer records require explicit typed provenance validation"
            )
        return {
            "completed_cases": 0,
            "pending_cases": len(cases),
            "disagreements": 0,
            "independently_certified": False,
            "status": "independent_human_review_pending",
        }
    data = packet if isinstance(packet, ReviewPacket) else ReviewPacket.model_validate(packet)
    if data.dataset_hash != dataset.manifest_hash:
        raise ReviewIntegrityError("Review packet belongs to another dataset identity")
    roster = {person.reviewer_id: person for person in data.reviewers}
    if len(roster) != len(data.reviewers) or not trusted_reviewers <= set(roster):
        raise ReviewProvenanceError("Reviewer identities are duplicate or absent from the roster")
    grouped: dict[str, list[HumanReview]] = {}
    review_ids: set[str] = set()
    pairs: set[tuple[str, str]] = set()
    for review in data.reviews:
        person = roster.get(review.reviewer_id)
        if (
            person is None
            or not person.qualified
            or review.reviewer_id in author_ids
            or review.case_id in person.authored_cases
            or not review.judgement.rationale.strip()
        ):
            raise ReviewProvenanceError("Reviewer is unavailable, unqualified or an author of the case")
        if review.review_id in review_ids or (review.case_id, review.reviewer_id) in pairs:
            raise ReviewProvenanceError("A reviewer cannot supply duplicate independent judgements")
        review_ids.add(review.review_id)
        pairs.add((review.case_id, review.reviewer_id))
        if (
            review.case_id not in cases
            or review.dataset_hash != dataset.manifest_hash
            or review.case_hash != dataset.manifest["files"][f"cases/{review.case_id}.json"]
        ):
            raise ReviewIntegrityError("Human review differs from the frozen case or corpus")
        observed = {item.id for item in cases[review.case_id].observations}
        if not set(review.judgement.required_observations + review.contradicting_observations) <= observed:
            raise ReviewIntegrityError("Human judgement references unrelated evidence")
        grouped.setdefault(review.case_id, []).append(review)
    adjudications = {item.case_id: item for item in data.adjudications}
    if len(adjudications) != len(data.adjudications):
        raise ReviewProvenanceError("Case adjudication is duplicated")
    completed: set[str] = set()
    revised: set[str] = set()
    excluded: set[str] = set()
    disagreements = 0
    for case_id, reviews in grouped.items():
        differing = (
            len(
                {
                    (
                        _judgement(review.judgement),
                        review.technical_assessment,
                        tuple(sorted(review.leakage_objections)),
                    )
                    for review in reviews
                }
            )
            > 1
        )
        disagreements += differing
        decision = adjudications.get(case_id)
        if decision is None:
            continue
        human = roster.get(decision.adjudicator_id)
        reviewers = {review.reviewer_id for review in reviews}
        if (
            human is None
            or not human.qualified
            or decision.adjudicator_id in author_ids
            or case_id in human.authored_cases
            or len(reviews) < 2
            or len(set(decision.review_ids)) != len(decision.review_ids)
            or set(decision.review_ids) != {review.review_id for review in reviews}
            or decision.adjudicated_at < max(review.reviewed_at for review in reviews)
        ):
            raise ReviewProvenanceError("Adjudication lacks complete independent review provenance")
        # A reviewer may record consensus; a dispute needs a distinct adjudicator.
        changes_judgement = any(_judgement(review.judgement) != _judgement(decision.judgement) for review in reviews)
        if (differing or changes_judgement) and decision.adjudicator_id in reviewers:
            raise ReviewProvenanceError("A disputed case needs a separate human adjudicator")
        if not set(decision.judgement.required_observations) <= {o.id for o in cases[case_id].observations}:
            raise ReviewIntegrityError("Adjudication references unrelated evidence")
        if reviewers | {decision.adjudicator_id} <= trusted_reviewers:
            completed.add(case_id)
            if decision.disposition == "revise":
                revised.add(case_id)
            if decision.disposition == "exclude":
                excluded.add(case_id)
    if set(adjudications) - set(grouped):
        raise ReviewProvenanceError("Adjudication has no underlying human reviews")
    return {
        "completed_cases": len(completed),
        "pending_cases": len(cases) - len(completed),
        "disagreements": disagreements,
        "independently_certified": False,
        "revised_cases_requiring_new_dataset": len(revised),
        "excluded_cases": len(excluded),
        "status": "operator_trusted_human_attestations_checked",
        "limitation": "Software checks structure and operator-declared trust; it cannot authenticate human identity or certify ground truth.",
    }


def exposure_status(dataset: Dataset, runs: list[Path]) -> dict:
    """Conservatively count attempted prompt exposures; never claim a reused blind set."""
    cases = {case.case_id for case in dataset.cases}
    exposed: set[str] = set()
    for path in runs:
        identity = read_json(Path(path) / "identity.json")
        if (
            identity.get("dataset_manifest") != dataset.manifest_hash
            or not set(identity.get("selected_cases", ())) <= cases
        ):
            raise ReviewIntegrityError("Exposure experiment belongs to another corpus")
        experiment = Experiment.resume(path, identity, read_only=True)
        exposed.update(key for key, row in experiment.records.items() if row.get("prompt_hash"))
    holdout = {case.case_id for case in dataset.select("holdout")}
    return {
        "exposed_cases": len(exposed),
        "exposed_holdout_cases": len(exposed & holdout),
        "blind_holdout_cases": len(holdout - exposed),
        "case_ids": sorted(exposed),
        "interpretation": "Timeout/error attempts with a prompt hash are conservatively treated as possibly exposed.",
    }
