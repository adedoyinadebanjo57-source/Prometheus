# SPDX-License-Identifier: AGPL-3.0-only
"""Contracts for deterministic vulnerability verification probes."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

VerdictOutcome = Literal["vulnerable", "not_vulnerable", "inconclusive", "blocked"]
Confidence = Literal["low", "medium", "high"]


@dataclass(frozen=True, slots=True)
class Identity:
    """A resolved test identity. Header values never enter logs or reports."""

    label: str
    headers: tuple[tuple[str, str], ...]


@dataclass(frozen=True, slots=True)
class CallbackProfile:
    """Operator-owned out-of-band callback used to prove server-side execution."""

    base_url: str
    token: str
    poll_url: str | None = None


@dataclass(frozen=True, slots=True)
class ProbeContext:
    skill_id: str
    target_url: str
    method: str = "GET"
    parameter: str | None = None
    identities: tuple[Identity, ...] = ()
    identity_urls: tuple[str, ...] = ()
    callback: CallbackProfile | None = None
    source_text: str | None = None
    fixture_marker: str = ""
    baseline_value: str = "SAFE_BASELINE_A"
    control_value: str = "SAFE_BASELINE_B"
    probe_value: str | None = None
    login_url: str | None = None
    logout_url: str | None = None
    reset_url: str | None = None
    token_field: str | None = None
    documented_routes: tuple[str, ...] = ()
    observed_routes: tuple[str, ...] = ()
    expected_field: str | None = None
    extra: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ProbeRequest:
    label: str
    method: str
    url: str
    headers: tuple[tuple[str, str], ...] = ()
    body: bytes | None = None
    content_type: str | None = None
    identity: str | None = None


@dataclass(frozen=True, slots=True)
class Observation:
    label: str
    status: int | None
    headers: dict[str, str]
    body: str
    elapsed_ms: int = 0
    error: str | None = None
    callback_hits: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return self.error is None and self.status is not None

    @property
    def success(self) -> bool:
        return self.ok and 200 <= (self.status or 0) < 300

    @property
    def denied(self) -> bool:
        return self.ok and (self.status or 0) in {401, 403}

    def header(self, name: str) -> str:
        return self.headers.get(name.casefold(), "")


@dataclass(frozen=True, slots=True)
class VerificationDecision:
    decision_id: str
    allowed: bool
    reason: str
    policy_hash: str
    validator_id: str
    method: str
    target_url: str


@dataclass(frozen=True, slots=True)
class ProbeVerdict:
    skill_id: str
    validator_id: str
    outcome: VerdictOutcome
    confidence: Confidence
    rationale: str
    observations: tuple[Observation, ...] = ()
    missing_inputs: tuple[str, ...] = ()

    @property
    def established(self) -> bool:
        return self.outcome in {"vulnerable", "not_vulnerable"}

    def as_dict(self) -> dict[str, object]:
        return {
            "skill_id": self.skill_id,
            "validator_id": self.validator_id,
            "outcome": self.outcome,
            "confidence": self.confidence,
            "rationale": self.rationale,
            "missing_inputs": list(self.missing_inputs),
            "observations": [
                {
                    "label": item.label,
                    "status": item.status,
                    "elapsed_ms": item.elapsed_ms,
                    "error": item.error,
                    "callback_hits": list(item.callback_hits),
                }
                for item in self.observations
            ],
        }
