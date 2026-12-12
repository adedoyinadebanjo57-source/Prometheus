# SPDX-License-Identifier: AGPL-3.0-only
"""Policy-selected NIST sequence and honest OWASP WSTG capability mapping."""

from __future__ import annotations

from dataclasses import dataclass

from prometheus.config import ProgramConfig

WSTG_AREAS: tuple[tuple[str, str], ...] = (
    ("information_gathering", "Information Gathering"),
    ("configuration_deployment", "Configuration and Deployment Management"),
    ("identity_management", "Identity Management"),
    ("authentication", "Authentication"),
    ("authorization", "Authorization"),
    ("session_management", "Session Management"),
    ("input_validation", "Input Validation"),
    ("error_handling", "Error Handling"),
    ("weak_cryptography", "Weak Cryptography"),
    ("business_logic", "Business Logic"),
    ("client_side", "Client-side Testing"),
    ("api_testing", "API Testing"),
)

SEQUENCES: dict[str, tuple[str, ...]] = {
    "auto": ("planning", "discovery", "analysis", "validation", "reporting"),
    "full": ("planning", "discovery", "analysis", "validation", "reporting"),
    "discovery": ("planning", "discovery", "analysis", "reporting"),
    "analysis": ("planning", "analysis", "reporting"),
    "validation": ("planning", "validation", "reporting"),
    "report": ("planning", "reporting"),
}


@dataclass(frozen=True, slots=True)
class SequencePlan:
    name: str
    stages: tuple[str, ...]
    selected_areas: tuple[str, ...]
    executable_areas: tuple[str, ...]
    unsupported_areas: tuple[str, ...]
    policy_blocked_areas: tuple[str, ...] = ()


_SUPPORTED_VALIDATORS = ("configuration_deployment", "input_validation")


def build_authorized_sequence_plan(
    program: ProgramConfig,
    *,
    sequence: str = "authorized",
) -> SequencePlan:
    """Choose the supported stages and validators from the frozen policy only."""
    normalized = sequence.strip().lower()
    if normalized not in {"authorized", "auto", "full", "validation"}:
        raise ValueError("authorized sequence must be auto, full, or validation")
    stages = SEQUENCES["validation"] if normalized == "validation" else SEQUENCES["auto"]
    policy = program.execution_policy
    classes = set(program.activity.permitted_classes)
    permitted: set[str] = set()
    if "low_impact_validation" in classes and policy.tools.header_security_observation:
        permitted.add("configuration_deployment")
    if "active_validation" in classes and (
        policy.vulnerability_validation.xss_safe_poc or policy.vulnerability_validation.sqli_non_destructive
    ):
        permitted.add("input_validation")
    unsupported = tuple(area for area, _label in WSTG_AREAS if area not in _SUPPORTED_VALIDATORS)
    return SequencePlan(
        name="authorized" if normalized in {"authorized", "auto"} else normalized,
        stages=stages,
        selected_areas=_SUPPORTED_VALIDATORS,
        executable_areas=tuple(area for area in _SUPPORTED_VALIDATORS if area in permitted),
        unsupported_areas=unsupported,
        policy_blocked_areas=tuple(area for area in _SUPPORTED_VALIDATORS if area not in permitted),
    )


def build_sequence_plan(sequence: str, areas: str = "") -> SequencePlan:
    """Interpret only fixed operator selections; no LLM or free-form tool routing."""
    name = sequence.strip().lower()
    if name not in SEQUENCES:
        raise ValueError(f"unknown sequence {sequence!r}; choose {', '.join(SEQUENCES)}")
    stages = SEQUENCES[name]
    selected = tuple(part.strip().lower().replace("-", "_") for part in areas.split(",") if part.strip())
    if "validation" in stages:
        if not selected:
            raise ValueError("select at least one OWASP WSTG area for validation")
    elif selected:
        raise ValueError("OWASP WSTG areas are only used by a sequence with validation")
    if selected == ("all",):
        selected = tuple(area for area, _ in WSTG_AREAS)
    valid = {area for area, _ in WSTG_AREAS}
    if any(area not in valid for area in selected) or "all" in selected:
        raise ValueError(f"unknown OWASP WSTG area; choose {', '.join(area for area, _ in WSTG_AREAS)}, or all")
    selected_set = set(selected)
    ordered = tuple(area for area, _ in WSTG_AREAS if area in selected_set)
    executable = tuple(area for area in ("configuration_deployment", "input_validation") if area in selected_set)
    return SequencePlan(
        name=name,
        stages=stages,
        selected_areas=ordered,
        executable_areas=executable,
        unsupported_areas=tuple(area for area in ordered if area not in executable),
        policy_blocked_areas=(),
    )
