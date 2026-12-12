# SPDX-License-Identifier: AGPL-3.0-only
"""Small, deterministic validator interface with a read-only HTTP capability."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol
from urllib.parse import parse_qsl, unquote, urlsplit

import httpx

from prometheus.workflow_models import ActionPreview

if TYPE_CHECKING:
    from prometheus.network import ScopeAwareClient


class ValidatorPolicyError(ValueError):
    """Raised when an action exceeds the registered validator's contract."""


@dataclass(frozen=True, slots=True)
class ValidatorSpec:
    validator_id: str
    action_class: str
    methods: tuple[str, ...]
    maximum_requests: int
    possible_side_effects: str
    proof_objective: str
    stop_conditions: tuple[str, ...]


class Validator(Protocol):
    spec: ValidatorSpec

    def validate_preview(self, preview: ActionPreview) -> None: ...

    def dispatch(self, client: ScopeAwareClient, preview: ActionPreview) -> httpx.Response: ...


class BoundedReadOnlyValidator:
    """One explicitly approved GET/HEAD with no body and no redirect following.

    This generic adapter is deliberately narrower than a vulnerability-specific
    proof. It does not provide account credentials, mutate parameters itself,
    execute a payload, or make a callback request.
    """

    spec = ValidatorSpec(
        validator_id="bounded_read_only_http_v1",
        action_class="active_validation",
        methods=("GET", "HEAD"),
        maximum_requests=1,
        possible_side_effects=(
            "An application may assign side effects to GET; the operator must review "
            "the exact URL and program rules before approval."
        ),
        proof_objective=(
            "Capture one in-scope response as evidence for operator review; this adapter "
            "does not independently establish vulnerability impact."
        ),
        stop_conditions=(
            "scope mismatch",
            "request budget exhaustion",
            "HTTP 429",
            "three consecutive server errors",
            "unexpected redirect",
            "sensitive response data",
            "operator cancellation",
        ),
    )

    def validate_preview(self, preview: ActionPreview) -> None:
        if preview.validator_id != self.spec.validator_id:
            raise ValidatorPolicyError("preview names an unsupported validator")
        if preview.action_class != self.spec.action_class:
            raise ValidatorPolicyError("preview action class does not match the validator")
        if preview.method not in self.spec.methods:
            raise ValidatorPolicyError("validator permits only GET or HEAD")
        if preview.request_budget_cost != self.spec.maximum_requests:
            raise ValidatorPolicyError("validator permits exactly one request")
        if preview.body_template is not None:
            raise ValidatorPolicyError("request bodies are not supported by this validator")
        allowed_headers = {"accept", "accept-language", "user-agent"}
        if any(name.casefold() not in allowed_headers for name, _value in preview.headers):
            raise ValidatorPolicyError("preview includes a header outside the read-only allowlist")

    def dispatch(self, client: ScopeAwareClient, preview: ActionPreview) -> httpx.Response:
        self.validate_preview(preview)
        return client.request(preview.method, preview.normalized_url, headers=dict(preview.headers))


class HeaderSecurityObservationValidator(BoundedReadOnlyValidator):
    """One read-only HEAD/GET for operator review of response metadata."""

    spec = ValidatorSpec(
        validator_id="header_security_observation_v1",
        action_class="low_impact_validation",
        methods=("HEAD", "GET"),
        maximum_requests=1,
        possible_side_effects=(
            "A HEAD or GET may have application-specific side effects; the exact URL "
            "and program rules must permit low-impact validation."
        ),
        proof_objective=(
            "Record response metadata for operator review; missing or weak headers "
            "are observations, not verified vulnerabilities."
        ),
        stop_conditions=(
            "scope mismatch",
            "request budget exhaustion",
            "HTTP 429",
            "three consecutive server errors",
            "unexpected redirect",
            "sensitive response data",
            "operator cancellation",
        ),
    )


class InertMarkerXSSValidator(BoundedReadOnlyValidator):
    """Capture one response to an inert text marker; never send script payloads."""

    spec = ValidatorSpec(
        validator_id="inert_marker_xss_v1",
        action_class="active_validation",
        methods=("GET",),
        maximum_requests=1,
        possible_side_effects=(
            "An application may assign side effects to GET; the operator must review "
            "the exact URL and program rules before approval."
        ),
        proof_objective=(
            "Observe whether a non-executable marker appears in one response; this does not "
            "establish script execution or vulnerability impact."
        ),
        stop_conditions=(
            "scope mismatch",
            "request budget exhaustion",
            "HTTP 429",
            "three consecutive server errors",
            "unexpected redirect",
            "sensitive response data",
            "operator cancellation",
        ),
    )

    def validate_preview(self, preview: ActionPreview) -> None:
        super().validate_preview(preview)
        decoded = preview.normalized_url
        for _ in range(3):
            decoded = unquote(decoded)
        parsed = urlsplit(decoded)
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        if not any(
            re.fullmatch(r"(?:SAFE|INERT)_MARKER_[A-Za-z0-9_-]{2,}", value, re.IGNORECASE) for _key, value in pairs
        ):
            raise ValidatorPolicyError("XSS preview requires an inert SAFE_MARKER or INERT_MARKER query value")
        if any(
            not key
            or not re.fullmatch(r"[A-Za-z0-9_.~-]+", key)
            or not value
            or not re.fullmatch(r"[A-Za-z0-9_.~-]+", value)
            for key, value in pairs
        ):
            raise ValidatorPolicyError("XSS preview query must contain inert alphanumeric marker values only")
        if any(not re.fullmatch(r"[A-Za-z0-9_.~-]+", part) for part in parsed.path.split("/") if part):
            raise ValidatorPolicyError("XSS preview path contains characters outside the inert marker contract")
        if re.search(
            r"<|>|['\"();]|javascript\s*:|\bon[a-z]+\s*=|data\s*:\s*text/html|srcdoc",
            decoded,
            re.IGNORECASE,
        ):
            raise ValidatorPolicyError("active script and markup payloads are prohibited; use an inert marker")


class SQLSyntaxProbeValidator(BoundedReadOnlyValidator):
    """One fixed synthetic baseline/control/quote request, with no SQL expressions."""

    spec = ValidatorSpec(
        validator_id="sql_syntax_probe_v1",
        action_class="active_validation",
        methods=("GET", "POST"),
        maximum_requests=1,
        possible_side_effects="Synthetic inputs may affect login counters or application state.",
        proof_objective="Capture bounded SQL syntax-error evidence for differential review.",
        stop_conditions=BoundedReadOnlyValidator.spec.stop_conditions,
    )

    def validate_preview(self, preview: ActionPreview) -> None:
        from prometheus.sqli import validate_sql_fields

        if (
            preview.validator_id != self.spec.validator_id
            or preview.action_class != self.spec.action_class
            or preview.method not in self.spec.methods
            or preview.request_budget_cost != 1
        ):
            raise ValidatorPolicyError("SQL probe preview does not match its contract")
        if preview.headers:
            raise ValidatorPolicyError("SQL probes use no operator-supplied headers")
        parts = urlsplit(preview.normalized_url)
        if preview.method == "POST":
            if parts.query or preview.body_template is None:
                raise ValidatorPolicyError("POST SQL probes require form fields and no URL query")
            validate_sql_fields(preview.body_template)
        else:
            if preview.body_template is not None:
                raise ValidatorPolicyError("GET SQL probe cannot include a body")
            validate_sql_fields(tuple(parse_qsl(parts.query, keep_blank_values=True)))

    def dispatch(self, client: ScopeAwareClient, preview: ActionPreview) -> httpx.Response:
        self.validate_preview(preview)
        return client.request(preview.method, preview.normalized_url, sql_form=preview.body_template)


_DESTRUCTIVE_PAYLOAD_PATTERNS = (
    (
        "destructive SQL DDL/DML",
        re.compile(
            r"\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA|INDEX|VIEW)|TRUNCATE\s+TABLE|"
            r"DELETE\s+FROM|ALTER\s+TABLE|SHUTDOWN|INTO\s+OUTFILE|INTO\s+DUMPFILE|"
            r"LOAD_FILE|XP_CMDSHELL|SP_CONFIGURE)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "destructive OS/filesystem command",
        re.compile(
            r"(?:rm\s+-rf\b|mkfs\b|\bdd\s+if=|:\(\)\s*\{|chmod\s+-R\s+777|\bshutdown\s+-h|\breboot\b|"
            r"\bdel\s+/[fsq]\b|\bformat\s+[a-z]:)",
            re.IGNORECASE,
        ),
    ),
    ("excessive repetition / DoS filler", re.compile(r"(.)\1{1024,}", re.DOTALL)),
)


def check_custom_probe_safety(
    *,
    target_url: str,
    method: str,
    headers: tuple[tuple[str, str], ...] = (),
    body_text: str | None = None,
) -> None:
    """Reject known dangerous patterns; this backstop cannot prove a request safe.

    Application-level state changes cannot be decided by this denylist. Frozen
    policy, exact per-action approval and review of observed effects remain
    mandatory even when no pattern matches.
    """
    decoded = target_url
    for _ in range(3):
        decoded = unquote(decoded)
    surfaces = [decoded]
    if body_text is not None:
        if len(body_text.encode("utf-8")) > 8192:
            raise ValidatorPolicyError("custom probe body exceeds the 8192-byte cap")
        surfaces.append(body_text)
    for _name, value in headers:
        surfaces.append(value)
    for surface in surfaces:
        for label, pattern in _DESTRUCTIVE_PAYLOAD_PATTERNS:
            if pattern.search(surface):
                raise ValidatorPolicyError(f"custom probe rejected due to {label}")
    if method.upper() not in {"GET", "HEAD", "POST", "PUT", "PATCH"}:
        raise ValidatorPolicyError("custom probe permits GET, HEAD, POST, PUT, or PATCH only")


class CustomOperatorProbeValidator:
    """Potentially state-changing Tier 2 request under exact per-action approval.

    This independent Validator protocol implementation is not read-only. It
    retains the existing one-request dispatch and all deterministic controls.
    """

    spec = ValidatorSpec(
        validator_id="custom_operator_probe_v1",
        action_class="active_validation",
        methods=("GET", "HEAD", "POST", "PUT", "PATCH"),
        maximum_requests=1,
        possible_side_effects=(
            "Sends one operator-approved custom HTTP probe which may inspect or alter scoped state."
        ),
        proof_objective="Collect bounded evidence for a targeted hypothesis under human approval.",
        stop_conditions=(
            "scope mismatch",
            "request budget exhaustion",
            "HTTP 429",
            "three consecutive server errors",
            "unexpected redirect",
            "sensitive response data",
            "unexpected application state change",
            "unexpected privilege, ownership or identity change",
            "operator cancellation",
        ),
    )

    def validate_preview(self, preview: ActionPreview) -> None:
        if (
            preview.validator_id != self.spec.validator_id
            or preview.action_class != self.spec.action_class
            or preview.method not in self.spec.methods
            or preview.request_budget_cost != 1
        ):
            raise ValidatorPolicyError("custom probe preview does not match its contract")
        check_custom_probe_safety(
            target_url=preview.normalized_url,
            method=preview.method,
            headers=preview.headers,
            body_text=preview.body_text,
        )

    def dispatch(self, client: ScopeAwareClient, preview: ActionPreview) -> httpx.Response:
        from types import SimpleNamespace

        self.validate_preview(preview)
        body_bytes = preview.body_text.encode("utf-8") if preview.body_text is not None else None
        auth = SimpleNamespace(
            allowed=True,
            validator_id=self.spec.validator_id,
            method=preview.method,
            target_url=preview.normalized_url,
        )
        return client.request(
            preview.method,
            preview.normalized_url,
            headers=dict(preview.headers) or None,
            body=body_bytes,
            content_type=preview.body_content_type,
            validator_id=self.spec.validator_id,
            action_class=self.spec.action_class,
            authorization=auth,
        )
