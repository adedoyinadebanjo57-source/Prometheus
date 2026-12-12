# SPDX-License-Identifier: AGPL-3.0-only
"""Immutable approval-preview contracts and workflow results."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_serializer, model_validator

from prometheus.action_serialization import (
    BODY_FIELDS,
    ActionFormatError,
    canonical_hash,
    identify_record,
    read_record,
)


def _action_preview_schema_hash() -> str:
    preview_type = globals().get("ActionPreview")
    if preview_type is None:
        raise RuntimeError("action preview schema is not initialized")
    canonical_schema = json.dumps(
        preview_type.model_json_schema(),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical_schema.encode("utf-8")).hexdigest()


class WorkflowContract(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)


class ActionPreview(WorkflowContract):
    canonicalization_version: Literal[1, 2, 3] = 3
    action_id: str = Field(default_factory=lambda: str(uuid.uuid4()), min_length=1)
    run_id: str = Field(min_length=1)
    finding_id: str = Field(min_length=1)
    scope_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    validator_id: Literal[
        "bounded_read_only_http_v1",
        "inert_marker_xss_v1",
        "header_security_observation_v1",
        "sql_syntax_probe_v1",
        "custom_operator_probe_v1",
    ] = "inert_marker_xss_v1"
    tool_version: str = Field(default="prometheus-builtin/0.1", min_length=1, max_length=80)
    tool_schema_hash: str = Field(default_factory=_action_preview_schema_hash, pattern=r"^[0-9a-f]{64}$")
    action_class: Literal["active_validation", "low_impact_validation"] = "active_validation"
    method: Literal["GET", "HEAD", "POST", "PUT", "PATCH"]
    normalized_url: str = Field(min_length=1, max_length=4096)
    headers: tuple[tuple[str, str], ...] = Field(default=(), max_length=10)
    body_template: tuple[tuple[str, str], ...] | None = Field(default=None, max_length=20)
    body_text: str | None = Field(default=None, max_length=8192)
    body_content_type: (
        Literal[
            "application/json",
            "application/x-www-form-urlencoded",
            "text/plain",
        ]
        | None
    ) = None
    purpose: str = Field(min_length=1, max_length=500)
    expected_impact: str = Field(min_length=1, max_length=500)
    risk: str = Field(min_length=1, max_length=1000)
    request_budget_cost: Literal[1] = 1
    evidence_plan: tuple[str, ...] = Field(min_length=1, max_length=20)
    stop_conditions: tuple[str, ...] = Field(min_length=1, max_length=20)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @model_validator(mode="before")
    @classmethod
    def identify_saved_format(cls, value: Any) -> Any:
        # New constructors omit generated identity/timestamp/schema metadata.
        # Complete records must identify one reviewed wire format explicitly.
        if isinstance(value, dict) and {"action_id", "created_at", "tool_schema_hash"} <= set(value):
            return identify_record(value)
        return value

    @classmethod
    def from_record_json(cls, content: str | bytes | bytearray) -> ActionPreview:
        """Read persisted data without filling absent provenance or guessing hashes."""
        return cls.model_validate(read_record(content))

    @model_serializer(mode="wrap")
    def serialize_wire_format(self, handler: Any) -> dict[str, Any]:
        value = handler(self)
        if self.canonicalization_version == 1:
            if self.body_text is not None or self.body_content_type is not None:
                raise ActionFormatError("Legacy actions cannot hide current body fields")
            for key in BODY_FIELDS:
                value.pop(key, None)
        identify_record(value)
        return value

    @model_validator(mode="after")
    def bounded_form_contract(self) -> Self:
        standard_headers = {"accept", "accept-language", "user-agent"}
        if self.validator_id == "custom_operator_probe_v1":
            if self.action_class != "active_validation":
                raise ValueError("custom operator probes require active_validation")
            if self.body_template is not None:
                raise ValueError("custom operator probes use body_text instead of SQL form templates")
            if self.body_text is not None and self.method not in {"POST", "PUT", "PATCH"}:
                raise ValueError("body_text requires POST, PUT, or PATCH")
            if self.body_text is not None and self.body_content_type is None:
                raise ValueError("body_text requires body_content_type")
            if self.body_content_type is not None and self.body_text is None:
                raise ValueError("body_content_type requires body_text")
            from prometheus.probe_contracts import HEADER_ALLOWLIST, SENSITIVE_HEADERS

            allowed_custom = HEADER_ALLOWLIST - SENSITIVE_HEADERS
            for name, _val in self.headers:
                if name.casefold() not in allowed_custom:
                    raise ValueError("custom probe header is disallowed or sensitive")
            return self
        if any(name.casefold() not in standard_headers for name, _val in self.headers):
            raise ValueError("request preview contains a disallowed header")
        if self.method in {"PUT", "PATCH"} or self.body_text is not None or self.body_content_type is not None:
            raise ValueError("PUT/PATCH and custom bodies require custom_operator_probe_v1")
        if self.method == "POST" or self.body_template is not None:
            if self.validator_id != "sql_syntax_probe_v1" or self.method != "POST" or self.body_template is None:
                raise ValueError("only SQL syntax probes support bounded POST forms")
            from prometheus.sqli import validate_sql_fields

            validate_sql_fields(self.body_template)
        return self

    @field_validator("headers")
    @classmethod
    def validate_headers(cls, values: tuple[tuple[str, str], ...]) -> tuple[tuple[str, str], ...]:
        from prometheus.probe_contracts import HEADER_ALLOWLIST, SENSITIVE_HEADERS

        allowed = HEADER_ALLOWLIST - SENSITIVE_HEADERS
        names = [name.casefold() for name, _value in values]
        if len(names) != len(set(names)):
            raise ValueError("request preview headers must be unique")
        if any(name not in allowed for name in names):
            raise ValueError("request preview contains a disallowed header")
        if any(not name or not value or len(value) > 500 or "\r" in value or "\n" in value for name, value in values):
            raise ValueError("request preview headers must have bounded, single-line values")
        return tuple((name.casefold(), value) for name, value in values)

    @field_validator("evidence_plan", "stop_conditions")
    @classmethod
    def unique_nonempty_items(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        normalized = tuple(value.strip() for value in values)
        if any(not value for value in normalized) or len(set(normalized)) != len(normalized):
            raise ValueError("preview lists must contain unique non-empty items")
        return normalized

    @field_validator("created_at")
    @classmethod
    def timezone_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("preview timestamp must include a timezone")
        return value

    @property
    def action_hash(self) -> str:
        return canonical_hash(self.model_dump(mode="json"))


class ActionExecutionResult(WorkflowContract):
    action_id: str
    approval_id: str | None = None
    status: Literal["test_attempted", "blocked"]
    request_id: str | None = None
    response_status: int | None = None
    evidence_ids: tuple[str, ...] = ()
    stop_reason: str | None = None
