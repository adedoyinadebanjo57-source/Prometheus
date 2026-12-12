# SPDX-License-Identifier: AGPL-3.0-only
"""Explicit ActionPreview wire formats; never search for a matching hash.

The two unversioned schema fingerprints were retained from genuine pre-19
serializers. Unknown historical schemas need a reviewed format, not a fallback.
These formats describe data integrity only and grant no execution authority.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from typing import Any

LEGACY_SCHEMA = "45c3703ad22de3957153cfed072649f9b5545b9b7b63eb12b7d2fe1e0b758c12"
BODY_SCHEMA = "40f65e69161edadfd8e47f0580274bb2404fb29202b9d85b2d4f45d810e71278"
VERSION_FIELD = "canonicalization_version"
BODY_FIELDS = frozenset({"body_text", "body_content_type"})
COMMON_FIELDS = frozenset(
    {
        "action_id",
        "run_id",
        "finding_id",
        "scope_hash",
        "validator_id",
        "tool_version",
        "tool_schema_hash",
        "action_class",
        "method",
        "normalized_url",
        "headers",
        "body_template",
        "purpose",
        "expected_impact",
        "risk",
        "request_budget_cost",
        "evidence_plan",
        "stop_conditions",
        "created_at",
    }
)


class ActionFormatError(ValueError):
    """Unsupported, incomplete or ambiguous saved action format."""


def identify_record(value: Mapping[str, Any]) -> dict[str, Any]:
    """Identify a single legitimate format from marker, shape and schema pin."""
    data = dict(value)
    version = data.get(VERSION_FIELD)
    supplied_body = set(data) & BODY_FIELDS
    if VERSION_FIELD not in data:
        if not supplied_body and data.get("tool_schema_hash") == LEGACY_SCHEMA:
            version = 1
        elif supplied_body == BODY_FIELDS and data.get("tool_schema_hash") == BODY_SCHEMA:
            version = 2
        else:
            raise ActionFormatError("Unknown or ambiguous unversioned action format")
    if type(version) is not int or version not in {1, 2, 3}:
        raise ActionFormatError("Unsupported action canonicalization version")
    expected = COMMON_FIELDS | (BODY_FIELDS if version >= 2 else frozenset())
    if set(data) - {VERSION_FIELD} != expected:
        raise ActionFormatError("Saved action fields do not match its canonicalization version")
    if version in {1, 2}:
        pin = LEGACY_SCHEMA if version == 1 else BODY_SCHEMA
        if data.get("tool_schema_hash") != pin:
            raise ActionFormatError("Historical action schema fingerprint differs")
    if version == 1 and (
        data.get("method") in {"PUT", "PATCH"} or data.get("validator_id") == "custom_operator_probe_v1"
    ):
        raise ActionFormatError("Legacy actions cannot acquire current request semantics")
    data[VERSION_FIELD] = version
    return data


def read_record(content: str | bytes | bytearray) -> dict[str, Any]:
    """Bound saved JSON and reject duplicate keys before format identification."""
    if len(content.encode("utf-8") if isinstance(content, str) else content) > 50_000:
        raise ActionFormatError("Saved action exceeds its serialization bound")

    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ActionFormatError("Duplicate saved action JSON key")
            result[key] = value
        return result

    value = json.loads(content, object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise ActionFormatError("Saved action must be an object")
    return identify_record(value)


def canonical_hash(value: Mapping[str, Any]) -> str:
    """Preserve historical encodings; bind every current request field and version."""
    data = identify_record(value)
    version = data[VERSION_FIELD]
    excluded = {"action_id", "created_at"}
    if version < 3:
        excluded.add(VERSION_FIELD)
    payload = {key: item for key, item in data.items() if key not in excluded}
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()
