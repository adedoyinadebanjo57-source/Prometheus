# SPDX-License-Identifier: AGPL-3.0-only
"""Display-only Tier 2 risk notices; never mutate a request or grant authority."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qsl

from prometheus.redaction import redact_phone_numbers, redact_sensitive_text
from prometheus.workflow_models import ActionPreview

_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_FIELD = re.compile(r"""["']?([A-Za-z_][A-Za-z0-9_.\[\]-]{0,79})["']?\s*[:=]""")
_EMAIL = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)


def _words(name: str) -> set[str]:
    return set(re.sub(r"[^a-z0-9]+", "_", _CAMEL.sub("_", name).casefold()).strip("_").split("_"))


def _secret_key(name: str) -> bool:
    compact = re.sub(r"[^a-z0-9]", "", name.casefold())
    return (
        any(
            key in compact
            for key in (
                "password",
                "passwd",
                "credential",
                "secret",
                "token",
                "authorization",
                "cookie",
                "apikey",
                "sessionid",
            )
        )
        or compact == "pwd"
    )


def _json_body(body: str) -> Any:
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        return None


def _body_fields(preview: ActionPreview) -> set[str]:
    body = preview.body_text or ""
    if preview.body_content_type == "application/x-www-form-urlencoded":
        try:
            return {name for name, _ in parse_qsl(body, keep_blank_values=True, max_num_fields=256)}
        except ValueError:
            # This is an advisory warning heuristic, never argument validation.
            pass
    parsed = _json_body(body)
    if isinstance(parsed, (dict, list)):
        fields: set[str] = set()
        pending = [parsed]
        while pending:
            item = pending.pop()
            if isinstance(item, dict):
                fields.update(item)
                pending.extend(value for value in item.values() if isinstance(value, (dict, list)))
            else:
                pending.extend(value for value in item if isinstance(value, (dict, list)))
        return fields
    return {match.group(1) for match in _FIELD.finditer(body)}


def custom_probe_warnings(preview: ActionPreview) -> tuple[str, ...]:
    """Describe possible side effects; absence of a heuristic match proves nothing."""
    if preview.validator_id != "custom_operator_probe_v1":
        return ()
    warnings = [
        "CAUTION: Tier 2 custom probes are potentially state-changing, including GET. "
        "Review the exact request and approve this action separately. Stop on unexpected effects."
    ]
    if preview.method in {"PUT", "PATCH"} or (preview.method == "POST" and preview.body_text is not None):
        warnings.append(
            f"WARNING: {preview.method}"
            + (" with a body" if preview.body_text is not None else "")
            + " may change application state. Verify the intended effect and authorized test data before approval."
        )
    words = set().union(*(_words(name) for name in _body_fields(preview)))
    checks = (
        (bool(words & {"role", "roles"}), "role fields can change access rights"),
        (bool(words & {"permission", "permissions", "privilege", "privileges"}), "permission fields can grant access"),
        (bool(words & {"admin", "administrator", "superuser", "isadmin"}), "admin fields can elevate an account"),
        (bool(words & {"owner", "ownership", "owners"}), "owner fields can transfer ownership"),
        ("email" in words, "email fields can change an identity or account recovery destination"),
        (bool(words & {"password", "passwd", "pwd"}), "password fields can change credentials or lock out an account"),
        (
            bool(words & {"id", "ids", "identifier", "identifiers", "uid", "uuid", "userid", "accountid"}),
            "identity identifiers may refer to another identity; verify exact ownership and explicit authorization",
        ),
    )
    warnings.extend(f"HIGH RISK: request body sets {message}." for applies, message in checks if applies)
    return tuple(warnings)


def _safe_display(value: str) -> str:
    return redact_phone_numbers(_EMAIL.sub("[REDACTED_PII]", redact_sensitive_text(value)))


def _safe_body(body: str) -> str:
    parsed = _json_body(body)
    changed = False
    pending = [parsed] if isinstance(parsed, (dict, list)) else []
    while pending:
        item = pending.pop()
        if isinstance(item, dict):
            for key, value in item.items():
                if _secret_key(key):
                    item[key] = "[REDACTED]"
                    changed = True
                elif isinstance(value, (dict, list)):
                    pending.append(value)
        else:
            pending.extend(value for value in item if isinstance(value, (dict, list)))
    # Preserve exact whitespace/bytes when no structured secret needs masking.
    return _safe_display(json.dumps(parsed, ensure_ascii=False) if changed else body)


def preview_display_payload(preview: ActionPreview) -> dict[str, Any]:
    """Return a redacted copy while the immutable preview/hash stays authoritative."""
    payload = preview.model_dump(mode="json")
    payload["normalized_url"] = _safe_display(preview.normalized_url)
    payload["headers"] = [
        [name, "[REDACTED]" if _secret_key(name) else _safe_display(value)] for name, value in preview.headers
    ]
    if preview.body_text is not None:
        payload["body_text"] = _safe_body(preview.body_text)
    return payload
