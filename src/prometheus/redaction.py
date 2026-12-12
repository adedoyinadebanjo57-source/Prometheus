# SPDX-License-Identifier: AGPL-3.0-only
"""Conservative secret redaction for model prompts, traces, and responses."""

from __future__ import annotations

import re
from datetime import datetime
from functools import lru_cache

from prometheus.scope import redact_url_for_log

_URL = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_SECRET_HEADER = re.compile(r"(?im)\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*:\s*[^\r\n]+")
_SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|"
    r"password|passwd|secret|session[_-]?id|credential)\b(\s*[:=]\s*)(?:['\"])?([^\s'\",;)}]+)"
)
_BEARER_TOKEN = re.compile(r"(?i)\bBearer\s+[^\s,;\"']+")
_KNOWN_TOKEN = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,})\b"
)

# Deliberately conservative: long numeric identifiers can also be phone numbers.
# Only validated ISO calendar values are exempt, never arbitrary digit strings.
_PHONE = re.compile(r"(?<!\w)\+?[0-9][0-9 .()\-\t]{8,}[0-9](?!\w)")
_ISO_DATE = re.compile(
    r"(?<![\w+])\d{4}-\d{2}-\d{2}"
    r"(?:[T ]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})?)?(?!\w)"
)
_PHONE_LABEL = re.compile(
    r"(?i)\b(?:phone(?:[ _-]?(?:number|no))?|telephone|tel|mobile|fax)"
    r"[\"']?\s*[:=]\s*[\"']?\s*$"
)


def _phone_matches(text: str):
    masked = list(text)
    for match in _ISO_DATE.finditer(text):
        try:
            datetime.fromisoformat(match.group().replace("Z", "+00:00"))
        except ValueError:
            continue
        # Explicitly phone-labelled values remain private even if date-shaped.
        if not _PHONE_LABEL.search(text[max(0, match.start() - 40) : match.start()]):
            masked[match.start() : match.end()] = "D" * (match.end() - match.start())
    yield from _PHONE.finditer("".join(masked))


def contains_phone_number(text: str) -> bool:
    """Detect phone-like data without confusing valid ISO dates with phones."""
    return next(_phone_matches(text), None) is not None


def redact_phone_numbers(text: str) -> str:
    parts: list[str] = []
    start = 0
    for match in _phone_matches(text):
        parts.extend((text[start : match.start()], "[REDACTED_PII]"))
        start = match.end()
    parts.append(text[start:])
    return "".join(parts)


def redact_sensitive_text(text: str, *, pii_patterns: tuple[str, ...] = ()) -> str:
    """Redact common credentials while preserving source line and chunk boundaries."""
    sanitized = _URL.sub(lambda match: redact_url_for_log(match.group(0)), text)
    sanitized = _SECRET_HEADER.sub(lambda match: f"{match.group(1)}: [REDACTED]", sanitized)
    sanitized = _BEARER_TOKEN.sub("Bearer [REDACTED]", sanitized)
    sanitized = _SECRET_ASSIGNMENT.sub(lambda match: f"{match.group(1)}{match.group(2)}[REDACTED]", sanitized)
    sanitized = _KNOWN_TOKEN.sub("[REDACTED]", sanitized)
    for pattern in pii_patterns:
        sanitized = _compile_pii_pattern(pattern).sub("[REDACTED_PII]", sanitized)
    return sanitized


@lru_cache(maxsize=128)
def _compile_pii_pattern(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern)
