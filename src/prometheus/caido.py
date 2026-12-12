# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only HAR import and scope classification for operator-selected Caido traffic."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from pathlib import Path
from typing import Literal
from urllib.parse import parse_qsl

from pydantic import BaseModel, ConfigDict, Field

from prometheus.database import Database
from prometheus.redaction import contains_phone_number, redact_phone_numbers, redact_sensitive_text
from prometheus.scope import RunScopeSnapshot, ScopeViolation, normalize_url, redact_url_for_log
from prometheus.storage import ArtifactStore


class CaidoImportError(ValueError):
    """The selected HAR file is malformed, unsafe, or exceeds configured import limits."""


class CaidoContract(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)


class CaidoEntry(CaidoContract):
    entry_id: str
    ordinal: int = Field(ge=0)
    request_id: str | None = None
    response_id: str | None = None
    source_reference: str | None = None
    method: str
    url: str
    response_status: int | None = Field(default=None, ge=100, le=599)
    scope_decision: Literal["in_scope", "out_of_scope", "invalid"]
    scope_reason: str | None = None
    replay_eligible: bool = False
    replay_block_reason: str | None = None
    replay_headers: tuple[tuple[str, str], ...] = ()


class CaidoImportSummary(CaidoContract):
    import_id: str
    run_id: str
    artifact_id: str
    file_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    entry_count: int = Field(ge=0)
    in_scope_count: int = Field(ge=0)
    out_of_scope_count: int = Field(ge=0)
    invalid_count: int = Field(ge=0)
    replay_eligible_count: int = Field(ge=0)


class _ParsedHar(CaidoContract):
    version: str
    project_id: str | None = None
    project_name: str | None = None
    entries: tuple[CaidoEntry, ...]


_SAFE_REPLAY_HEADERS = {"accept", "accept-language", "user-agent"}
_SENSITIVE_HEADER_NAME = re.compile(r"(?:auth|cookie|token|secret|session|credential|api.?key)", re.IGNORECASE)
_INERT_MARKER = re.compile(r"(?:SAFE|INERT)_MARKER_[A-Za-z0-9_-]{2,}", re.IGNORECASE)
_EMAIL = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)


def import_har(
    database: Database,
    source_path: str | Path,
    snapshot: RunScopeSnapshot,
    *,
    data_root: str | Path = "recon_data",
    maximum_bytes: int = 25_000_000,
    maximum_entries: int = 10_000,
    run_id: str | None = None,
    pii_patterns: tuple[str, ...] = (),
) -> CaidoImportSummary:
    """Import one selected HAR into local immutable storage; never make network requests."""
    if type(maximum_bytes) is not int or maximum_bytes < 1024:
        raise CaidoImportError("HAR byte limit is invalid")
    if type(maximum_entries) is not int or maximum_entries < 1:
        raise CaidoImportError("HAR entry limit is invalid")
    path = Path(source_path)
    try:
        if path.stat().st_size > maximum_bytes:
            raise CaidoImportError("HAR file exceeds the configured byte limit")
        with path.open("rb") as handle:
            raw = handle.read(maximum_bytes + 1)
    except CaidoImportError:
        raise
    except OSError as exc:
        raise CaidoImportError("HAR file could not be read") from exc
    if len(raw) > maximum_bytes:
        raise CaidoImportError("HAR file exceeds the configured byte limit")

    parsed = _parse_har(raw, snapshot, maximum_entries=maximum_entries, pii_patterns=pii_patterns)
    file_hash = hashlib.sha256(raw).hexdigest()
    import_id = str(uuid.uuid4())
    if run_id is None:
        run_id = database.create_run(snapshot, status="imported")
    else:
        with database.transaction() as connection:
            run = connection.execute("SELECT program_id, scope_hash FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if run is None:
            raise CaidoImportError("selected run does not exist")
        if run["program_id"] != snapshot.program.program_id or run["scope_hash"] != snapshot.scope_hash:
            raise CaidoImportError("selected run does not match the active program and scope")
    store = ArtifactStore(data_root, snapshot.program.program_id, run_id)
    storage_path, stored_hash = store.save_raw(raw, "application/har+json")
    artifact_id, _created = database.save_artifact(
        run_id=run_id,
        scope_hash=snapshot.scope_hash,
        request_id=None,
        content_hash=stored_hash,
        storage_path=storage_path,
        media_type="application/har+json",
        size_bytes=len(raw),
        source_url=f"caido://import/{import_id}",
        normalized_url=f"caido://import/{import_id}",
        parent_artifact_id=None,
        discovery_method="caido_har_import",
        depth=0,
    )
    entries = tuple(
        {
            **entry.model_dump(exclude={"replay_headers"}),
            "replay_headers_json": json.dumps(entry.replay_headers, separators=(",", ":")),
        }
        for entry in parsed.entries
    )
    database.save_caido_import(
        import_id=import_id,
        run_id=run_id,
        scope_hash=snapshot.scope_hash,
        project_id=parsed.project_id,
        project_name=parsed.project_name,
        har_version=parsed.version,
        source_file_name=_safe_metadata(path.name, 255, pii_patterns) or "selected.har",
        file_hash=file_hash,
        artifact_id=artifact_id,
        entries=entries,
    )
    return CaidoImportSummary(
        import_id=import_id,
        run_id=run_id,
        artifact_id=artifact_id,
        file_hash=file_hash,
        entry_count=len(entries),
        in_scope_count=sum(entry.scope_decision == "in_scope" for entry in parsed.entries),
        out_of_scope_count=sum(entry.scope_decision == "out_of_scope" for entry in parsed.entries),
        invalid_count=sum(entry.scope_decision == "invalid" for entry in parsed.entries),
        replay_eligible_count=sum(entry.replay_eligible for entry in parsed.entries),
    )


def _parse_har(
    raw: bytes,
    snapshot: RunScopeSnapshot,
    *,
    maximum_entries: int,
    pii_patterns: tuple[str, ...],
) -> _ParsedHar:
    try:
        document = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise CaidoImportError("HAR must be valid UTF-8 JSON") from exc
    if not isinstance(document, dict) or not isinstance(document.get("log"), dict):
        raise CaidoImportError("HAR must contain a log object")
    log = document["log"]
    version = log.get("version")
    if version != "1.2":
        raise CaidoImportError("only HAR 1.2 is supported")
    raw_entries = log.get("entries")
    if not isinstance(raw_entries, list):
        raise CaidoImportError("HAR log must contain an entries array")
    if len(raw_entries) > maximum_entries:
        raise CaidoImportError("HAR entry limit exceeded")

    project_meta = _project_metadata(document, log, pii_patterns)
    entries = tuple(_parse_entry(item, ordinal, snapshot, pii_patterns) for ordinal, item in enumerate(raw_entries))
    return _ParsedHar(
        version=version,
        project_id=project_meta[0],
        project_name=project_meta[1],
        entries=entries,
    )


def _parse_entry(
    raw_entry: object,
    ordinal: int,
    snapshot: RunScopeSnapshot,
    pii_patterns: tuple[str, ...],
) -> CaidoEntry:
    if not isinstance(raw_entry, dict):
        return _invalid_entry(ordinal, None, None, None, "HAR entry is not an object")
    request = raw_entry.get("request")
    response = raw_entry.get("response")
    request = request if isinstance(request, dict) else {}
    response = response if isinstance(response, dict) else {}
    caido = raw_entry.get("_caido") if isinstance(raw_entry.get("_caido"), dict) else {}
    request_meta = request.get("_caido") if isinstance(request.get("_caido"), dict) else {}
    response_meta = response.get("_caido") if isinstance(response.get("_caido"), dict) else {}
    request_id = _first_safe_id(
        (caido, raw_entry, request_meta, request),
        ("requestId", "request_id", "_requestId", "id", "_id"),
        pii_patterns,
    )
    response_id = _first_safe_id(
        (caido, raw_entry, response_meta, response),
        ("responseId", "response_id", "_responseId", "id", "_id"),
        pii_patterns,
    )
    source_reference = _safe_metadata(
        _first_value((caido, raw_entry), ("sourceReference", "source_reference", "pageref", "comment")),
        500,
        pii_patterns,
    )
    method_raw = request.get("method")
    method = (
        method_raw.upper() if isinstance(method_raw, str) and re.fullmatch(r"[A-Za-z]{1,16}", method_raw) else "UNKNOWN"
    )
    raw_url = request.get("url")
    response_status = response.get("status")
    if type(response_status) is not int or not 100 <= response_status <= 599:
        response_status = None
    if not isinstance(raw_url, str) or len(raw_url) > 8192:
        return _invalid_entry(
            ordinal,
            request_id,
            response_id,
            source_reference,
            "request URL is missing or too long",
            method=method,
            response_status=response_status,
        )
    try:
        normalized = normalize_url(raw_url)
    except ScopeViolation:
        return _invalid_entry(
            ordinal,
            request_id,
            response_id,
            source_reference,
            "request URL is invalid or unsupported",
            method=method,
            response_status=response_status,
        )
    safe_url = _safe_url(normalized.url, pii_patterns)
    try:
        snapshot.check_url(normalized.url)
    except ScopeViolation as exc:
        return CaidoEntry(
            entry_id=str(uuid.uuid4()),
            ordinal=ordinal,
            request_id=request_id,
            response_id=response_id,
            source_reference=source_reference,
            method=method,
            url=safe_url,
            response_status=response_status,
            scope_decision="out_of_scope",
            scope_reason=_safe_metadata(str(exc), 300) or "blocked by scope policy",
            replay_eligible=False,
            replay_block_reason="entry is outside the active scope",
        )

    block_reason = _replay_block_reason(request, method, normalized.url, safe_url)
    safe_headers = _safe_replay_headers(request.get("headers"), pii_patterns) if block_reason is None else ()
    if block_reason is None and safe_headers is None:
        block_reason = "captured request headers are not safe to replay"
        safe_headers = ()
    return CaidoEntry(
        entry_id=str(uuid.uuid4()),
        ordinal=ordinal,
        request_id=request_id,
        response_id=response_id,
        source_reference=source_reference,
        method=method,
        url=safe_url,
        response_status=response_status,
        scope_decision="in_scope",
        replay_eligible=block_reason is None,
        replay_block_reason=block_reason,
        replay_headers=safe_headers or (),
    )


def _replay_block_reason(request: dict, method: str, normalized_url: str, safe_url: str) -> str | None:
    if method != "GET":
        return "only GET requests with an inert marker can use this replay adapter"
    if safe_url != normalized_url:
        return "URL contains a sensitive query value and was redacted"
    try:
        if not any(
            _INERT_MARKER.fullmatch(value)
            for _key, value in parse_qsl(normalized_url.split("?", 1)[1], keep_blank_values=True)
        ):
            return "only GET requests with an inert marker can use this replay adapter"
    except IndexError:
        return "only GET requests with an inert marker can use this replay adapter"
    headers = request.get("headers")
    if isinstance(headers, list):
        for header in headers:
            if not isinstance(header, dict):
                return "captured request headers are malformed"
            name = header.get("name")
            if isinstance(name, str) and _SENSITIVE_HEADER_NAME.search(name):
                return "captured credentials are never replayed"
    cookies = request.get("cookies")
    if isinstance(cookies, list) and cookies:
        return "captured credentials are never replayed"
    if "postData" in request or (type(request.get("bodySize")) is int and request["bodySize"] > 0):
        return "captured request body is never replayed"
    return None


def _safe_replay_headers(raw_headers: object, pii_patterns: tuple[str, ...]) -> tuple[tuple[str, str], ...] | None:
    if raw_headers is None:
        return ()
    if not isinstance(raw_headers, list):
        return None
    selected: dict[str, str] = {}
    for item in raw_headers:
        if not isinstance(item, dict):
            return None
        name, value = item.get("name"), item.get("value")
        if not isinstance(name, str) or not isinstance(value, str):
            return None
        folded = name.casefold().strip()
        if folded not in _SAFE_REPLAY_HEADERS:
            continue
        if folded in selected or not value or len(value) > 500 or any(ord(char) < 32 for char in value):
            return None
        if (
            redact_sensitive_text(value, pii_patterns=pii_patterns) != value
            or _EMAIL.search(value) is not None
            or contains_phone_number(value)
        ):
            return None
        selected[folded] = value
    return tuple(sorted(selected.items()))


def _invalid_entry(
    ordinal: int,
    request_id: str | None,
    response_id: str | None,
    source_reference: str | None,
    reason: str,
    *,
    method: str = "UNKNOWN",
    response_status: int | None = None,
) -> CaidoEntry:
    return CaidoEntry(
        entry_id=str(uuid.uuid4()),
        ordinal=ordinal,
        request_id=request_id,
        response_id=response_id,
        source_reference=source_reference,
        method=method,
        url="<invalid-url>",
        response_status=response_status,
        scope_decision="invalid",
        scope_reason=reason,
        replay_eligible=False,
        replay_block_reason=reason,
    )


def _project_metadata(document: dict, log: dict, pii_patterns: tuple[str, ...]) -> tuple[str | None, str | None]:
    caido_containers = tuple(
        candidate for candidate in (document.get("_caido"), log.get("_caido")) if isinstance(candidate, dict)
    )
    project_objects = tuple(
        candidate for candidate in (document.get("project"), log.get("project")) if isinstance(candidate, dict)
    )
    project_id = _first_value(caido_containers, ("projectId", "project_id"))
    if project_id is None:
        project_id = _first_value(project_objects, ("id", "projectId", "project_id"))
    if project_id is None:
        project_id = _first_value((document, log), ("projectId", "project_id"))
    project_name = _first_value(caido_containers, ("projectName", "project_name"))
    if project_name is None:
        project_name = _first_value(project_objects, ("name", "projectName", "project_name"))
    if project_name is None:
        project_name = _first_value((document, log), ("projectName", "project_name"))
    return (
        _safe_metadata(project_id, 128, pii_patterns),
        _safe_metadata(project_name, 200, pii_patterns),
    )


def _first_value(containers: tuple[dict, ...], keys: tuple[str, ...]):
    for container in containers:
        for key in keys:
            value = container.get(key)
            if value is not None:
                return value
    return None


def _first_safe_id(containers: tuple[dict, ...], keys: tuple[str, ...], pii_patterns: tuple[str, ...]) -> str | None:
    return _safe_metadata(_first_value(containers, keys), 128, pii_patterns)


def _safe_metadata(value: object, maximum: int, pii_patterns: tuple[str, ...] = ()) -> str | None:
    if not isinstance(value, (str, int)) or isinstance(value, bool):
        return None
    text = str(value).strip()
    if not text or any(ord(char) < 32 or ord(char) == 127 for char in text):
        return None
    sanitized = redact_sensitive_text(text, pii_patterns=pii_patterns)
    sanitized = _EMAIL.sub("[REDACTED_PII]", sanitized)
    sanitized = redact_phone_numbers(sanitized)
    return sanitized[:maximum]


def _safe_url(value: str, pii_patterns: tuple[str, ...]) -> str:
    sanitized = redact_sensitive_text(redact_url_for_log(value), pii_patterns=pii_patterns)
    sanitized = _EMAIL.sub("[REDACTED_PII]", sanitized)
    return redact_phone_numbers(sanitized)
