# SPDX-License-Identifier: AGPL-3.0-only
"""Typed evidence records and a scope-bound SQLite ledger."""

from __future__ import annotations

import bisect
import codecs
import hashlib
import sqlite3
import uuid
from contextlib import nullcontext
from datetime import UTC, datetime
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from prometheus.database import Database
from prometheus.redaction import redact_sensitive_text
from prometheus.scope import redact_url_for_log

EpistemicState = Literal["observed", "inferred", "attempted", "verified"]
EvidenceKind = Literal[
    "source_file",
    "source_range",
    "http_request",
    "http_response",
    "screenshot",
    "tool_input",
    "tool_request",
    "tool_response",
    "tool_output",
    "operator_note",
    "model_output",
]


class EvidenceLedgerError(ValueError):
    """Raised when evidence cannot be linked to its immutable source."""


class EvidenceRecord(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    evidence_id: str = Field(default_factory=lambda: str(uuid.uuid4()), min_length=1)
    run_id: str = Field(min_length=1)
    scope_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    kind: EvidenceKind
    epistemic_state: EpistemicState
    source_reference: str = Field(min_length=1, max_length=1000)
    source_artifact_id: str | None = None
    artifact_hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    source_url: str | None = None
    request_id: str | None = None
    start_byte: int | None = Field(default=None, ge=0)
    end_byte: int | None = Field(default=None, ge=1)
    start_line: int | None = Field(default=None, ge=1)
    end_line: int | None = Field(default=None, ge=1)
    source_encoding: str = "utf-8"
    captured_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    tool_name: str | None = None
    tool_version: str | None = None
    capture_method: str = Field(min_length=1, max_length=200)
    content_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    redaction_status: Literal["not_required", "redacted", "restricted_unredacted"] = "not_required"
    redaction_rules_applied: tuple[str, ...] = ()
    excerpt: str | None = Field(default=None, max_length=1000)
    parent_evidence_ids: tuple[str, ...] = ()
    related_evidence_ids: tuple[str, ...] = ()
    operator_identity_label: str | None = None

    @field_validator("captured_at")
    @classmethod
    def timestamp_is_timezone_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("captured_at must include a timezone")
        return value

    @field_validator("source_encoding")
    @classmethod
    def known_encoding(cls, value: str) -> str:
        try:
            return codecs.lookup(value).name
        except LookupError as exc:
            raise ValueError("source encoding is unsupported") from exc

    @field_validator("source_url")
    @classmethod
    def redact_source_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        parsed = urlsplit(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise ValueError("source_url must be an absolute HTTP(S) URL")
        return redact_url_for_log(value)

    @field_validator("source_reference")
    @classmethod
    def redact_source_reference(cls, value: str) -> str:
        return redact_sensitive_text(value)

    @field_validator("excerpt")
    @classmethod
    def redact_excerpt(cls, value: str | None) -> str | None:
        return redact_sensitive_text(value) if value is not None else None

    @field_validator("parent_evidence_ids", "related_evidence_ids")
    @classmethod
    def unique_related_ids(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if len(values) != len(set(values)) or any(not value for value in values):
            raise ValueError("related evidence IDs must be non-empty and unique")
        return values

    @model_validator(mode="after")
    def source_and_range_contract(self) -> EvidenceRecord:
        byte_range = self.start_byte is not None or self.end_byte is not None
        line_range = self.start_line is not None or self.end_line is not None
        if byte_range != line_range:
            raise ValueError("source byte and line ranges must be supplied together")
        if byte_range:
            if self.start_byte is None or self.end_byte is None or self.start_line is None or self.end_line is None:
                raise ValueError("source ranges must include both bounds")
            if self.end_byte <= self.start_byte or self.end_line < self.start_line:
                raise ValueError("source ranges must be non-empty and ordered")
        if self.kind == "source_range" and not (self.source_artifact_id and self.artifact_hash and byte_range):
            raise ValueError("source_range evidence requires an artifact hash and exact byte/line ranges")
        if self.kind == "source_file" and not (self.source_artifact_id and self.artifact_hash):
            raise ValueError("source_file evidence requires an artifact ID and hash")
        if self.kind in {"http_request", "http_response"} and not self.request_id:
            raise ValueError("HTTP evidence requires a recorded request ID")
        if self.epistemic_state == "verified":
            if not self.operator_identity_label:
                raise ValueError("verified evidence requires an operator identity label")
            if self.kind == "model_output":
                raise ValueError("model output cannot be verified evidence")
        if self.kind == "model_output" and self.epistemic_state in {"attempted", "verified"}:
            raise ValueError("model output cannot establish an attempted or verified state")
        if self.redaction_status == "redacted" and not self.redaction_rules_applied:
            raise ValueError("redacted evidence must record the applied redaction rules")
        if len(set(self.parent_evidence_ids + self.related_evidence_ids)) != (
            len(self.parent_evidence_ids) + len(self.related_evidence_ids)
        ):
            raise ValueError("parent and related evidence IDs must be disjoint")
        if self.evidence_id in self.parent_evidence_ids or self.evidence_id in self.related_evidence_ids:
            raise ValueError("evidence cannot refer to itself")
        return self


def validate_exact_source_range(
    source_bytes: bytes,
    *,
    source_encoding: str,
    start_byte: int,
    end_byte: int,
    start_line: int,
    end_line: int,
) -> None:
    """Require a range to map exactly to complete encoded characters and source lines."""
    try:
        text = source_bytes.decode(source_encoding, errors="strict")
        if text.encode(source_encoding) != source_bytes:
            raise EvidenceLedgerError("source bytes do not round-trip in their recorded encoding")
    except (LookupError, UnicodeError) as exc:
        raise EvidenceLedgerError("source cannot be decoded losslessly for exact mapping") from exc
    if start_byte < 0 or end_byte <= start_byte or end_byte > len(source_bytes):
        raise EvidenceLedgerError("source byte range is outside the artifact")

    byte_offsets = [0]
    line_starts = [0]
    for index, character in enumerate(text):
        byte_offsets.append(byte_offsets[-1] + len(character.encode(source_encoding)))
        if character == "\n":
            line_starts.append(index + 1)
    start_index = bisect.bisect_left(byte_offsets, start_byte)
    end_index = bisect.bisect_left(byte_offsets, end_byte)
    if (
        start_index >= len(byte_offsets)
        or byte_offsets[start_index] != start_byte
        or end_index >= len(byte_offsets)
        or byte_offsets[end_index] != end_byte
        or start_index >= end_index
    ):
        raise EvidenceLedgerError("source byte range does not align to encoded character boundaries")
    actual_start_line = bisect.bisect_right(line_starts, start_index)
    actual_end_line = bisect.bisect_right(line_starts, end_index - 1)
    if (actual_start_line, actual_end_line) != (start_line, end_line):
        raise EvidenceLedgerError(
            f"source line range does not match bytes (expected {actual_start_line}-{actual_end_line})"
        )


class EvidenceLedger:
    """Validate source provenance before inserting evidence in the scope-bound ledger."""

    def __init__(self, database: Database) -> None:
        self.database = database

    def add(
        self,
        evidence: EvidenceRecord,
        *,
        source_bytes: bytes | None = None,
        _connection: sqlite3.Connection | None = None,
    ) -> None:
        # Verification supplies its existing transaction so the note and finding
        # commit together. Normal callers still own a standalone transaction.
        with nullcontext(_connection) if _connection is not None else self.database.transaction() as connection:
            run = connection.execute(
                "SELECT 1 FROM runs WHERE run_id=? AND scope_hash=?",
                (evidence.run_id, evidence.scope_hash),
            ).fetchone()
            if run is None:
                raise EvidenceLedgerError("evidence run and scope hash are not present")

            if evidence.source_artifact_id:
                artifact = connection.execute(
                    """SELECT content_hash FROM artifacts
                       WHERE artifact_id=? AND run_id=? AND scope_hash=?""",
                    (evidence.source_artifact_id, evidence.run_id, evidence.scope_hash),
                ).fetchone()
                if artifact is None:
                    raise EvidenceLedgerError("source artifact is not present in this run and scope")
                if artifact["content_hash"] != evidence.artifact_hash:
                    raise EvidenceLedgerError("evidence artifact hash does not match the stored artifact")
                if evidence.kind == "source_file" and evidence.content_hash != evidence.artifact_hash:
                    raise EvidenceLedgerError("source_file content hash does not match the complete artifact")
                if source_bytes is not None:
                    actual_hash = hashlib.sha256(source_bytes).hexdigest()
                    if actual_hash != evidence.artifact_hash:
                        raise EvidenceLedgerError("source bytes do not match the artifact hash")
                if evidence.kind == "source_range":
                    if source_bytes is None:
                        raise EvidenceLedgerError("source bytes are required to validate an exact source range")
                    if (
                        evidence.start_byte is None
                        or evidence.end_byte is None
                        or evidence.start_line is None
                        or evidence.end_line is None
                    ):
                        raise EvidenceLedgerError("source ranges must include both byte and line bounds")
                    validate_exact_source_range(
                        source_bytes,
                        source_encoding=evidence.source_encoding,
                        start_byte=evidence.start_byte,
                        end_byte=evidence.end_byte,
                        start_line=evidence.start_line,
                        end_line=evidence.end_line,
                    )
                    selected_hash = hashlib.sha256(source_bytes[evidence.start_byte : evidence.end_byte]).hexdigest()
                    if evidence.content_hash != selected_hash:
                        raise EvidenceLedgerError("evidence content hash does not match its source range")
            elif source_bytes is not None:
                raise EvidenceLedgerError("source bytes were supplied without an artifact reference")

            if evidence.request_id:
                request = connection.execute(
                    "SELECT 1 FROM requests WHERE request_id=? AND run_id=? AND scope_hash=?",
                    (evidence.request_id, evidence.run_id, evidence.scope_hash),
                ).fetchone()
                if request is None:
                    raise EvidenceLedgerError("request reference is not present in this run and scope")

            related = set(evidence.parent_evidence_ids + evidence.related_evidence_ids)
            if related:
                placeholders = ",".join("?" for _ in related)
                rows = connection.execute(
                    f"SELECT evidence_id FROM evidence WHERE run_id=? AND scope_hash=? "
                    f"AND evidence_id IN ({placeholders})",
                    (evidence.run_id, evidence.scope_hash, *sorted(related)),
                ).fetchall()
                if {row["evidence_id"] for row in rows} != related:
                    raise EvidenceLedgerError("related evidence must already exist in the same run and scope")

            connection.execute(
                """INSERT INTO evidence(
                     evidence_id, run_id, scope_hash, request_id, artifact_id, kind, artifact_hash,
                     start_byte, end_byte, start_line, end_line, redaction_status, excerpt, epistemic_state,
                     source_reference, record_json, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    evidence.evidence_id,
                    evidence.run_id,
                    evidence.scope_hash,
                    evidence.request_id,
                    evidence.source_artifact_id,
                    evidence.kind,
                    evidence.artifact_hash,
                    evidence.start_byte,
                    evidence.end_byte,
                    evidence.start_line,
                    evidence.end_line,
                    evidence.redaction_status,
                    evidence.excerpt,
                    evidence.epistemic_state,
                    evidence.source_reference,
                    evidence.model_dump_json(),
                    evidence.captured_at.isoformat(),
                ),
            )
