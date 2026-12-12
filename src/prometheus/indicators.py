# SPDX-License-Identifier: AGPL-3.0-only
"""Deterministic artifact triage signals; matches are not vulnerability findings."""

from __future__ import annotations

import re
from dataclasses import dataclass

from prometheus.chunker import SourceChunk

_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("api_route", "API route or GraphQL marker", re.compile(r"/(?:api(?:/|[?\"'])|graphql\b|v\d+/)", re.I)),
    (
        "object_identifier",
        "object or ownership identifier",
        re.compile(
            r"\b(?:user|account|owner|tenant|org|organization|resource|object|profile|document|invoice|order)[_-]?id\b",
            re.I,
        ),
    ),
    (
        "authorization_term",
        "authorization or permission terminology",
        re.compile(r"\b(?:authori[sz]ation|permission|access control|ownership|tenant|role|policy)\b", re.I),
    ),
    (
        "client_request",
        "client-side request or route API",
        re.compile(r"\b(?:fetch|axios|XMLHttpRequest|URLSearchParams)\b", re.I),
    ),
    ("html_sink", "DOM output API", re.compile(r"\b(?:innerHTML|outerHTML|document\.write)\b", re.I)),
    (
        "sql_operation",
        "SQL statement or query construction",
        re.compile(r"\b(?:SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b", re.I),
    ),
    (
        "url_input",
        "URL, redirect, or callback handling",
        re.compile(r"\b(?:redirect_uri|callback_url|return_url|next_url)\b|https?://|new\s+URL\s*\(", re.I),
    ),
)
INDICATOR_RULE_IDS = frozenset(rule_id for rule_id, _description, _pattern in _RULES)


@dataclass(frozen=True, slots=True)
class IndicatorSignal:
    rule_id: str
    description: str
    chunk_id: str
    source_lines: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class CandidateSelection:
    selected_chunks: tuple[SourceChunk, ...]
    signals: tuple[IndicatorSignal, ...]
    skipped_reason: str | None = None


def select_candidate_chunks(chunks: tuple[SourceChunk, ...] | list[SourceChunk]) -> CandidateSelection:
    selected: list[SourceChunk] = []
    signals: list[IndicatorSignal] = []
    for chunk in chunks:
        chunk_matches: list[IndicatorSignal] = []
        for rule_id, description, pattern in _RULES:
            matching_lines = tuple(
                chunk.start_line + offset for offset, line in enumerate(chunk.text.splitlines()) if pattern.search(line)
            )
            if matching_lines:
                chunk_matches.append(
                    IndicatorSignal(
                        rule_id=rule_id,
                        description=description,
                        chunk_id=chunk.chunk_id,
                        source_lines=matching_lines,
                    )
                )
        if chunk_matches:
            selected.append(chunk)
            signals.extend(chunk_matches)
    reason = None if selected else "no configured deterministic indicators matched the source chunks"
    return CandidateSelection(tuple(selected), tuple(signals), reason)
