# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded overlapping text chunks with exact UTF-8 byte and line mappings."""

from __future__ import annotations

import hashlib
import math
from bisect import bisect_left, bisect_right
from collections.abc import Callable
from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, Field, model_validator

TokenEstimator = Callable[[str], int]


@dataclass(frozen=True, slots=True)
class ChunkConfig:
    max_tokens: int = 800
    overlap_tokens: int = 100
    max_bytes: int = 12000
    max_source_bytes: int = 5_000_000
    max_chunks: int = 1000

    def __post_init__(self) -> None:
        if self.max_tokens < 1 or self.overlap_tokens < 0 or self.overlap_tokens >= self.max_tokens:
            raise ValueError("chunk token limits are invalid")
        if self.max_bytes < 4 or self.max_source_bytes < 1 or self.max_chunks < 1:
            raise ValueError("chunk byte and count limits are invalid")


class SourceChunk(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    chunk_id: str
    source_id: str
    text: str
    start_byte: int = Field(ge=0)
    end_byte: int = Field(gt=0)
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    estimated_tokens: int = Field(ge=1)

    @model_validator(mode="after")
    def range_is_ordered(self) -> SourceChunk:
        if self.end_byte <= self.start_byte or self.end_line < self.start_line:
            raise ValueError("chunk source ranges must be non-empty and ordered")
        return self


@dataclass(frozen=True, slots=True)
class ChunkingResult:
    chunks: tuple[SourceChunk, ...]
    skipped_reason: str | None = None
    source_bytes: int = 0


def estimate_tokens(text: str) -> int:
    """Conservative, tokenizer-free estimate; callers may inject a model tokenizer."""
    return max(1, math.ceil(len(text.encode("utf-8")) / 4)) if text else 0


def chunk_source(
    source_id: str,
    text: str,
    config: ChunkConfig = ChunkConfig(),
    *,
    token_estimator: TokenEstimator | None = None,
    source_encoding: str = "utf-8",
) -> ChunkingResult:
    if not source_id:
        raise ValueError("source_id cannot be empty")
    estimate = token_estimator or estimate_tokens
    try:
        source_bytes = text.encode(source_encoding)
    except (LookupError, UnicodeEncodeError):
        return ChunkingResult((), "source cannot be represented in the configured encoding", 0)
    if len(source_bytes) > config.max_source_bytes:
        return ChunkingResult(
            (), f"source exceeds configured byte limit ({config.max_source_bytes})", len(source_bytes)
        )
    if not text:
        return ChunkingResult((), None, 0)

    byte_offsets = [0]
    line_starts = [0]
    for index, character in enumerate(text):
        try:
            byte_offsets.append(byte_offsets[-1] + len(character.encode(source_encoding)))
        except (LookupError, UnicodeEncodeError):
            return ChunkingResult((), "source cannot be represented in the configured encoding", len(source_bytes))
        if character == "\n":
            line_starts.append(index + 1)
    if byte_offsets[-1] != len(source_bytes):
        return ChunkingResult(
            (), "configured encoding cannot provide exact per-character byte offsets", len(source_bytes)
        )

    chunks: list[SourceChunk] = []
    start = 0
    while start < len(text):
        if token_estimator is None:
            byte_budget = min(config.max_bytes, config.max_tokens * 4)
            end = bisect_right(byte_offsets, byte_offsets[start] + byte_budget) - 1
            end = min(end, len(text))
        else:
            low, high = start + 1, len(text)
            end = start
            while low <= high:
                middle = (low + high) // 2
                byte_count = byte_offsets[middle] - byte_offsets[start]
                if byte_count <= config.max_bytes and estimate(text[start:middle]) <= config.max_tokens:
                    end = middle
                    low = middle + 1
                else:
                    high = middle - 1
        if end <= start:
            reason = "a source character exceeds the configured chunk byte/token budget"
            return ChunkingResult((), reason, len(source_bytes))

        chunk_text = text[start:end]
        byte_start, byte_end = byte_offsets[start], byte_offsets[end]
        start_line = bisect_right(line_starts, start)
        end_line = bisect_right(line_starts, end - 1)
        token_count = max(1, estimate(chunk_text))
        identity = hashlib.sha256(
            f"{source_id}\0{byte_start}\0{byte_end}\0".encode() + chunk_text.encode(source_encoding)
        ).hexdigest()[:24]
        chunks.append(
            SourceChunk(
                chunk_id=identity,
                source_id=source_id,
                text=chunk_text,
                start_byte=byte_start,
                end_byte=byte_end,
                start_line=start_line,
                end_line=end_line,
                estimated_tokens=token_count,
            )
        )
        if len(chunks) > config.max_chunks:
            return ChunkingResult((), f"source exceeds configured chunk count ({config.max_chunks})", len(source_bytes))
        if end >= len(text):
            break

        if config.overlap_tokens == 0:
            next_start = end
        elif token_estimator is None:
            overlap_bytes = config.overlap_tokens * 4
            target_offset = max(byte_offsets[start] + 1, byte_offsets[end] - overlap_bytes)
            next_start = bisect_left(byte_offsets, target_offset, start + 1, end + 1)
        else:
            low, high = start + 1, end
            next_start = end
            while low <= high:
                middle = (low + high) // 2
                if estimate(text[middle:end]) <= config.overlap_tokens:
                    next_start = middle
                    high = middle - 1
                else:
                    low = middle + 1
        if next_start <= start:
            next_start = start + 1
        start = next_start

    return ChunkingResult(tuple(chunks), None, len(source_bytes))
