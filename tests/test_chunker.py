# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from prometheus.chunker import ChunkConfig, chunk_source


def test_chunks_have_bounded_overlap_and_exact_utf8_byte_line_ranges() -> None:
    source = "αlpha one\nbeta two\ngamma three\ndelta four\n"
    result = chunk_source(
        "artifact-α",
        source,
        ChunkConfig(max_tokens=16, overlap_tokens=4, max_bytes=40, max_source_bytes=1000),
        token_estimator=len,
    )

    assert result.skipped_reason is None
    assert len(result.chunks) > 1
    source_bytes = source.encode("utf-8")
    for chunk in result.chunks:
        assert len(chunk.text) <= 16
        assert source_bytes[chunk.start_byte : chunk.end_byte].decode("utf-8") == chunk.text
        assert chunk.start_line >= 1
        assert chunk.end_line >= chunk.start_line
    assert any(
        first.end_byte > second.start_byte for first, second in zip(result.chunks, result.chunks[1:], strict=False)
    )
    assert len({chunk.chunk_id for chunk in result.chunks}) == len(result.chunks)


def test_source_over_limit_returns_reason_without_partial_chunks() -> None:
    result = chunk_source(
        "large-source",
        "x" * 101,
        ChunkConfig(max_tokens=10, overlap_tokens=2, max_bytes=40, max_source_bytes=100),
        token_estimator=len,
    )
    assert result.chunks == ()
    assert result.skipped_reason == "source exceeds configured byte limit (100)"


def test_default_estimator_respects_token_budget_for_multibyte_text() -> None:
    source = "安全性と multilingual content " * 20
    result = chunk_source(
        "mixed-language",
        source,
        ChunkConfig(max_tokens=32, overlap_tokens=4, max_bytes=96, max_source_bytes=5000),
    )
    assert result.chunks
    assert all(chunk.estimated_tokens <= 32 for chunk in result.chunks)
