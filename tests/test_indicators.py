# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from prometheus.chunker import ChunkConfig, chunk_source
from prometheus.indicators import select_candidate_chunks


def test_indicators_select_relevant_chunks_without_claiming_a_vulnerability() -> None:
    text = "GET /api/profile?user_id=7\nowner_id authorization middleware"
    chunks = chunk_source(
        "fixture",
        text,
        ChunkConfig(max_tokens=100, overlap_tokens=10, max_bytes=500, max_source_bytes=1000),
        token_estimator=len,
    ).chunks

    selection = select_candidate_chunks(chunks)
    assert selection.selected_chunks == chunks
    assert {signal.rule_id for signal in selection.signals}
    assert not hasattr(selection, "verified")
    assert not hasattr(selection, "vulnerability_detected")


def test_unrelated_text_is_skipped_for_local_analysis() -> None:
    chunks = chunk_source(
        "plain",
        "The example report was updated on Tuesday.",
        ChunkConfig(max_tokens=100, overlap_tokens=10, max_bytes=500, max_source_bytes=1000),
        token_estimator=len,
    ).chunks
    selection = select_candidate_chunks(chunks)
    assert selection.selected_chunks == ()
    assert selection.skipped_reason
