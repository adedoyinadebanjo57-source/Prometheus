# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded, cited reference context for advisory review, never target evidence."""

from __future__ import annotations

import json
import re
from collections.abc import Callable

from prometheus.engagement_ops.state import safe_text
from prometheus.knowledge_base.models import KnowledgeCitation
from prometheus.scope import redact_url_for_log
from prometheus.skill_ops.intelligence import SkillRecommendation


def retrieve_review_knowledge(
    recommendations: tuple[SkillRecommendation, ...],
    retriever: Callable[[str], tuple[KnowledgeCitation, ...]],
    *,
    maximum_references: int = 5,
    maximum_bytes: int = 8000,
) -> tuple[dict, ...]:
    """Retrieve once using category/features, preserving source identity/locators.

    Queries omit URLs, evidence excerpts, credentials and parameter values. Local
    knowledge is untrusted reference material, distinct from assessment evidence.
    Source paths are reduced to filenames. A requested retrieval failure is not
    converted into an apparently successful uncited response.
    """
    if not 1 <= maximum_references <= 5 or not 512 <= maximum_bytes <= 8000:
        raise ValueError("Unsupported advisory knowledge bounds")
    categories = sorted({r.skill_id for r in recommendations[:5]})
    features = sorted({f for r in recommendations[:5] for f in r.supporting_features})
    query = (
        "Security analysis prerequisites evidence uncertainty mitigation: "
        + ", ".join(categories)
        + ". Recorded features: "
        + ", ".join(features)
    )[:1500]
    retrieved = retriever(query)
    if not isinstance(retrieved, tuple) or any(not isinstance(c, KnowledgeCitation) for c in retrieved):
        raise ValueError("Knowledge retrieval returned unsupported citation metadata")
    selected: list[dict] = []
    seen: dict[str, KnowledgeCitation] = {}
    for citation in retrieved[:20]:
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,160}", citation.chunk_id):
            raise ValueError("Unsupported knowledge chunk identity")
        if not re.fullmatch(r"[0-9a-f]{64}", citation.source_hash):
            raise ValueError("Unsupported knowledge source hash")
        if citation.chunk_id in seen:
            if seen[citation.chunk_id] != citation:
                raise ValueError("Conflicting knowledge citation identity")
            continue
        seen[citation.chunk_id] = citation
        excerpt = safe_text(citation.excerpt, 400)
        original = safe_text(citation.original_excerpt, 400) if citation.original_excerpt else None
        reference = {
            "chunk_id": citation.chunk_id,
            "source_id": safe_text(citation.source_id, 160),
            "source_name": safe_text(citation.source_name, 120),
            "source_path": safe_text(citation.source_path.replace("\\", "/").rsplit("/", 1)[-1], 120),
            "source_hash": citation.source_hash,
            "domain": citation.domain,
            "attribution": safe_text(citation.attribution, 300),
            "license_note": safe_text(citation.license_note, 300),
            "source_url": redact_url_for_log(citation.source_url) if citation.source_url else None,
            "heading": safe_text(citation.heading, 160) if citation.heading else None,
            "page_number": citation.page_number,
            "start_offset": citation.start_offset,
            "end_offset": citation.end_offset,
            "offset_basis": citation.offset_basis,
            "time_start_ms": citation.time_start_ms,
            "time_end_ms": citation.time_end_ms,
            "excerpt": excerpt,
            "original_excerpt": original,
            "original_chunk_id": citation.original_chunk_id,
            "translation_status": citation.translation_status,
            "excerpt_truncated": (len(citation.excerpt) > 400 or len(citation.original_excerpt or "") > 400),
        }
        if len(json.dumps([*selected, reference], ensure_ascii=False).encode()) > maximum_bytes:
            if not selected:
                raise ValueError("Knowledge citation exceeds advisory context bound")
            break
        selected.append(reference)
        if len(selected) == maximum_references:
            break
    return tuple(selected)
