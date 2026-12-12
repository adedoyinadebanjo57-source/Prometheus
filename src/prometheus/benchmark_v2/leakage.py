# SPDX-License-Identifier: AGPL-3.0-only
"""Audit the full assembled prompt, and keep related templates in one split."""

from __future__ import annotations

import json
import re

_ARTIFICIAL = re.compile(
    r"FIXTURE_(?:POSITIVE|NEGATIVE)|(?:expected[ _-]+answer|answer[ _-]+key|ground[ _-]+truth)|"
    r'"(?:expected_[a-z_]+|answers\.draft|labels\.draft)"\s*:|'
    r"(?:[A-Z]:[\\/](?:Users|home)[\\/]|/home/[^ /]+/|/labels/|\\labels\\)",
    re.I,
)


def audit_prompt(messages: list[dict]) -> str:
    """Return a digest only after inspecting every message including RAG/metadata.

    This catches known artificial cues, not every possible semantic answer leak.
    Legitimate code controls, prior negative results and adversarial page text
    remain evidence; human review is still necessary.
    """
    from prometheus.engagement_ops.state import digest

    encoded = json.dumps(messages, sort_keys=True, ensure_ascii=False)
    if len(encoded.encode()) > 48000:
        raise ValueError("Assembled benchmark prompt exceeds its bound")

    def walk(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if re.fullmatch(
                    r"expected_(?:candidate|outcome|skills|answer)|ground_truth|answer_key", str(key), re.I
                ):
                    raise ValueError("Private label key in assembled model input")
                walk(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                walk(item)
        elif isinstance(value, str):
            if _ARTIFICIAL.search(value):
                raise ValueError("Artificial label or private-path cue in assembled model input")
            if value.lstrip().startswith(("{", "[")):
                try:
                    decoded = json.loads(value)
                except ValueError:
                    return
                walk(decoded)

    walk(messages)
    return digest(messages)


def near_duplicate_pairs(cases: tuple, metadata: dict, *, threshold: float = 0.93) -> list[tuple[str, str]]:
    """Flag near-identical evidence crossing splits, without consulting labels."""
    tokens = {
        c.case_id: set(re.findall(r"[a-z_]{3,}", json.dumps([o.facts for o in c.observations]).lower())) for c in cases
    }
    bad = []
    for i, left in enumerate(cases):
        for right in cases[i + 1 :]:
            if metadata[left.case_id]["split"] == metadata[right.case_id]["split"]:
                continue
            a, b = tokens[left.case_id], tokens[right.case_id]
            if a and b and len(a & b) / len(a | b) >= threshold:
                bad.append((left.case_id, right.case_id))
    return bad
