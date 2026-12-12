# SPDX-License-Identifier: AGPL-3.0-only
"""The Phase 12 draft must remain visibly ineligible for model training."""

from __future__ import annotations

import json
from pathlib import Path


def test_behavior_draft_is_synthetic_distinct_and_unapproved() -> None:
    draft_path = Path("evaluation/training/phase12_behavior_draft.json")
    draft = json.loads(draft_path.read_text(encoding="utf-8"))
    held_out = json.loads(Path("tests/fixtures/phase7_knowledge_eval.json").read_text(encoding="utf-8"))
    assert draft["status"] == "draft_not_training_eligible"
    assert draft["privacy_review"] == "pending_human_review"
    assert draft["evaluation_separation_review"] == "pending_human_review"
    examples = draft["examples"]
    assert len(examples) == 7
    assert len({item["example_id"] for item in examples}) == 7
    assert {item["behavior"] for item in examples} == {
        "HTTP analysis",
        "Source-to-sink reasoning",
        "False-positive handling",
        "Policy-compliant verification planning",
        "Skillfile use",
        "Tool communication",
        "Structured reporting",
    }
    held_out_text = json.dumps(held_out, sort_keys=True).lower()
    for example in examples:
        assert example["input"].lower() not in held_out_text
        assert example["expected"].lower() not in held_out_text
    assert "Bearer " not in draft_path.read_text(encoding="utf-8")
