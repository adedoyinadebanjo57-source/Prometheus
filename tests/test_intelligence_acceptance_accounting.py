# SPDX-License-Identifier: AGPL-3.0-only
"""A schema-valid stop must not be presented as a useful model recommendation."""

from tools.qa.target_intelligence_acceptance import model_acceptance


def test_stopping_with_eligible_human_questions_is_not_semantic_acceptance():
    planned = {
        "hypotheses": [{"hypothesis_id": "owned", "recommended": True}],
        "model_review": {"proposal": {"decision": "stop", "hypothesis_ids": []}},
    }
    assert model_acceptance(planned)["status"] == "not_demonstrated"


def test_unknown_or_ineligible_questions_cannot_pass_model_acceptance():
    for chosen in ("foreign", "completed"):
        planned = {
            "hypotheses": [{"hypothesis_id": "completed", "recommended": False}],
            "model_review": {"proposal": {"decision": "review", "hypothesis_ids": [chosen]}},
        }
        assert model_acceptance(planned)["status"] == "not_demonstrated"


def test_actual_eligible_review_is_recorded_as_a_narrow_development_check():
    planned = {
        "hypotheses": [{"hypothesis_id": "owned", "recommended": True}],
        "model_review": {"proposal": {"decision": "review", "hypothesis_ids": ["owned"]}},
    }
    assert model_acceptance(planned)["status"] == "demonstrated"
