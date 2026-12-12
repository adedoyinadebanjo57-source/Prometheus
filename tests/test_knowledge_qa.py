# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only answers must cite passages supplied by retrieval."""

from types import SimpleNamespace

import pytest

from prometheus.knowledge_base.models import KnowledgeCitation
from prometheus.knowledge_base.qa import KnowledgeAnswerError, answer_from_citations


def _citation() -> KnowledgeCitation:
    return KnowledgeCitation(
        chunk_id="chunk-1",
        source_id="source-1",
        source_name="fixture.md",
        source_path="fixture.md",
        source_hash="a" * 64,
        domain="web_application_security",
        attribution="Project fixture",
        license_note="Project-authored test data",
        start_offset=0,
        end_offset=40,
        offset_basis="source_text_characters",
        excerpt="Check authorization for every object.",
        score=0.9,
    )


def test_answer_uses_retrieved_text_and_validates_citation_numbers() -> None:
    class FakeClient:
        def chat(self, model, messages, **kwargs):
            assert model == "qwen-test"
            assert "Check authorization for every object" in messages[1]["content"]
            assert "tools" not in kwargs
            return SimpleNamespace(content='{"answer":"Check each object.","citation_numbers":[1]}')

    answer = answer_from_citations(
        "How is authorization checked?",
        (_citation(),),
        client=FakeClient(),
        model="qwen-test",
        context_max_chars=2000,
        context_size=4096,
        output_tokens=500,
    )
    assert answer.citation_numbers == [1]


def test_answer_rejects_citations_not_supplied_by_retrieval() -> None:
    class FakeClient:
        def chat(self, *_args, **_kwargs):
            return SimpleNamespace(content='{"answer":"Unsupported.","citation_numbers":[2]}')

    with pytest.raises(KnowledgeAnswerError, match="invalid cited output"):
        answer_from_citations(
            "Question?",
            (_citation(),),
            client=FakeClient(),
            model="qwen-test",
            context_max_chars=2000,
            context_size=4096,
            output_tokens=500,
        )
