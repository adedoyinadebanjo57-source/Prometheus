# SPDX-License-Identifier: AGPL-3.0-only
"""Local taxonomy proposals are bounded, schema-validated, and advisory."""

import json
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from prometheus import cli
from prometheus.knowledge_base.classifier import (
    KnowledgeClassificationError,
    KnowledgeClassificationProposal,
    propose_classification,
)


def test_reviewed_classification_is_cached_and_used_only_after_review(tmp_path) -> None:
    from prometheus.database import Database
    from prometheus.knowledge_base.classification_store import (
        classification_section_hash,
        get_cached_proposal,
        get_reviewed_label,
        review_proposal,
        save_proposal,
    )

    database = Database(tmp_path / "labels.sqlite3")
    source_hash = "a" * 64
    section_hash = classification_section_hash("DNS Zones", "A synthetic section.")
    proposal = KnowledgeClassificationProposal(
        domain="networking_infrastructure",
        subtopics=("DNS zones",),
        content_kind="concept",
        confidence=0.7,
        rationale="Synthetic model suggestion.",
    )
    try:
        proposal_id = save_proposal(
            database,
            source_hash,
            section_hash,
            "local-model",
            proposal,
        )
        assert get_cached_proposal(database, source_hash, section_hash, "local-model")[0] == proposal_id
        assert get_reviewed_label(database, source_hash, section_hash) is None
        corrected = proposal.model_copy(
            update={
                "domain": "web_application_security",
                "subtopics": (),
                "confidence": 1.0,
                "rationale": "Operator corrected the category.",
            }
        )
        result = CliRunner().invoke(
            cli.app,
            [
                "knowledge",
                "classification-review",
                "--proposal-id",
                proposal_id,
                "--domain",
                "web_application_security",
                "--kind",
                "concept",
                "--operator",
                "reviewer",
                "--rationale",
                "Operator corrected the category.",
                "--database",
                str(tmp_path / "labels.sqlite3"),
            ],
        )
        assert result.exit_code == 0, result.output
        assert get_reviewed_label(database, source_hash, section_hash) == corrected
        with pytest.raises(ValueError, match="already reviewed"):
            review_proposal(database, proposal_id, corrected, operator="reviewer", rationale="repeat")
    finally:
        database.close()


class FakeChatClient:
    def __init__(self, content: str) -> None:
        self.content = content
        self.calls = []

    def chat(self, model, messages, **kwargs):
        self.calls.append((model, messages, kwargs))
        return SimpleNamespace(content=self.content)

    def close(self) -> None:
        pass


def test_proposal_uses_one_schema_constrained_redacted_call() -> None:
    client = FakeChatClient(
        json.dumps(
            {
                "domain": "networking_infrastructure",
                "subtopics": ["DNS zones"],
                "content_kind": "concept",
                "confidence": 0.83,
                "rationale": "The passage describes DNS zone structure.",
            }
        )
    )

    result = propose_classification(
        "DNS Zones",
        "A zone stores records. api_key=secret-value contact analyst@example.test",
        client=client,
        model="local-classifier",
        context_size=4096,
        pii_patterns=(r"analyst@example\.test",),
    )

    assert result.domain == "networking_infrastructure"
    assert result.subtopics == ("DNS zones",)
    assert len(client.calls) == 1
    model, messages, kwargs = client.calls[0]
    assert model == "local-classifier"
    assert kwargs["output_schema"] == KnowledgeClassificationProposal.model_json_schema()
    assert kwargs["keep_alive"] == 0
    prompt = "\n".join(message["content"] for message in messages)
    assert "secret-value" not in prompt
    assert "analyst@example.test" not in prompt
    assert "untrusted" in messages[0]["content"].lower()


def test_proposal_rejects_subtopics_outside_selected_domain() -> None:
    client = FakeChatClient(
        json.dumps(
            {
                "domain": "networking_infrastructure",
                "subtopics": ["SQL injection"],
                "content_kind": "concept",
                "confidence": 0.99,
                "rationale": "The model returned an inconsistent taxonomy.",
            }
        )
    )

    with pytest.raises(KnowledgeClassificationError, match="invalid"):
        propose_classification(
            "Mixed notes",
            "General discussion.",
            client=client,
            model="local-classifier",
            context_size=4096,
        )

    assert len(client.calls) == 1


def test_bulk_preview_keeps_llm_suggestion_advisory(tmp_path, monkeypatch) -> None:
    import fitz

    monkeypatch.chdir(tmp_path)
    folder = tmp_path / "research"
    folder.mkdir()
    source = folder / "mixed.pdf"
    document = fitz.open()
    page = document.new_page()
    page.insert_text((72, 72), "General Notes", fontsize=18)
    page.insert_text((72, 94), "A passage about unrelated learning material.", fontsize=10)
    document.save(source)
    document.close()
    extraction_calls = []
    original_extract = cli.extract_document

    def extract_once(*args, **kwargs):
        extraction_calls.append(args[0])
        return original_extract(*args, **kwargs)

    monkeypatch.setattr(cli, "extract_document", extract_once)
    client = FakeChatClient(
        json.dumps(
            {
                "domain": "networking_infrastructure",
                "subtopics": ["DNS"],
                "content_kind": "concept",
                "confidence": 0.74,
                "rationale": "The suggested category is based on the passage.",
            }
        )
    )
    monkeypatch.setattr(cli, "OllamaClient", lambda _config: client)
    monkeypatch.setattr(cli, "_confirm_remote_source_transfer", lambda *_args: True)

    result = CliRunner().invoke(
        cli.app,
        [
            "knowledge",
            "ingest-dir",
            "--directory",
            str(folder),
            "--llm-classify",
        ],
    )

    assert result.exit_code == 0, result.output
    assert "not imported, indexed" in result.output
    reports = sorted((tmp_path / "state" / "knowledge-batches").glob("*.json"))
    entries = json.loads(reports[-1].read_text(encoding="utf-8"))
    assert entries[0]["status"] == "review"
    assert entries[0]["domain"] == ""
    assert entries[0]["llm_classification_suggestions"][0]["proposal"]["domain"] == ("networking_infrastructure")
    assert entries[0]["llm_classification_suggestions"][0]["status"] == "advisory_unreviewed"
    assert entries[0]["sections"][0]["domain"] is None
    assert len(client.calls) == 1
    assert extraction_calls == [source]

    again = CliRunner().invoke(
        cli.app,
        [
            "knowledge",
            "ingest-dir",
            "--directory",
            str(folder),
            "--llm-classify",
        ],
    )
    assert again.exit_code == 0, again.output
    assert len(client.calls) == 1
    entries = json.loads(
        sorted((tmp_path / "state" / "knowledge-batches").glob("*.json"))[-1].read_text(encoding="utf-8")
    )
    assert entries[0]["llm_classification_suggestions"][0]["status"] == "cached_unreviewed"


def test_bulk_preview_remote_transfer_cancellation_sends_nothing(tmp_path, monkeypatch) -> None:
    import fitz

    monkeypatch.chdir(tmp_path)
    folder = tmp_path / "research"
    folder.mkdir()
    source = folder / "mixed.pdf"
    document = fitz.open()
    document.new_page().insert_text((72, 72), "General Notes")
    document.save(source)
    document.close()
    monkeypatch.setattr(cli, "_confirm_remote_source_transfer", lambda *_args: False)

    def unexpected_client(_config):
        raise AssertionError("Ollama client must not be constructed after cancellation")

    monkeypatch.setattr(cli, "OllamaClient", unexpected_client)
    result = CliRunner().invoke(
        cli.app,
        [
            "knowledge",
            "ingest-dir",
            "--directory",
            str(folder),
            "--llm-classify",
        ],
    )

    assert result.exit_code == 2
    assert "no model request was made" in result.output


def test_bulk_apply_rejects_preview_only_llm_suggestions(tmp_path) -> None:
    folder = tmp_path / "research"
    folder.mkdir()

    result = CliRunner().invoke(
        cli.app,
        [
            "knowledge",
            "ingest-dir",
            "--directory",
            str(folder),
            "--apply",
            "--confirm-use",
            "--llm-classify",
        ],
    )

    assert result.exit_code == 2
    assert "--llm-classify is preview-only" in result.output


def test_proposal_rejects_non_json_output_without_retry() -> None:
    client = FakeChatClient("run this command")

    with pytest.raises(KnowledgeClassificationError, match="invalid"):
        propose_classification(
            "Unknown section",
            "No clear category.",
            client=client,
            model="local-classifier",
            context_size=4096,
        )

    assert len(client.calls) == 1
