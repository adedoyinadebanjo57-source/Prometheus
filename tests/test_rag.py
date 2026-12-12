# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import hashlib
import shutil
from pathlib import Path

import pytest

from prometheus.database import Database
from prometheus.knowledge import KnowledgeError, KnowledgeService
from prometheus.ollama import OllamaEmbeddingResult
from prometheus.translation import DetectedLanguage, TranslationResult


class DeterministicEmbedder:
    def __init__(self) -> None:
        self.models: list[str] = []
        self.inputs: list[tuple[str, ...]] = []
        self.keepalives: list[int | str] = []

    def embed(self, model: str, inputs: tuple[str, ...], *, keep_alive=0):
        self.models.append(model)
        self.inputs.append(inputs)
        self.keepalives.append(keep_alive)
        vectors = tuple(_vector(text) for text in inputs)
        return OllamaEmbeddingResult(
            model=model,
            embeddings=vectors,
            ollama_version="synthetic-ollama",
            elapsed_ms=1,
            total_duration_ms=1,
            prompt_tokens=len(inputs),
        )


class FakeTranslator:
    name = "fake_google_advanced"
    glossary_resource = "projects/example/locations/global/glossaries/security-en"

    def __init__(self, *, detected_language="es", confidence=0.99, translated_text=None):
        self.detected_language = detected_language
        self.confidence = confidence
        self.translated_text = translated_text
        self.detect_calls: list[str] = []
        self.translation_calls: list[tuple[str, str, str]] = []

    def detect_language(self, text: str) -> DetectedLanguage:
        self.detect_calls.append(text)
        return DetectedLanguage(self.detected_language, self.confidence)

    def translate_text(self, text: str, *, target_language: str, source_language: str) -> TranslationResult:
        self.translation_calls.append((text, source_language, target_language))
        translated = self.translated_text or (
            "The vulnerability allows access to another user's record because object authorization is incorrect."
        )
        return TranslationResult(translated, source_language, target_language, self.name, "general/nmt")


def _vector(text: str) -> tuple[float, ...]:
    lowered = text.casefold()
    concepts = (
        "authorization",
        "object ownership",
        "redirect",
        "dns",
        "xss",
        "cloud",
        "kerberos",
        "prompt injection",
        "citation",
        "spanish",
        "sql",
    )
    result = [float(lowered.count(concept)) for concept in concepts]
    result.append(float(int(hashlib.sha256(text.encode()).hexdigest()[:4], 16) % 13) / 13)
    if not any(result[:-1]):
        result[0] = 0.1
    return tuple(result)


def _service(tmp_path, database, embedder=None, translation_provider=None, **translation_options):
    return KnowledgeService(
        database,
        embedder or DeterministicEmbedder(),
        embedding_model="bge-m3:latest",
        source_root=tmp_path / "knowledge" / "sources",
        vector_root=tmp_path / "knowledge" / "index" / "qdrant",
        max_source_bytes=1_000_000,
        chunk_max_chars=300,
        chunk_overlap_chars=30,
        translation_provider=translation_provider,
        **translation_options,
    )


def test_reviewed_section_label_invalidates_and_rebuilds_index(tmp_path) -> None:
    from prometheus.knowledge_base.classification_store import (
        classification_section_hash,
        review_proposal,
        save_proposal,
    )
    from prometheus.knowledge_base.classifier import KnowledgeClassificationProposal
    from prometheus.knowledge_base.extraction import extract_document

    database = Database(tmp_path / "review.sqlite3")
    source = tmp_path / "notes.md"
    source.write_text("# General Notes\n\nA synthetic section without taxonomy hints.", encoding="utf-8")
    service = _service(tmp_path, database)
    try:
        record = service.ingest_source(
            source,
            domain="web_application_security",
            attribution="Synthetic fixture",
            license_note="Created for tests.",
        )
        service.build_index()
        segment = extract_document(source)[0]
        proposal = KnowledgeClassificationProposal(
            domain="networking_infrastructure",
            subtopics=(),
            content_kind="concept",
            confidence=0.8,
            rationale="Synthetic proposal.",
        )
        proposal_id = save_proposal(
            database,
            record.source_hash,
            classification_section_hash(segment.heading, segment.text),
            "local-model",
            proposal,
        )
        review_proposal(
            database,
            proposal_id,
            proposal,
            operator="reviewer",
            rationale="Checked fixture",
        )
        with pytest.raises(KnowledgeError, match="not built"):
            service.active_index()
        service.build_index()
        hits = service.search("synthetic section", top_k=1)
        assert hits[0].domain == "networking_infrastructure"
        assert hits[0].classification_status == "operator_reviewed"
    finally:
        database.close()


def test_ingest_index_and_search_preserve_manifest_citations(tmp_path) -> None:
    database = Database(tmp_path / "state.sqlite3")
    source = tmp_path / "idor.md"
    source.write_text(
        "# Object authorization\n\nVerify authorization and object ownership before returning each record.",
        encoding="utf-8",
    )
    embedder = DeterministicEmbedder()
    service = _service(tmp_path, database, embedder)
    try:
        record = service.ingest_source(
            source,
            domain="web_application_security",
            subtopics=("IDOR/BOLA", "authorization flaws"),
            attribution="Synthetic test fixture",
            license_note="Created for local tests; permitted for use.",
        )
        index = service.build_index()
        hits = service.search("How should object ownership authorization be checked?", top_k=3)

        assert record.source_hash == hashlib.sha256(source.read_bytes()).hexdigest()
        assert record.subtopics == ("IDOR/BOLA", "authorization flaws")
        assert Path(record.stored_path).is_file()
        assert index.chunk_count >= 1
        assert index.embedding_model == "bge-m3:latest"
        assert embedder.models and set(embedder.models) == {"bge-m3:latest"}
        assert embedder.inputs[-1] == (
            service._preprocess_embedding_text("How should object ownership authorization be checked?"),
        )
        assert all("\r" not in item for batch in embedder.inputs for item in batch)
        assert hits and hits[0].source_id == record.source_id
        assert hits[0].source_name == "idor.md"
        assert hits[0].domain == "web_application_security"
        assert hits[0].attribution == "Synthetic test fixture"
        assert hits[0].license_note.startswith("Created for local tests")
        assert hits[0].subtopics == record.subtopics
        assert hits[0].heading == "Object authorization"
        assert hits[0].excerpt
        assert any("Subtopics: IDOR/BOLA, authorization flaws" in item for batch in embedder.inputs for item in batch)
    finally:
        database.close()


def test_mixed_pdf_passages_receive_distinct_categories_and_kinds(tmp_path) -> None:
    import fitz

    source = tmp_path / "mixed.pdf"
    document = fitz.open()
    page = document.new_page()
    for y, title, body in (
        (72, "Nmap", "A CLI tool for bounded network service inventory."),
        (165, "Netcraft", "A web portal for public reconnaissance information."),
        (258, "DNS Zones", "A theoretical grouping of DNS records."),
        (351, "Cloud Security", "Review AWS IAM configuration as a cloud topic."),
        (444, "SQL Injection", "Review web application query handling."),
    ):
        page.insert_text((72, y), title, fontsize=18)
        page.insert_text((72, y + 22), body, fontsize=10)
    document.save(source)
    document.close()

    database = Database(tmp_path / "state.sqlite3")
    service = _service(tmp_path, database)
    try:
        service.ingest_source(
            source,
            domain="networking_infrastructure",
            attribution="Synthetic fixture",
            license_note="Project-authored test data",
        )
        service.build_index()
        with database.transaction() as connection:
            rows = connection.execute(
                "SELECT heading, domain, content_kind, classification_status FROM knowledge_chunks "
                "ORDER BY page_number, start_offset"
            ).fetchall()
        assert [(row["heading"], row["domain"], row["content_kind"]) for row in rows] == [
            ("Nmap", "networking_infrastructure", "cli_tool"),
            ("Netcraft", "networking_infrastructure", "web_service"),
            ("DNS Zones", "networking_infrastructure", "concept"),
            ("Cloud Security", "cloud_security", "concept"),
            ("SQL Injection", "web_application_security", "concept"),
        ]
        assert all(row["classification_status"] == "section" for row in rows)
    finally:
        database.close()


def test_removed_source_is_excluded_and_active_index_is_invalidated(tmp_path) -> None:
    database = Database(tmp_path / "state.sqlite3")
    service = _service(tmp_path, database)
    first = tmp_path / "first.md"
    second = tmp_path / "second.md"
    first.write_text("# First\n\nNetwork discovery context.", encoding="utf-8")
    second.write_text("# Second\n\nObject authorization context.", encoding="utf-8")
    try:
        removed = service.ingest_source(
            first,
            domain="networking_infrastructure",
            attribution="Synthetic",
            license_note="Project-authored test data",
        )
        service.ingest_source(
            second,
            domain="web_application_security",
            attribution="Synthetic",
            license_note="Project-authored test data",
        )
        service.build_index()
        assert service.search("Network discovery")

        service.remove_source(removed.source_id)
        assert removed.source_id not in {source.source_id for source in service.list_sources()}
        assert removed.source_id in {source.source_id for source in service.list_sources(include_removed=True)}
        assert Path(removed.stored_path).is_file()  # historical raw source stays immutable
        with pytest.raises(KnowledgeError, match="index"):
            service.search("Network discovery")

        service.build_index()
        assert all(hit.source_id != removed.source_id for hit in service.search("authorization"))
        with pytest.raises(KnowledgeError, match="already removed"):
            service.remove_source(removed.source_id)
        restored = service.ingest_source(
            first,
            domain="networking_infrastructure",
            attribution="Synthetic",
            license_note="Project-authored test data",
        )
        assert restored.source_id == removed.source_id
        with pytest.raises(KnowledgeError, match="index"):
            service.search("Network discovery")
        service.build_index()
        assert any(hit.source_id == restored.source_id for hit in service.search("Network discovery"))
    finally:
        database.close()


def test_subtitle_cue_timestamps_survive_ingest_index_and_retrieval(tmp_path) -> None:
    database = Database(tmp_path / "state.sqlite3")
    source = tmp_path / "lesson.vtt"
    original = "WEBVTT\n\n00:00:10.250 --> 00:00:12.000\nCheck object ownership before returning each record.\n"
    source.write_text(original, encoding="utf-8")
    service = _service(tmp_path, database)
    try:
        registered = service.ingest_source(
            source,
            domain="web_application_security",
            subtopics=("IDOR/BOLA",),
            attribution="Synthetic subtitle fixture",
            license_note="Project-authored test-only content.",
            language="en",
        )
        service.build_index()
        citations = service.search("object ownership", top_k=1)

        assert citations
        citation = citations[0]
        assert citation.source_id == registered.source_id
        assert citation.source_name == "lesson.vtt"
        assert citation.language == "en"
        assert citation.time_start_ms == 10_250
        assert citation.time_end_ms == 12_000
        assert citation.offset_basis == "subtitle_file_characters"
        assert original[citation.start_offset : citation.end_offset].strip()
        assert "object ownership" in citation.excerpt
        assert citation.attribution == "Synthetic subtitle fixture"
    finally:
        database.close()


def test_index_can_be_rebuilt_from_immutable_source_copy(tmp_path) -> None:
    database = Database(tmp_path / "state.sqlite3")
    source = tmp_path / "notes.txt"
    source.write_text("Check DNS resolution before each approved redirect.", encoding="utf-8")
    service = _service(tmp_path, database)
    try:
        registered = service.ingest_source(
            source,
            domain="networking_infrastructure",
            attribution="Synthetic source",
            license_note="Test-only generated text.",
        )
        source.write_text("The original source file was changed after ingestion.", encoding="utf-8")
        first = service.build_index()
        first_hits = service.search("DNS resolution and redirect validation", top_k=1)
        shutil.rmtree(service.vector_root)
        rebuilt = service.build_index(rebuild=True)
        rebuilt_hits = service.search("DNS resolution and redirect validation", top_k=1)

        assert first.index_version != rebuilt.index_version
        assert first_hits[0].source_id == registered.source_id
        assert rebuilt_hits[0].source_id == registered.source_id
        assert "approved redirect" in rebuilt_hits[0].excerpt
    finally:
        database.close()


def test_source_registration_requires_attribution_and_usage_note(tmp_path) -> None:
    database = Database(tmp_path / "state.sqlite3")
    source = tmp_path / "notes.md"
    source.write_text("Reference text.", encoding="utf-8")
    service = _service(tmp_path, database)
    try:
        with pytest.raises((KnowledgeError, ValueError)):
            service.ingest_source(source, domain="web_application_security", attribution="", license_note="")
    finally:
        database.close()


def test_html_ingestion_requires_retrieval_source_url(tmp_path) -> None:
    database = Database(tmp_path / "state.sqlite3")
    source = tmp_path / "guide.html"
    source.write_text("<h1>Security</h1><p>Study safely.</p>", encoding="utf-8")
    service = _service(tmp_path, database)
    try:
        with pytest.raises(KnowledgeError, match="--source-url"):
            service.ingest_source(
                source,
                domain="modern_vulnerability_research",
                attribution="Synthetic",
                license_note="Test-only.",
            )
    finally:
        database.close()


def test_search_fails_if_embedding_role_changes_without_reindex(tmp_path) -> None:
    database = Database(tmp_path / "state.sqlite3")
    source = tmp_path / "notes.txt"
    source.write_text("API authorization must be checked per object.", encoding="utf-8")
    service = _service(tmp_path, database)
    try:
        service.ingest_source(
            source,
            domain="api_security",
            attribution="Synthetic",
            license_note="Test-only.",
        )
        service.build_index()
        other_model = KnowledgeService(
            database,
            DeterministicEmbedder(),
            embedding_model="different-embedding:latest",
            source_root=service.source_root,
            vector_root=service.vector_root,
        )
        with pytest.raises(KnowledgeError, match="rebuild"):
            other_model.search("API authorization", top_k=1)
    finally:
        database.close()


def test_backup_contains_sqlite_manifest_and_local_vector_store(tmp_path) -> None:
    database = Database(tmp_path / "state.sqlite3")
    source = tmp_path / "notes.md"
    source.write_text("Use a traceable citation for every claim.", encoding="utf-8")
    service = _service(tmp_path, database)
    try:
        service.ingest_source(
            source,
            domain="modern_vulnerability_research",
            attribution="Synthetic",
            license_note="Test-only.",
        )
        service.build_index()
        result = service.create_backup(tmp_path / "backup")
        assert (result / "metadata.sqlite3").is_file()
        assert (result / "qdrant").is_dir()
        assert (result / "manifest.json").is_file()
        assert (result / "sources").is_dir()
    finally:
        database.close()


def test_pdf_extraction_failure_is_recorded_in_sqlite(tmp_path) -> None:
    database = Database(tmp_path / "state.sqlite3")
    source = tmp_path / "broken.pdf"
    source.write_bytes(b"not a PDF document")
    service = _service(tmp_path, database)
    try:
        with pytest.raises(KnowledgeError, match="PDF"):
            service.ingest_source(
                source,
                domain="modern_vulnerability_research",
                attribution="Synthetic source",
                license_note="Test-only generated data.",
            )
        with database.transaction() as connection:
            event = connection.execute(
                "SELECT source_name, source_hash, domain, status, error_summary "
                "FROM knowledge_ingestion_events ORDER BY created_at DESC LIMIT 1"
            ).fetchone()
        assert event["source_name"] == "broken.pdf"
        assert event["source_hash"] == hashlib.sha256(source.read_bytes()).hexdigest()
        assert event["status"] == "failed"
        assert "could not be opened" in event["error_summary"]
    finally:
        database.close()


def test_google_translation_is_explicit_cached_and_retrievable_in_english(tmp_path) -> None:
    database = Database(tmp_path / "state.sqlite3")
    source = tmp_path / "idor-es.md"
    source.write_text(
        "# Autorización de objetos\n\nLa vulnerabilidad permite acceder a registros ajenos.",
        encoding="utf-8",
    )
    translator = FakeTranslator()
    service = _service(tmp_path, database, translation_provider=translator)
    try:
        registered = service.ingest_source(
            source,
            domain="web_application_security",
            attribution="Synthetic translation fixture",
            license_note="Generated test text; cloud processing permitted.",
            language="es",
        )
        plan = service.translation_plan(registered.source_id)
        assert plan.character_count > 0
        assert not translator.translation_calls

        result = service.translate_source(registered.source_id)
        assert result.translated_chunks == len(plan.pending_chunks)
        assert translator.translation_calls

        index = service.build_index()
        hits = service.search("object authorization vulnerability", top_k=2)
        translated = next(item for item in hits if item.translation_status == "machine_unreviewed")
        assert index.chunk_count >= 2
        assert "object authorization" in translated.excerpt
        assert "acceder a registros ajenos" in (translated.original_excerpt or "")
        assert translated.translation_provider == translator.name
        assert translated.translation_target_language == "en"
        with database.transaction() as connection:
            row = connection.execute(
                "SELECT review_status, source_language, target_language, translation_hash, translated_text "
                "FROM knowledge_translations "
                "WHERE source_id=? LIMIT 1",
                (registered.source_id,),
            ).fetchone()
        assert (row["review_status"], row["source_language"], row["target_language"]) == (
            "machine_unreviewed",
            "es",
            "en",
        )

        reviewed_chunk = plan.pending_chunks[0]
        review_preview = service.translation_review_preview(
            registered.source_id,
            reviewed_chunk.chunk_id,
            source_content_hash=reviewed_chunk.content_hash,
            translation_hash=row["translation_hash"],
        )
        assert review_preview.source_text == reviewed_chunk.text
        assert review_preview.translation_text == row["translated_text"]
        assert review_preview.source_content_hash == reviewed_chunk.content_hash
        assert review_preview.translation_hash == row["translation_hash"]
        assert review_preview.attribution == registered.attribution
        assert review_preview.license_note == registered.license_note

        with pytest.raises(KnowledgeError, match="pair changed"):
            service.review_translation(
                registered.source_id,
                reviewed_chunk.chunk_id,
                source_content_hash="0" * 64,
                translation_hash=row["translation_hash"],
                decision="approve",
                reviewer="synthetic-qualified-reviewer",
                reviewer_qualification="Spanish cybersecurity translator",
                rationale="A stale source hash must never approve a different source chunk.",
                license_confirmed=True,
                privacy_confirmed=True,
            )
        with pytest.raises(KnowledgeError, match="license and privacy"):
            service.review_translation(
                registered.source_id,
                reviewed_chunk.chunk_id,
                source_content_hash=reviewed_chunk.content_hash,
                translation_hash=row["translation_hash"],
                decision="approve",
                reviewer="synthetic-qualified-reviewer",
                reviewer_qualification="Spanish cybersecurity translator",
                rationale="Fixture review must attest both source rights and privacy.",
                license_confirmed=True,
                privacy_confirmed=False,
            )
        review = service.review_translation(
            registered.source_id,
            reviewed_chunk.chunk_id,
            source_content_hash=reviewed_chunk.content_hash,
            translation_hash=row["translation_hash"],
            decision="approve",
            reviewer="synthetic-qualified-reviewer",
            reviewer_qualification="Spanish cybersecurity translator",
            rationale="Synthetic fixture pair reviewed for terminology and meaning.",
            license_confirmed=True,
            privacy_confirmed=True,
        )
        assert review.source_content_hash == reviewed_chunk.content_hash
        with database.transaction() as connection:
            status = connection.execute(
                "SELECT review_status FROM knowledge_translations WHERE source_id=? AND source_chunk_id=?",
                (registered.source_id, reviewed_chunk.chunk_id),
            ).fetchone()["review_status"]
            audit = connection.execute(
                "SELECT license_confirmed, privacy_confirmed, reviewer_qualification "
                "FROM translation_reviews WHERE review_id=?",
                (review.review_id,),
            ).fetchone()
        assert status == "human_approved"
        assert tuple(audit) == (1, 1, "Spanish cybersecurity translator")

        calls_before = len(translator.translation_calls)
        cached = service.translation_plan(registered.source_id)
        assert not cached.pending_chunks
        again = service.translate_source(registered.source_id)
        assert again.cached_chunks == result.translated_chunks
        assert len(translator.translation_calls) == calls_before
    finally:
        database.close()


def test_translation_fails_closed_for_low_confidence_and_over_limit(tmp_path) -> None:
    database = Database(tmp_path / "state.sqlite3")
    source = tmp_path / "unknown.md"
    source.write_text("Texto de seguridad con significado dependiente del contexto.", encoding="utf-8")
    low_confidence = FakeTranslator(confidence=0.2)
    service = _service(tmp_path, database, translation_provider=low_confidence)
    try:
        registered = service.ingest_source(
            source,
            domain="modern_vulnerability_research",
            attribution="Synthetic translation fixture",
            license_note="Test only.",
        )
        with pytest.raises(KnowledgeError, match="confidence"):
            service.translate_source(registered.source_id)
        assert not low_confidence.translation_calls
        with database.transaction() as connection:
            count = connection.execute("SELECT COUNT(*) FROM knowledge_translations").fetchone()[0]
        assert count == 0

        limited = _service(
            tmp_path,
            database,
            translation_provider=FakeTranslator(),
            translation_max_characters=5,
        )
        with pytest.raises(KnowledgeError, match="per-run limit"):
            limited.translate_source(registered.source_id)
        assert not limited.translation_provider.translation_calls
    finally:
        database.close()


@pytest.mark.parametrize("language", ["mixed", "mixed-language", "multilingual", "mul", "und", "undetermined"])
def test_mixed_or_undetermined_language_metadata_blocks_translation_before_provider_calls(tmp_path, language) -> None:
    database = Database(tmp_path / "state.sqlite3")
    source = tmp_path / "mixed-language.md"
    source.write_text(
        "El endpoint returns forbidden cuando falta el scope.",
        encoding="utf-8",
    )
    translator = FakeTranslator()
    service = _service(tmp_path, database, translation_provider=translator)
    try:
        registered = service.ingest_source(
            source,
            domain="api_security",
            attribution="Synthetic mixed-language fixture",
            license_note="Synthetic test text; local-only.",
            language=language,
        )

        with pytest.raises(KnowledgeError, match="marked mixed-language or undetermined"):
            service.translation_plan(registered.source_id)
        with pytest.raises(KnowledgeError, match="split it into single-language sources"):
            service.translate_source(registered.source_id)

        assert translator.detect_calls == []
        assert translator.translation_calls == []
        with database.transaction() as connection:
            count = connection.execute("SELECT COUNT(*) FROM knowledge_translations").fetchone()[0]
        assert count == 0
    finally:
        database.close()
