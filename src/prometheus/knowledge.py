# SPDX-License-Identifier: AGPL-3.0-only
"""Local, provenance-preserving cybersecurity knowledge ingestion and retrieval."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import sqlite3
import unicodedata
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol
from urllib.parse import urlsplit

from pydantic import ValidationError

from prometheus.database import Database
from prometheus.knowledge_base.classification_store import classification_section_hash, get_reviewed_label
from prometheus.knowledge_base.extraction import KnowledgeExtractionError, KnowledgeSegment, extract_document
from prometheus.knowledge_base.models import (
    SUPPORTED_EXTENSIONS,
    KnowledgeChunkRecord,
    KnowledgeCitation,
    KnowledgeDomain,
    KnowledgeIndexRecord,
    KnowledgeSourceRecord,
    TranslationReviewPreview,
    TranslationReviewRecord,
)
from prometheus.knowledge_base.taxonomy import classify_section
from prometheus.ollama import OllamaEmbeddingResult, OllamaError
from prometheus.redaction import redact_sensitive_text
from prometheus.scope import redact_url_for_log
from prometheus.translation import TranslationError, TranslationProvider
from prometheus.vector_store import QdrantVectorStore

EXTRACTION_VERSION = "knowledge-extraction-v1"
CHUNKING_VERSION = "knowledge-section-chunk-v2"
EMBEDDING_PREPROCESSING_VERSION = "embedding-text-v2"
_EMAIL = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_LANGUAGE_NEEDS_REVIEW = frozenset({"mixed", "mixed-language", "multilingual", "mul", "und", "undetermined"})


class KnowledgeError(RuntimeError):
    """Raised when knowledge source or index state is invalid or incomplete."""


@dataclass(frozen=True, slots=True)
class TranslationPlan:
    source: KnowledgeSourceRecord
    pending_chunks: tuple[KnowledgeChunkRecord, ...]
    cached_chunks: int
    known_english_chunks: int
    character_count: int


@dataclass(frozen=True, slots=True)
class TranslationRun:
    source_id: str
    translated_chunks: int
    cached_chunks: int
    skipped_english_chunks: int
    translated_characters: int


class EmbeddingClient(Protocol):
    def embed(
        self,
        model: str,
        inputs: str | tuple[str, ...] | list[str],
        *,
        keep_alive: int | str = 0,
    ) -> OllamaEmbeddingResult: ...


class KnowledgeService:
    """Manage licensed source ingestion, optional translation and cited RAG.

    Indexing uses an independent embedding model and does not alter chat weights.
    """

    def __init__(
        self,
        database: Database,
        embedder: EmbeddingClient,
        *,
        embedding_model: str,
        source_root: str | Path = "knowledge/sources",
        vector_root: str | Path = "knowledge/index/qdrant",
        max_source_bytes: int = 25_000_000,
        chunk_max_chars: int = 3000,
        chunk_overlap_chars: int = 300,
        embedding_batch_size: int = 8,
        search_top_k: int = 5,
        minimum_similarity: float = 0.0,
        pii_patterns: tuple[str, ...] = (),
        translation_provider: TranslationProvider | None = None,
        translation_max_characters: int = 100_000,
        translation_minimum_confidence: float = 0.80,
        vector_store_factory=QdrantVectorStore,
    ) -> None:
        if not embedding_model.strip():
            raise ValueError("configured embedding model is required")
        if max_source_bytes <= 0:
            raise ValueError("maximum knowledge source size must be positive")
        if chunk_max_chars < 128 or not 0 <= chunk_overlap_chars < chunk_max_chars:
            raise ValueError("knowledge chunk size and overlap are inconsistent")
        if not 1 <= embedding_batch_size <= 64:
            raise ValueError("embedding batch size must be between 1 and 64")
        if not 1 <= search_top_k <= 20 or not -1 <= minimum_similarity <= 1:
            raise ValueError("knowledge search limits are outside their supported range")
        self.database = database
        self.embedder = embedder
        self.embedding_model = embedding_model
        self.source_root = Path(source_root).resolve()
        self.vector_root = Path(vector_root).resolve()
        self.manifest_path = self.source_root.parent / "manifest.json"
        self.max_source_bytes = max_source_bytes
        self.chunk_max_chars = chunk_max_chars
        self.chunk_overlap_chars = chunk_overlap_chars
        self.embedding_batch_size = embedding_batch_size
        self.search_top_k = search_top_k
        self.minimum_similarity = minimum_similarity
        self.pii_patterns = pii_patterns
        self.translation_provider = translation_provider
        if not 1 <= translation_max_characters <= 2_000_000:
            raise ValueError("translation character limit is outside the supported range")
        if not 0.0 <= translation_minimum_confidence <= 1.0:
            raise ValueError("translation language confidence threshold must be between 0 and 1")
        self.translation_max_characters = translation_max_characters
        self.translation_minimum_confidence = translation_minimum_confidence
        self.vector_store_factory = vector_store_factory

    def ingest_source(
        self,
        source_path: str | Path,
        *,
        domain: KnowledgeDomain,
        attribution: str,
        license_note: str,
        subtopics: tuple[str, ...] = (),
        source_url: str | None = None,
        language: str | None = None,
        ocr: bool = False,
        ocr_language: str = "eng",
    ) -> KnowledgeSourceRecord:
        """Copy a permitted local source with attribution and position metadata.

        The source is checked before extraction; index construction is a later,
        explicit step and does not change model weights.
        """
        path = Path(source_path)
        try:
            resolved = path.resolve(strict=True)
            if not resolved.is_file():
                raise KnowledgeError("knowledge source must be a local file")
            size = resolved.stat().st_size
        except OSError as exc:
            raise KnowledgeError("knowledge source file is not available") from exc
        extension = resolved.suffix.lower()
        if extension not in SUPPORTED_EXTENSIONS:
            raise KnowledgeError(f"unsupported knowledge file type: {extension or 'no extension'}")
        if size <= 0 or size > self.max_source_bytes:
            raise KnowledgeError(f"source size must be 1 to {self.max_source_bytes} bytes")
        if ocr and extension != ".pdf":
            raise KnowledgeError("opt-in OCR is available only for PDF sources")
        safe_ocr_language = self._sanitize(ocr_language, 64) if ocr else None
        if ocr and (not safe_ocr_language or not re.fullmatch(r"[A-Za-z0-9_+.-]{2,64}", safe_ocr_language)):
            raise KnowledgeError("OCR language must be a Tesseract language code such as eng or eng+deu")
        if not attribution.strip() or not license_note.strip():
            raise KnowledgeError("source attribution and license/usage note are required")
        safe_url = self._validate_source_url(source_url)
        safe_url = self._sanitize(safe_url, 2000) if safe_url else None
        safe_attribution = self._sanitize(attribution, 500)
        safe_license_note = self._sanitize(license_note, 1000)
        safe_language = self._sanitize(language, 35) if language else None
        safe_subtopics = tuple(dict.fromkeys(item for value in subtopics if (item := self._sanitize(value, 100))))
        if len(safe_subtopics) > 30:
            raise KnowledgeError("a source may have at most 30 subtopic tags")
        if not safe_attribution or not safe_license_note:
            raise KnowledgeError("source attribution and license/usage note are required after redaction")
        source_name = self._sanitize(self._safe_source_name(resolved.name), 255)
        try:
            source_bytes = resolved.read_bytes()
            if len(source_bytes) != size:
                raise KnowledgeError("knowledge source changed while it was being read")
            source_hash = hashlib.sha256(source_bytes).hexdigest()
            try:
                segments = extract_document(
                    resolved,
                    source_url=safe_url,
                    ocr=ocr,
                    ocr_language=safe_ocr_language or "eng",
                )
            except KnowledgeExtractionError as exc:
                self._record_ingestion_event(
                    source_name=source_name,
                    source_hash=source_hash,
                    domain=domain,
                    status="failed",
                    error_summary=self._sanitize(str(exc), 1000),
                )
                raise
        except OSError as exc:
            raise KnowledgeError(str(exc)) from exc
        except KnowledgeExtractionError as exc:
            raise KnowledgeError(str(exc)) from exc
        if not segments:
            reason = "knowledge source contains no extractable text"
            self._record_ingestion_event(
                source_name=source_name,
                source_hash=source_hash,
                domain=domain,
                status="failed",
                error_summary=reason,
            )
            raise KnowledgeError(reason)
        metadata = {
            "source_hash": source_hash,
            "source_name": source_name,
            "domain": domain,
            "subtopics": safe_subtopics,
            "attribution": safe_attribution,
            "license_note": safe_license_note,
            "source_url": safe_url,
            "language": safe_language,
            "ocr_language": safe_ocr_language,
            "extraction_version": EXTRACTION_VERSION,
        }
        identity = json.dumps(metadata, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        source_id = str(uuid.uuid5(uuid.NAMESPACE_URL, identity))
        destination = self.source_root / domain / f"{source_id}{extension}"
        destination.parent.mkdir(parents=True, exist_ok=True)
        created_file = False
        registered = False
        try:
            with destination.open("xb") as handle:
                handle.write(source_bytes)
            created_file = True
        except FileExistsError:
            if hashlib.sha256(destination.read_bytes()).hexdigest() != source_hash:
                raise KnowledgeError("immutable source path already contains different bytes") from None
        stored = KnowledgeSourceRecord(
            source_id=source_id,
            source_hash=source_hash,
            source_name=source_name,
            stored_path=str(destination.resolve()),
            extension=extension,
            domain=domain,
            subtopics=safe_subtopics,
            attribution=safe_attribution,
            license_note=safe_license_note,
            source_url=safe_url,
            language=safe_language,
            ocr_language=safe_ocr_language,
            extraction_version=EXTRACTION_VERSION,
        )
        try:
            with self.database.transaction() as connection:
                previous = connection.execute(
                    "SELECT active FROM knowledge_sources WHERE source_id=?", (source_id,)
                ).fetchone()
                connection.execute(
                    """INSERT OR IGNORE INTO knowledge_sources(
                         source_id, source_hash, source_name, stored_path, extension, domain,
                         attribution, license_note, subtopics_json, source_url, language, ingested_at,
                         extraction_version, source_manifest_json
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        stored.source_id,
                        stored.source_hash,
                        stored.source_name,
                        stored.stored_path,
                        stored.extension,
                        stored.domain,
                        stored.attribution,
                        stored.license_note,
                        json.dumps(stored.subtopics, ensure_ascii=False),
                        stored.source_url,
                        stored.language,
                        stored.ingested_at.isoformat(),
                        stored.extraction_version,
                        stored.model_dump_json(),
                    ),
                )
                self._record_ingestion_event(
                    connection=connection,
                    source_name=stored.source_name,
                    source_hash=stored.source_hash,
                    domain=stored.domain,
                    status="ingested",
                    error_summary=None,
                )
                row = connection.execute(
                    "SELECT source_manifest_json FROM knowledge_sources WHERE source_id=?",
                    (source_id,),
                ).fetchone()
                if previous is None or not previous["active"]:
                    connection.execute("UPDATE knowledge_sources SET active=1 WHERE source_id=?", (source_id,))
                    if previous is not None:
                        connection.execute(
                            "INSERT INTO knowledge_source_actions VALUES (?, ?, 'reactivated', ?)",
                            (str(uuid.uuid4()), source_id, datetime.now(UTC).isoformat()),
                        )
                    self._invalidate_index(connection)
            registered = True
            saved = KnowledgeSourceRecord.model_validate_json(row["source_manifest_json"])
            self._write_manifest()
            return saved
        except Exception:
            if created_file and not registered:
                destination.unlink(missing_ok=True)
            raise

    def list_sources(self, *, include_removed: bool = False) -> tuple[KnowledgeSourceRecord, ...]:
        with self.database.transaction() as connection:
            rows = connection.execute(
                "SELECT source_manifest_json FROM knowledge_sources "
                + ("" if include_removed else "WHERE active=1 ")
                + "ORDER BY domain, source_name, source_id"
            ).fetchall()
        return tuple(KnowledgeSourceRecord.model_validate_json(row["source_manifest_json"]) for row in rows)

    def remove_source(self, source_id: str) -> KnowledgeSourceRecord:
        """Remove one source from future use while retaining immutable audit history."""
        with self.database.transaction() as connection:
            row = connection.execute(
                "SELECT source_manifest_json, active FROM knowledge_sources WHERE source_id=?",
                (source_id,),
            ).fetchone()
            if row is None:
                raise KnowledgeError("knowledge source ID was not found")
            if not row["active"]:
                raise KnowledgeError("knowledge source was already removed")
            source = KnowledgeSourceRecord.model_validate_json(row["source_manifest_json"])
            connection.execute("UPDATE knowledge_sources SET active=0 WHERE source_id=?", (source_id,))
            connection.execute(
                "INSERT INTO knowledge_source_actions VALUES (?, ?, 'removed', ?)",
                (str(uuid.uuid4()), source_id, datetime.now(UTC).isoformat()),
            )
            self._invalidate_index(connection)
        self._write_manifest()
        return source

    @staticmethod
    def _invalidate_index(connection: sqlite3.Connection) -> None:
        connection.execute("UPDATE knowledge_indices SET status='historical' WHERE status='active'")
        connection.execute("DELETE FROM knowledge_state WHERE state_key='active_index_id'")

    def translation_plan(self, source_id: str, *, target_language: str = "en") -> TranslationPlan:
        if target_language != "en":
            raise KnowledgeError("the configured translation workflow currently targets English only")
        source = next((item for item in self.list_sources() if item.source_id == source_id), None)
        if source is None:
            raise KnowledgeError("knowledge source ID was not found")
        if self._language_needs_review(source.language):
            raise KnowledgeError(
                f"source {source.source_name} is marked mixed-language or undetermined; "
                "review and split it into single-language sources, or correct its language metadata "
                "after verifying every segment before translation"
            )
        chunks = self._extract_all_chunks((source,))
        with self.database.transaction() as connection:
            rows = connection.execute(
                """SELECT source_chunk_id, source_content_hash FROM knowledge_translations
                   WHERE source_id=? AND target_language=? AND review_status != 'rejected'""",
                (source_id, target_language),
            ).fetchall()
        cached = {row["source_chunk_id"]: row["source_content_hash"] for row in rows}
        pending = tuple(
            chunk
            for chunk in chunks
            if cached.get(chunk.chunk_id) != chunk.content_hash and not self._is_english(chunk.language)
        )
        known_english = sum(1 for chunk in chunks if self._is_english(chunk.language))
        cached_count = len(chunks) - len(pending) - known_english
        return TranslationPlan(
            source=source,
            pending_chunks=pending,
            cached_chunks=max(0, cached_count),
            known_english_chunks=known_english,
            character_count=sum(len(chunk.text) for chunk in pending),
        )

    def translate_source(self, source_id: str, *, target_language: str = "en") -> TranslationRun:
        if self.translation_provider is None:
            raise KnowledgeError("Google Cloud Translation is not configured or enabled")
        plan = self.translation_plan(source_id, target_language=target_language)
        if plan.character_count > self.translation_max_characters:
            raise KnowledgeError(
                f"translation requires {plan.character_count} characters; configured per-run limit is "
                f"{self.translation_max_characters}"
            )
        translated_chunks = 0
        skipped_english = plan.known_english_chunks
        sent_characters = 0
        for chunk in plan.pending_chunks:
            source_language = chunk.language
            confidence: float | None = None
            if not source_language:
                try:
                    detected = self.translation_provider.detect_language(chunk.text)
                except TranslationError as exc:
                    raise KnowledgeError(str(exc)) from exc
                if detected.confidence < self.translation_minimum_confidence:
                    raise KnowledgeError(
                        "language detection confidence is below the configured threshold for "
                        f"source chunk {chunk.chunk_id[:12]}; provide a source language when ingesting"
                    )
                source_language = detected.language_code
                confidence = detected.confidence
            if self._is_english(source_language):
                skipped_english += 1
                continue
            try:
                result = self.translation_provider.translate_text(
                    chunk.text,
                    target_language=target_language,
                    source_language=source_language,
                )
            except TranslationError as exc:
                raise KnowledgeError(str(exc)) from exc
            if result.target_language != target_language:
                raise KnowledgeError("translation provider returned a different target language")
            if result.source_language and not self._same_language(result.source_language, source_language):
                raise KnowledgeError("translation provider detected a different source language")
            translated = self._sanitize(result.translated_text, self.chunk_max_chars * 4)
            if not translated:
                raise KnowledgeError("translation became empty after local redaction")
            maximum_translation_chars = max(128, min(self.chunk_max_chars * 2, 5900))
            if len(translated) > maximum_translation_chars:
                raise KnowledgeError(
                    f"translation for source chunk {chunk.chunk_id[:12]} exceeds "
                    f"{maximum_translation_chars} characters; no truncated translation was stored"
                )
            translation_hash = hashlib.sha256(translated.encode("utf-8")).hexdigest()
            created_at = datetime.now(UTC).isoformat()
            provider_name = getattr(self.translation_provider, "name", result.provider)
            glossary_resource = getattr(self.translation_provider, "glossary_resource", None)
            with self.database.transaction() as connection:
                connection.execute(
                    """INSERT INTO knowledge_translations(
                         source_id, source_chunk_id, source_content_hash, source_language,
                         target_language, detected_confidence, translated_text, translation_hash,
                         provider, model, glossary_resource, review_status, created_at
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'machine_unreviewed', ?)
                       ON CONFLICT(source_id, source_chunk_id, target_language) DO UPDATE SET
                         source_content_hash=excluded.source_content_hash,
                         source_language=excluded.source_language,
                         detected_confidence=excluded.detected_confidence,
                         translated_text=excluded.translated_text,
                         translation_hash=excluded.translation_hash,
                         provider=excluded.provider,
                         model=excluded.model,
                         glossary_resource=excluded.glossary_resource,
                         review_status='machine_unreviewed',
                         created_at=excluded.created_at""",
                    (
                        chunk.source_id,
                        chunk.chunk_id,
                        chunk.content_hash,
                        source_language,
                        target_language,
                        confidence,
                        translated,
                        translation_hash,
                        provider_name,
                        result.model,
                        glossary_resource,
                        created_at,
                    ),
                )
            translated_chunks += 1
            sent_characters += len(chunk.text)
        return TranslationRun(
            source_id=source_id,
            translated_chunks=translated_chunks,
            cached_chunks=plan.cached_chunks,
            skipped_english_chunks=skipped_english,
            translated_characters=sent_characters,
        )

    def review_translation(
        self,
        source_id: str,
        source_chunk_id: str,
        *,
        source_content_hash: str,
        translation_hash: str,
        decision: str,
        reviewer: str,
        reviewer_qualification: str,
        rationale: str,
        license_confirmed: bool,
        privacy_confirmed: bool,
        target_language: str = "en",
    ) -> TranslationReviewRecord:
        """Record a human decision bound to the exact original and translated chunk hashes."""
        self.translation_review_preview(
            source_id,
            source_chunk_id,
            source_content_hash=source_content_hash,
            translation_hash=translation_hash,
            target_language=target_language,
        )
        if decision not in {"approve", "reject"}:
            raise KnowledgeError("translation review decision must be approve or reject")
        if not re.fullmatch(r"[0-9a-f]{64}", source_content_hash):
            raise KnowledgeError("source content hash must be a lowercase SHA-256 digest")
        if not re.fullmatch(r"[0-9a-f]{64}", translation_hash):
            raise KnowledgeError("translation hash must be a lowercase SHA-256 digest")
        safe_reviewer = self._sanitize(reviewer, 120)
        safe_qualification = self._sanitize(reviewer_qualification, 500)
        safe_rationale = self._sanitize(rationale, 2000)
        if not safe_reviewer or not safe_qualification or not safe_rationale:
            raise KnowledgeError("reviewer, qualification, and rationale are required")
        if decision == "approve" and not (license_confirmed and privacy_confirmed):
            raise KnowledgeError(
                "approval requires explicit license and privacy confirmation for this exact source pair"
            )

        review = TranslationReviewRecord(
            review_id=str(uuid.uuid4()),
            source_id=source_id,
            source_chunk_id=source_chunk_id,
            source_content_hash=source_content_hash,
            translation_hash=translation_hash,
            target_language=target_language,
            decision="approved" if decision == "approve" else "rejected",
            reviewer=safe_reviewer,
            reviewer_qualification=safe_qualification,
            rationale=safe_rationale,
            license_confirmed=license_confirmed,
            privacy_confirmed=privacy_confirmed,
        )
        with self.database.transaction() as connection:
            row = connection.execute(
                """SELECT t.source_content_hash, t.translation_hash, s.source_manifest_json
                   FROM knowledge_translations t JOIN knowledge_sources s ON s.source_id=t.source_id
                   WHERE t.source_id=? AND t.source_chunk_id=? AND t.target_language=?""",
                (source_id, source_chunk_id, target_language),
            ).fetchone()
            if row is None:
                raise KnowledgeError("translation pair was not found")
            if row["source_content_hash"] != source_content_hash or row["translation_hash"] != translation_hash:
                raise KnowledgeError("translation pair changed; review the current exact source and translation hashes")
            try:
                source = KnowledgeSourceRecord.model_validate_json(row["source_manifest_json"])
            except ValueError as exc:
                raise KnowledgeError("source license and provenance metadata are invalid") from exc
            if not source.attribution.strip() or not source.license_note.strip():
                raise KnowledgeError("source attribution and license metadata are required for review")
            connection.execute(
                """INSERT INTO translation_reviews(
                     review_id, source_id, source_chunk_id, target_language,
                     source_content_hash, translation_hash, decision, reviewer,
                     reviewer_qualification, rationale, license_confirmed, privacy_confirmed,
                     reviewed_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    review.review_id,
                    review.source_id,
                    review.source_chunk_id,
                    review.target_language,
                    review.source_content_hash,
                    review.translation_hash,
                    review.decision,
                    review.reviewer,
                    review.reviewer_qualification,
                    review.rationale,
                    int(review.license_confirmed),
                    int(review.privacy_confirmed),
                    review.reviewed_at.isoformat(),
                ),
            )
            changed = connection.execute(
                """UPDATE knowledge_translations SET review_status=?
                   WHERE source_id=? AND source_chunk_id=? AND target_language=?
                     AND source_content_hash=? AND translation_hash=?""",
                (
                    "human_approved" if decision == "approve" else "rejected",
                    source_id,
                    source_chunk_id,
                    target_language,
                    source_content_hash,
                    translation_hash,
                ),
            ).rowcount
            if changed != 1:
                raise KnowledgeError("translation pair changed during review; no approval was recorded")
        return review

    def translation_review_preview(
        self,
        source_id: str,
        source_chunk_id: str,
        *,
        source_content_hash: str,
        translation_hash: str,
        target_language: str = "en",
    ) -> TranslationReviewPreview:
        """Return the current exact source and machine translation for a local human review."""
        if target_language != "en":
            raise KnowledgeError("the configured translation workflow currently targets English only")
        source = next((item for item in self.list_sources() if item.source_id == source_id), None)
        if source is None:
            raise KnowledgeError("knowledge source ID was not found")
        chunk = next(
            (item for item in self._extract_all_chunks((source,)) if item.chunk_id == source_chunk_id),
            None,
        )
        if chunk is None or chunk.content_hash != source_content_hash:
            raise KnowledgeError("translation pair changed; current source chunk no longer matches its hash")
        with self.database.transaction() as connection:
            row = connection.execute(
                """SELECT source_content_hash, translation_hash, source_language, target_language,
                          translated_text
                   FROM knowledge_translations
                   WHERE source_id=? AND source_chunk_id=? AND target_language=?""",
                (source_id, source_chunk_id, target_language),
            ).fetchone()
        if row is None:
            raise KnowledgeError("translation pair was not found")
        if (
            row["source_content_hash"] != source_content_hash
            or row["translation_hash"] != translation_hash
            or hashlib.sha256(row["translated_text"].encode("utf-8")).hexdigest() != translation_hash
        ):
            raise KnowledgeError("translation pair changed; review the current exact source and translation hashes")
        if not source.attribution.strip() or not source.license_note.strip():
            raise KnowledgeError("source attribution and license metadata are required for review")
        return TranslationReviewPreview(
            source_id=source_id,
            source_chunk_id=source_chunk_id,
            source_name=source.source_name,
            source_content_hash=source_content_hash,
            translation_hash=translation_hash,
            source_language=row["source_language"],
            target_language=row["target_language"],
            source_text=chunk.text,
            translation_text=row["translated_text"],
            attribution=source.attribution,
            license_note=source.license_note,
            heading=chunk.heading,
            page_number=chunk.page_number,
            time_start_ms=chunk.time_start_ms,
            time_end_ms=chunk.time_end_ms,
            start_offset=chunk.start_offset,
            end_offset=chunk.end_offset,
            offset_basis=chunk.offset_basis,
        )

    def build_index(self, *, rebuild: bool = False) -> KnowledgeIndexRecord:
        sources = self.list_sources()
        if not sources:
            raise KnowledgeError("knowledge library has no registered sources")
        chunks = self._with_cached_translations(self._extract_all_chunks(sources))
        if not chunks:
            raise KnowledgeError("registered sources produced no indexable chunks")
        manifest_hash = self._manifest_hash(sources, chunks)
        if not rebuild:
            with self.database.transaction() as connection:
                existing = connection.execute(
                    """SELECT * FROM knowledge_indices
                       WHERE manifest_hash=? AND embedding_model=?
                       ORDER BY created_at DESC LIMIT 1""",
                    (manifest_hash, self.embedding_model),
                ).fetchone()
            if existing is not None:
                with self.vector_store_factory(self.vector_root) as store:
                    exists = store.collection_exists(existing["collection_name"])
                    count = store.count(existing["collection_name"]) if exists else 0
                if exists and count == len(chunks):
                    self._activate_index(existing["index_id"])
                    return KnowledgeIndexRecord.model_validate(
                        {key: existing[key] for key in KnowledgeIndexRecord.model_fields}
                    )

        index_id = str(uuid.uuid4())
        index_version = f"{manifest_hash[:12]}-{index_id[:8]}"
        collection_name = f"kb_{index_id.replace('-', '')[:24]}"
        qdrant_created = False
        dimensions: int | None = None
        try:
            with self.vector_store_factory(self.vector_root) as store:
                for offset in range(0, len(chunks), self.embedding_batch_size):
                    batch = chunks[offset : offset + self.embedding_batch_size]
                    embedding_inputs = tuple(self._embedding_text(item) for item in batch)
                    is_last_batch = offset + self.embedding_batch_size >= len(chunks)
                    result = self.embedder.embed(
                        self.embedding_model,
                        embedding_inputs,
                        keep_alive=0 if is_last_batch else "5m",
                    )
                    vectors = self._validate_embeddings(result, len(batch))
                    if dimensions is None:
                        dimensions = len(vectors[0])
                        store.create_collection(collection_name, dimensions)
                        qdrant_created = True
                    if any(len(vector) != dimensions for vector in vectors):
                        raise KnowledgeError("embedding dimensions changed during indexing")
                    store.upsert(
                        collection_name,
                        index_id,
                        tuple(item.chunk_id for item in batch),
                        vectors,
                    )
            if dimensions is None:
                raise KnowledgeError("embedding service returned no vectors")
            created_at = datetime.now(UTC)
            index = KnowledgeIndexRecord(
                index_id=index_id,
                index_version=index_version,
                manifest_hash=manifest_hash,
                embedding_model=self.embedding_model,
                collection_name=collection_name,
                dimensions=dimensions,
                chunk_count=len(chunks),
                created_at=created_at,
            )
            with self.database.transaction() as connection:
                connection.execute("UPDATE knowledge_indices SET status='historical' WHERE status='active'")
                connection.execute(
                    """INSERT INTO knowledge_indices(
                         index_id, index_version, manifest_hash, embedding_model, vector_store,
                         collection_name, dimensions, chunk_count, status, created_at
                       ) VALUES (?, ?, ?, ?, 'qdrant_local', ?, ?, ?, 'active', ?)""",
                    (
                        index.index_id,
                        index.index_version,
                        index.manifest_hash,
                        index.embedding_model,
                        index.collection_name,
                        index.dimensions,
                        index.chunk_count,
                        index.created_at.isoformat(),
                    ),
                )
                connection.executemany(
                    """INSERT INTO knowledge_chunks(
                         index_id, chunk_id, source_id, text, original_excerpt, content_hash,
                         domain, subtopics_json, content_kind, classification_status,
                         language, original_chunk_id, translation_status, translation_provider,
                         translation_model, translation_target_language, translation_glossary_resource,
                         heading, page_number, time_start_ms, time_end_ms, start_offset, end_offset,
                         offset_basis
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    [
                        (
                            index.index_id,
                            item.chunk_id,
                            item.source_id,
                            item.text,
                            item.original_excerpt,
                            item.content_hash,
                            item.domain,
                            json.dumps(item.subtopics, ensure_ascii=False),
                            item.content_kind,
                            item.classification_status,
                            item.language,
                            item.original_chunk_id,
                            item.translation_status,
                            item.translation_provider,
                            item.translation_model,
                            item.translation_target_language,
                            item.translation_glossary_resource,
                            item.heading,
                            item.page_number,
                            item.time_start_ms,
                            item.time_end_ms,
                            item.start_offset,
                            item.end_offset,
                            item.offset_basis,
                        )
                        for item in chunks
                    ],
                )
                connection.execute(
                    """INSERT INTO knowledge_state(state_key, state_value, updated_at)
                       VALUES ('active_index_id', ?, ?)
                       ON CONFLICT(state_key) DO UPDATE SET state_value=excluded.state_value,
                         updated_at=excluded.updated_at""",
                    (index.index_id, created_at.isoformat()),
                )
            return index
        except (KnowledgeError, OllamaError, OSError, sqlite3.Error, ValidationError, ValueError) as exc:
            if qdrant_created:
                try:
                    with self.vector_store_factory(self.vector_root) as store:
                        store.delete_collection(collection_name)
                except Exception:
                    pass
            if isinstance(exc, KnowledgeError):
                raise
            raise KnowledgeError(f"knowledge index build failed: {exc}") from exc

    def search(self, query: str, *, top_k: int | None = None) -> tuple[KnowledgeCitation, ...]:
        """Embed a redacted query and return citations from the active index.

        A missing or mismatched index raises ``KnowledgeError`` rather than
        returning ungrounded text.
        """
        clean_query = self._sanitize(query, 2000)
        if not clean_query:
            raise KnowledgeError("search query is empty after redaction")
        limit = self.search_top_k if top_k is None else top_k
        if not 1 <= limit <= 20:
            raise KnowledgeError("top_k must be between 1 and 20")
        index = self._active_index()
        if index.embedding_model != self.embedding_model:
            raise KnowledgeError("configured embedding model differs from the active index; rebuild the index")
        try:
            result = self.embedder.embed(
                self.embedding_model,
                (self._preprocess_embedding_text(clean_query),),
                keep_alive=0,
            )
        except OllamaError as exc:
            raise KnowledgeError(f"query embedding failed: {exc}") from exc
        vectors = self._validate_embeddings(result, 1)
        query_vector = vectors[0]
        if len(query_vector) != index.dimensions:
            raise KnowledgeError("query vector dimensions differ from the active index; rebuild the index")
        with self.vector_store_factory(self.vector_root) as store:
            hits = store.search(index.collection_name, query_vector, limit=min(60, limit * 3))
        if not hits:
            return ()
        placeholders = ",".join("?" for _ in hits)
        chunk_order = {hit.chunk_id: hit.score for hit in hits}
        with self.database.transaction() as connection:
            rows = connection.execute(
                f"""SELECT c.*, s.source_name, s.source_hash, s.stored_path,
                           s.domain AS source_domain, s.subtopics_json AS source_subtopics_json,
                           s.attribution, s.license_note, s.source_url,
                           s.language AS source_language
                    FROM knowledge_chunks AS c JOIN knowledge_sources AS s USING(source_id)
                    WHERE c.index_id=? AND c.chunk_id IN ({placeholders})""",
                (index.index_id, *(hit.chunk_id for hit in hits)),
            ).fetchall()
        by_id = {row["chunk_id"]: row for row in rows}
        missing = set(chunk_order) - set(by_id)
        if missing:
            raise KnowledgeError("vector index references missing SQLite source metadata")
        citations = []
        seen_original_chunks: set[str] = set()
        for hit in hits:
            if hit.score < self.minimum_similarity:
                continue
            row = by_id[hit.chunk_id]
            original_chunk_id = row["original_chunk_id"] or row["chunk_id"]
            if original_chunk_id in seen_original_chunks:
                continue
            seen_original_chunks.add(original_chunk_id)
            citations.append(
                KnowledgeCitation(
                    chunk_id=row["chunk_id"],
                    source_id=row["source_id"],
                    source_name=row["source_name"],
                    source_path=row["stored_path"],
                    source_hash=row["source_hash"],
                    domain=row["domain"] or row["source_domain"],
                    subtopics=tuple(
                        json.loads(row["subtopics_json"] if row["domain"] else row["source_subtopics_json"])
                    ),
                    content_kind=row["content_kind"],
                    classification_status=row["classification_status"],
                    attribution=row["attribution"],
                    license_note=row["license_note"],
                    source_url=row["source_url"],
                    language=row["language"] or row["source_language"],
                    heading=row["heading"],
                    page_number=row["page_number"],
                    time_start_ms=row["time_start_ms"],
                    time_end_ms=row["time_end_ms"],
                    start_offset=row["start_offset"],
                    end_offset=row["end_offset"],
                    offset_basis=row["offset_basis"],
                    excerpt=row["text"],
                    score=hit.score,
                    original_excerpt=row["original_excerpt"],
                    original_chunk_id=row["original_chunk_id"],
                    translation_status=row["translation_status"],
                    translation_provider=row["translation_provider"],
                    translation_model=row["translation_model"],
                    translation_target_language=row["translation_target_language"],
                    translation_glossary_resource=row["translation_glossary_resource"],
                )
            )
            if len(citations) >= limit:
                break
        return tuple(citations)

    def active_index(self) -> KnowledgeIndexRecord:
        return self._active_index()

    def create_backup(self, destination: str | Path) -> Path:
        target = Path(destination).resolve()
        if target.exists():
            raise KnowledgeError("backup destination already exists; refusing to overwrite it")
        if not self.vector_root.is_dir():
            raise KnowledgeError("local vector index does not exist yet")
        target.mkdir(parents=True, exist_ok=False)
        try:
            self.database.backup_to(target / "metadata.sqlite3")
            shutil.copytree(self.vector_root, target / "qdrant")
            if self.source_root.is_dir():
                shutil.copytree(self.source_root, target / "sources")
            if self.manifest_path.is_file():
                shutil.copy2(self.manifest_path, target / "manifest.json")
            else:
                (target / "manifest.json").write_text('{"sources": []}\n', encoding="utf-8")
            return target
        except Exception:
            shutil.rmtree(target, ignore_errors=True)
            raise

    def _extract_all_chunks(self, sources: tuple[KnowledgeSourceRecord, ...]) -> tuple[KnowledgeChunkRecord, ...]:
        chunks: list[KnowledgeChunkRecord] = []
        for source in sources:
            path = Path(source.stored_path).resolve(strict=True)
            if not path.is_relative_to(self.source_root):
                raise KnowledgeError("registered source path escapes the local knowledge library")
            raw = path.read_bytes()
            if hashlib.sha256(raw).hexdigest() != source.source_hash:
                raise KnowledgeError(f"immutable source hash changed: {source.source_name}")
            try:
                segments = extract_document(
                    path,
                    source_url=source.source_url,
                    ocr=bool(source.ocr_language),
                    ocr_language=source.ocr_language or "eng",
                )
            except KnowledgeExtractionError as exc:
                self._record_ingestion_event(
                    source_name=source.source_name,
                    source_hash=source.source_hash,
                    domain=source.domain,
                    status="failed",
                    error_summary=self._sanitize(str(exc), 1000),
                )
                raise KnowledgeError(f"could not rebuild source {source.source_name}: {exc}") from exc
            if not segments:
                reason = f"source no longer produces extractable text: {source.source_name}"
                self._record_ingestion_event(
                    source_name=source.source_name,
                    source_hash=source.source_hash,
                    domain=source.domain,
                    status="failed",
                    error_summary=reason,
                )
                raise KnowledgeError(reason)
            for segment_number, segment in enumerate(segments):
                chunks.extend(self._chunk_segment(source, segment, segment_number))
        return tuple(chunks)

    def _with_cached_translations(
        self, chunks: tuple[KnowledgeChunkRecord, ...], *, target_language: str = "en"
    ) -> tuple[KnowledgeChunkRecord, ...]:
        if not chunks:
            return chunks
        source_ids = tuple(dict.fromkeys(chunk.source_id for chunk in chunks))
        placeholders = ",".join("?" for _ in source_ids)
        with self.database.transaction() as connection:
            rows = connection.execute(
                f"""SELECT * FROM knowledge_translations
                    WHERE source_id IN ({placeholders}) AND target_language=?
                      AND review_status IN ('machine_unreviewed', 'human_approved')""",
                (*source_ids, target_language),
            ).fetchall()
        translations = {(row["source_id"], row["source_chunk_id"]): row for row in rows}
        combined: list[KnowledgeChunkRecord] = list(chunks)
        for chunk in chunks:
            row = translations.get((chunk.source_id, chunk.chunk_id))
            if row is None or row["source_content_hash"] != chunk.content_hash:
                continue
            translation = self._sanitize(row["translated_text"], self.chunk_max_chars * 4)
            if not translation:
                continue
            translated_hash = hashlib.sha256(translation.encode("utf-8")).hexdigest()
            combined_text = (
                "[Machine translation; unreviewed. Use as an aid only and verify against the original source.]\n"
                + translation
            )
            combined_hash = hashlib.sha256(combined_text.encode("utf-8")).hexdigest()
            translated_chunk_id = hashlib.sha256(
                f"{chunk.chunk_id}\0translation\0{target_language}\0{translated_hash}\0{row['provider']}".encode()
            ).hexdigest()
            combined.append(
                chunk.model_copy(
                    update={
                        "chunk_id": translated_chunk_id,
                        "text": combined_text,
                        "original_excerpt": chunk.text,
                        "content_hash": combined_hash,
                        "language": row["source_language"],
                        "original_chunk_id": chunk.chunk_id,
                        "translation_status": row["review_status"],
                        "translation_provider": row["provider"],
                        "translation_model": row["model"],
                        "translation_target_language": row["target_language"],
                        "translation_glossary_resource": row["glossary_resource"],
                    }
                )
            )
        return tuple(combined)

    def _chunk_segment(
        self,
        source: KnowledgeSourceRecord,
        segment: KnowledgeSegment,
        segment_number: int,
    ) -> tuple[KnowledgeChunkRecord, ...]:
        text = segment.text
        classification = classify_section(segment.heading, text)
        reviewed = get_reviewed_label(
            self.database,
            source.source_hash,
            classification_section_hash(segment.heading, text),
        )
        if reviewed is not None and reviewed.domain != "unclassified":
            domain = reviewed.domain
            subtopics = reviewed.subtopics
            content_kind = reviewed.content_kind
            classification_status = "operator_reviewed"
        else:
            domain = classification.domain or source.domain
            subtopics = classification.subtopics or source.subtopics
            content_kind = classification.content_kind
            classification_status = "section" if classification.domain else "source_fallback"
        result: list[KnowledgeChunkRecord] = []
        position = 0
        while position < len(text):
            end = min(position + self.chunk_max_chars, len(text))
            if end < len(text):
                floor = position + max(32, self.chunk_max_chars * 2 // 3)
                boundary = max(text.rfind("\n", floor, end), text.rfind(" ", floor, end))
                if boundary > position:
                    end = boundary
            original = text[position:end]
            safe_text = self._sanitize(original, self.chunk_max_chars * 2)
            if safe_text:
                start_offset = segment.start_offset + position
                end_offset = segment.start_offset + end
                digest = hashlib.sha256(safe_text.encode("utf-8")).hexdigest()
                chunk_id = hashlib.sha256(
                    f"{source.source_id}\0{segment_number}\0{start_offset}\0{end_offset}\0{digest}".encode()
                ).hexdigest()
                heading = self._sanitize(segment.heading or "", 500) or None
                result.append(
                    KnowledgeChunkRecord(
                        chunk_id=chunk_id,
                        source_id=source.source_id,
                        text=safe_text,
                        content_hash=digest,
                        domain=domain,
                        subtopics=subtopics,
                        content_kind=content_kind,
                        classification_status=classification_status,
                        source_name=source.source_name,
                        source_path=source.stored_path,
                        attribution=source.attribution,
                        license_note=source.license_note,
                        source_url=source.source_url,
                        language=source.language,
                        heading=heading,
                        page_number=segment.page_number,
                        time_start_ms=segment.time_start_ms,
                        time_end_ms=segment.time_end_ms,
                        start_offset=start_offset,
                        end_offset=end_offset,
                        offset_basis=segment.offset_basis,
                    )
                )
            if end >= len(text):
                break
            position = max(position + 1, end - self.chunk_overlap_chars)
        return tuple(result)

    def _active_index(self) -> KnowledgeIndexRecord:
        with self.database.transaction() as connection:
            row = connection.execute(
                """SELECT i.* FROM knowledge_state AS s JOIN knowledge_indices AS i
                     ON i.index_id=s.state_value
                   WHERE s.state_key='active_index_id'"""
            ).fetchone()
        if row is None:
            raise KnowledgeError("knowledge index is not built; run the knowledge index command")
        return KnowledgeIndexRecord.model_validate({key: row[key] for key in KnowledgeIndexRecord.model_fields})

    def _activate_index(self, index_id: str) -> None:
        now = datetime.now(UTC).isoformat()
        with self.database.transaction() as connection:
            connection.execute("UPDATE knowledge_indices SET status='historical' WHERE status='active'")
            changed = connection.execute(
                "UPDATE knowledge_indices SET status='active' WHERE index_id=?", (index_id,)
            ).rowcount
            if changed != 1:
                raise KnowledgeError("index record disappeared while activating it")
            connection.execute(
                """INSERT INTO knowledge_state(state_key, state_value, updated_at)
                   VALUES ('active_index_id', ?, ?)
                   ON CONFLICT(state_key) DO UPDATE SET state_value=excluded.state_value,
                     updated_at=excluded.updated_at""",
                (index_id, now),
            )

    def _manifest_hash(
        self,
        sources: tuple[KnowledgeSourceRecord, ...],
        chunks: tuple[KnowledgeChunkRecord, ...],
    ) -> str:
        payload = {
            "embedding_model": self.embedding_model,
            "extraction_version": EXTRACTION_VERSION,
            "chunking_version": CHUNKING_VERSION,
            "embedding_preprocessing_version": EMBEDDING_PREPROCESSING_VERSION,
            "sources": [
                {
                    "source_id": item.source_id,
                    "source_hash": item.source_hash,
                    "domain": item.domain,
                    "subtopics": item.subtopics,
                    "attribution": item.attribution,
                    "license_note": item.license_note,
                    "source_url": item.source_url,
                    "language": item.language,
                    "ocr_language": item.ocr_language,
                }
                for item in sources
            ],
            "chunks": [
                (
                    item.chunk_id,
                    item.content_hash,
                    item.original_chunk_id,
                    item.domain,
                    item.subtopics,
                    item.content_kind,
                    item.classification_status,
                    item.translation_status,
                    item.translation_provider,
                    item.translation_model,
                    item.translation_target_language,
                    item.translation_glossary_resource,
                )
                for item in chunks
            ],
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        ).hexdigest()

    @staticmethod
    def _embedding_text(chunk: KnowledgeChunkRecord) -> str:
        source_text = chunk.text
        source_text = f"Domain: {chunk.domain}\nContent kind: {chunk.content_kind}\n{source_text}"
        if chunk.subtopics:
            source_text = f"Subtopics: {', '.join(chunk.subtopics)}\n{source_text}"
        return KnowledgeService._preprocess_embedding_text(source_text)

    @staticmethod
    def _preprocess_embedding_text(text: str) -> str:
        normalized = unicodedata.normalize("NFKC", text).replace("\r\n", "\n").replace("\r", "\n")
        normalized = re.sub(r"[ \t]+", " ", normalized)
        normalized = re.sub(r"\n{3,}", "\n\n", normalized)
        return normalized.strip()

    def _validate_embeddings(self, result: OllamaEmbeddingResult, expected_count: int) -> tuple[tuple[float, ...], ...]:
        if result.model != self.embedding_model:
            raise KnowledgeError("embedding response model differs from the configured embedding role")
        if len(result.embeddings) != expected_count or not result.embeddings:
            raise KnowledgeError("embedding response count differs from the request")
        dimensions = len(result.embeddings[0])
        if dimensions <= 0 or any(len(vector) != dimensions for vector in result.embeddings):
            raise KnowledgeError("embedding response contains inconsistent dimensions")
        return result.embeddings

    def _write_manifest(self) -> None:
        sources = self.list_sources()
        payload = {
            "format_version": 2,
            "sources": [item.model_dump(mode="json") for item in sources],
        }
        self.manifest_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.manifest_path.with_suffix(".json.tmp")
        temporary.write_text(
            json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        temporary.replace(self.manifest_path)

    def _record_ingestion_event(
        self,
        *,
        source_name: str,
        source_hash: str | None,
        domain: KnowledgeDomain | None,
        status: str,
        error_summary: str | None,
        connection: sqlite3.Connection | None = None,
    ) -> None:
        statement = """INSERT INTO knowledge_ingestion_events(
                           event_id, source_name, source_hash, domain, status, error_summary, created_at
                       ) VALUES (?, ?, ?, ?, ?, ?, ?)"""
        values = (
            str(uuid.uuid4()),
            source_name,
            source_hash,
            domain,
            status,
            error_summary,
            datetime.now(UTC).isoformat(),
        )
        if connection is not None:
            connection.execute(statement, values)
        else:
            with self.database.transaction() as transaction:
                transaction.execute(statement, values)

    def _sanitize(self, text: str, maximum: int) -> str:
        safe = redact_sensitive_text(text, pii_patterns=self.pii_patterns)
        safe = _EMAIL.sub("[REDACTED_PII]", safe)
        safe = _CONTROL.sub(" ", safe)
        return safe.strip()[:maximum]

    @staticmethod
    def _is_english(language: str | None) -> bool:
        return bool(language and language.replace("_", "-").split("-", 1)[0].casefold() == "en")

    @staticmethod
    def _language_needs_review(language: str | None) -> bool:
        if not language:
            return False
        normalized = language.strip().casefold().replace("_", "-")
        base_language = normalized.split("-", 1)[0]
        return normalized in _LANGUAGE_NEEDS_REVIEW or base_language in {"mul", "und"}

    @staticmethod
    def _same_language(left: str, right: str) -> bool:
        return left.replace("_", "-").casefold() == right.replace("_", "-").casefold()

    @staticmethod
    def _safe_source_name(value: str) -> str:
        name = Path(value).name
        name = _CONTROL.sub("_", name).strip(" .")
        if not name or name in {".", ".."}:
            raise KnowledgeError("source filename is not valid")
        return name[:255]

    @staticmethod
    def _validate_source_url(value: str | None) -> str | None:
        if value is None:
            return None
        parsed = urlsplit(value.strip())
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.fragment
            or len(value) > 2000
        ):
            raise KnowledgeError("source URL must be an HTTP(S) URL without credentials or fragment")
        return redact_url_for_log(value.strip())
