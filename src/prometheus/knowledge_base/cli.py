# SPDX-License-Identifier: AGPL-3.0-only
"""Knowledge ingestion, indexing, classification, and retrieval CLI commands."""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

import httpx
import typer

from prometheus.classification_evaluation import draft_fixture, evaluate_fixture
from prometheus.knowledge import KnowledgeError
from prometheus.knowledge_base.classification_store import (
    classification_section_hash,
    get_cached_proposal,
    get_reviewed_label,
    review_proposal,
    save_proposal,
)
from prometheus.knowledge_base.classifier import KnowledgeClassificationProposal, propose_classification
from prometheus.knowledge_base.models import DOMAIN_LABELS, DOMAIN_SUBTOPICS
from prometheus.knowledge_base.qa import KnowledgeAnswerError, answer_from_citations
from prometheus.knowledge_base.taxonomy import SOURCES as TAXONOMY_SOURCES
from prometheus.knowledge_base.taxonomy import classify_file
from prometheus.knowledge_base.url import KnowledgeURLImportError
from prometheus.network import (
    AuditLoggingUnavailable,
    ClientStopped,
    ContentEncodingNotAllowed,
    ContentTypeNotAllowed,
    RateLimitSignal,
    RequestBudgetExceeded,
    RequestEvent,
    ResponseTooLarge,
    ServiceUnstable,
)
from prometheus.ollama import OllamaError
from prometheus.scope import ScopeViolation
from prometheus.video_transcription import TranscriptionError, transcribe_video_to_srt


def knowledge_domains() -> None:
    """List the seven supported cybersecurity knowledge domains."""
    from prometheus import cli as _cli

    for domain, label in DOMAIN_LABELS.items():
        _cli.console.print(f"{domain}: {label}")


def knowledge_taxonomies() -> None:
    """Show the published catalogs used as classification references."""
    from prometheus import cli as _cli

    for source in TAXONOMY_SOURCES:
        _cli.console.print(f"{source.name} | {source.domain} | {source.url}", markup=False)


def knowledge_subtopics(
    domain: str = typer.Option(..., "--domain"),
) -> None:
    """List the searchable metadata tags available for one domain."""
    from prometheus import cli as _cli

    if domain not in DOMAIN_SUBTOPICS:
        _cli.console.print("Unknown domain. Run `knowledge domains` to list valid values.")
        raise typer.Exit(code=2)
    for item in DOMAIN_SUBTOPICS[domain]:
        _cli.console.print(item)


def knowledge_ingest(
    file: Path = typer.Option(..., "--file", exists=True, dir_okay=False, readable=True),
    domain: str = typer.Option(..., "--domain", help="One of the domains listed by `knowledge domains`."),
    attribution: str = typer.Option(..., "--attribution", help="Author, publisher, or source owner."),
    license_note: str = typer.Option(..., "--license-note", help="License or permitted-use note."),
    subtopics: list[str] = typer.Option([], "--subtopic", help="Repeat to add searchable domain subtopic tags."),
    source_url: str | None = typer.Option(
        None,
        "--source-url",
        help="Original page URL required for saved HTML/HTM; citation only, never fetched.",
    ),
    language: str | None = typer.Option(
        None,
        "--language",
        help="Language tag such as en or es; use mixed or und when operator resolution is required.",
    ),
    ocr: bool = typer.Option(False, "--ocr", help="OCR sparse PDF pages and image areas on mixed-text pages."),
    ocr_language: str = typer.Option("eng", "--ocr-language", help="Installed Tesseract language code for --ocr."),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Copy an authorized local document into the immutable knowledge library."""
    from prometheus import cli as _cli

    console = _cli.console
    if domain not in DOMAIN_LABELS:
        console.print(f"Unknown domain: {domain}. Run `knowledge domains` to list valid values.")
        raise typer.Exit(code=2)
    allowed_subtopics = {item.casefold(): item for item in DOMAIN_SUBTOPICS[domain]}
    invalid_subtopics = [item for item in subtopics if item.casefold() not in allowed_subtopics]
    if invalid_subtopics:
        console.print(
            f"Unknown subtopic(s): {', '.join(invalid_subtopics)}. Run `knowledge subtopics --domain {domain}`."
        )
        raise typer.Exit(code=2)
    normalized_subtopics = tuple(allowed_subtopics[item.casefold()] for item in subtopics)
    app_config = _cli.load_app_config()
    database = _cli.Database(database_path)
    ollama = _cli.OllamaClient(app_config.ollama)
    try:
        source = _cli._knowledge_service(database, ollama, app_config).ingest_source(
            file,
            domain=domain,  # validated against the literal taxonomy above
            attribution=attribution,
            license_note=license_note,
            subtopics=normalized_subtopics,
            source_url=source_url,
            language=language,
            ocr=ocr,
            ocr_language=ocr_language,
        )
        console.print(f"Ingested {source.source_name} ({source.source_hash}).")
        console.print(
            f"Source ID: {source.source_id}; domain: {source.domain}; language: {source.language or 'unspecified'}"
        )
        console.print("The local source is registered. Run `knowledge index` to embed and index it.")
    except (KnowledgeError, OSError, ValueError) as exc:
        console.print(f"[red]Knowledge ingestion failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        ollama.close()
        database.close()


def knowledge_ingest_dir(
    directory: Path = typer.Option(
        ...,
        "--directory",
        exists=True,
        file_okay=False,
        readable=True,
        help="Folder of local PDF, Markdown, TXT, SRT, or VTT sources.",
    ),
    apply: bool = typer.Option(False, "--apply", help="Import classified sources; otherwise preview only."),
    confirm_use: bool = typer.Option(
        False, "--confirm-use", help="Attest permitted local RAG use for every file in this batch."
    ),
    attribution: str | None = typer.Option(
        None, "--attribution", help="Shared actual publisher/author, if all files have one."
    ),
    license_note: str | None = typer.Option(
        None, "--license-note", help="Shared permitted-use terms, if accurate for every file."
    ),
    domain: str | None = typer.Option(None, "--domain", help="Optional category override for a single-topic folder."),
    recursive: bool = typer.Option(False, "--recursive", help="Include subfolders."),
    limit: int = typer.Option(2000, "--limit", min=1, max=10000, help="Maximum candidate files."),
    ocr: bool = typer.Option(False, "--ocr", help="OCR PDF pages with little embedded text; needs Tesseract."),
    ocr_language: str = typer.Option("eng", "--ocr-language", help="Installed Tesseract language code."),
    llm_classify: bool = typer.Option(
        False, "--llm-classify", help="Add bounded Ollama suggestions for uncertain PDF sections; preview only."
    ),
    llm_max_sections: int = typer.Option(
        10,
        "--llm-max-sections",
        min=1,
        max=50,
        help="Maximum uncertain PDF sections sent for suggestions in this preview.",
    ),
    no_index: bool = typer.Option(False, "--no-index", help="Import now; run knowledge index later."),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Preview or bulk-import local sources with conservative automatic categories."""
    from prometheus import cli as _cli

    console = _cli.console
    if domain is not None and domain not in DOMAIN_LABELS:
        console.print(f"Unknown domain: {domain}. Run 'prometheus knowledge domains'.")
        raise typer.Exit(code=2)
    if apply and not confirm_use:
        console.print("Use --confirm-use only after checking that every file permits local RAG use.")
        raise typer.Exit(code=2)
    if apply and llm_classify:
        console.print("--llm-classify is preview-only; review the suggestions before importing.")
        raise typer.Exit(code=2)
    extensions = {".pdf", ".md", ".markdown", ".txt", ".srt", ".vtt"}
    candidates = directory.rglob("*") if recursive else directory.iterdir()
    paths = sorted(
        (p for p in candidates if p.is_file() and not p.is_symlink() and p.suffix.casefold() in extensions),
        key=lambda p: str(p).casefold(),
    )
    if len(paths) > limit:
        console.print(f"Found {len(paths)} supported files; --limit is {limit}. No files imported.")
        raise typer.Exit(code=2)
    if not paths:
        console.print("No supported files found in that folder.")
        return
    app_config = _cli.load_app_config()
    if llm_classify and not _cli._confirm_remote_source_transfer(
        app_config.ollama.base_url,
        "redacted excerpts from uncertain knowledge sections for classification",
    ):
        console.print("Classification cancelled; no model request was made.")
        raise typer.Exit(code=2)
    database = _cli.Database(database_path) if apply or llm_classify else None
    ollama = _cli.OllamaClient(app_config.ollama) if apply or llm_classify else None
    service = _cli._knowledge_service(database, ollama, app_config) if apply and database and ollama else None
    imported = 0
    review = 0
    failures = 0
    llm_sections_remaining = llm_max_sections
    llm_suggestions = 0
    report: list[dict[str, object]] = []
    try:
        for path in paths:
            item: dict[str, object] = {"file": str(path.resolve())}
            try:
                if path.stat().st_size > app_config.knowledge.maximum_source_bytes:
                    raise ValueError("file exceeds the configured knowledge source size limit")
                segments = None
                source_hash = None
                if llm_classify and path.suffix.casefold() == ".pdf":
                    source_hash = hashlib.sha256(path.read_bytes()).hexdigest()
                    segments = _cli.extract_document(path, ocr=ocr, ocr_language=ocr_language)
                    if hashlib.sha256(path.read_bytes()).hexdigest() != source_hash:
                        raise KnowledgeError("PDF changed during classification preview")
                result = classify_file(path, ocr=ocr, ocr_language=ocr_language, segments=segments)
                selected = domain or result.domain
                item.update(
                    {
                        "domain": selected or "",
                        "subtopics": list(result.subtopics if domain is None else ()),
                        "score": result.score,
                    }
                )
                if result.section_counts:
                    item["section_counts"] = [f"{name}: {count}" for name, count in result.section_counts]
                    item["unclassified_sections"] = result.unclassified_sections
                if result.sections:
                    item["sections"] = [asdict(section) for section in result.sections]
                if llm_classify and segments is not None:
                    suggestions = []
                    if ollama is None or database is None:
                        raise KnowledgeError("local classification requires the configured Ollama client")
                    if source_hash is None:
                        raise KnowledgeError("PDF source hash is unavailable")
                    uncertain = [
                        (preview, segment)
                        for preview, segment in zip(result.sections, segments, strict=True)
                        if preview.domain is None
                    ]
                    for preview, segment in uncertain[:llm_sections_remaining]:
                        llm_sections_remaining -= 1
                        section_hash = classification_section_hash(preview.heading, segment.text)
                        cached = get_cached_proposal(
                            database,
                            source_hash,
                            section_hash,
                            app_config.models.chat.primary,
                        )
                        if cached is None:
                            proposal = propose_classification(
                                preview.heading,
                                segment.text,
                                client=ollama,
                                model=app_config.models.chat.primary,
                                context_size=app_config.analysis.context_size,
                                pii_patterns=app_config.redaction.pii_patterns,
                            )
                            proposal_id = save_proposal(
                                database,
                                source_hash,
                                section_hash,
                                app_config.models.chat.primary,
                                proposal,
                            )
                            llm_suggestions += 1
                        else:
                            proposal_id, proposal = cached
                        reviewed_label = get_reviewed_label(database, source_hash, section_hash)
                        if reviewed_label is not None:
                            proposal = reviewed_label
                        suggestions.append(
                            {
                                "page": preview.page,
                                "heading": preview.heading,
                                "model": app_config.models.chat.primary,
                                "proposal_id": proposal_id,
                                "source_hash": source_hash,
                                "section_hash": section_hash,
                                "status": (
                                    "operator_reviewed"
                                    if reviewed_label is not None
                                    else "advisory_unreviewed"
                                    if cached is None
                                    else "cached_unreviewed"
                                ),
                                "proposal": proposal.model_dump(mode="json"),
                            }
                        )
                    item["llm_classification_suggestions"] = suggestions
                    item["llm_suggestions_skipped_due_to_limit"] = max(0, len(uncertain) - len(suggestions))
                if selected is None:
                    item["status"] = "review"
                    item["reason"] = result.reason
                    review += 1
                elif service is None:
                    item["status"] = "ready"
                else:
                    source = service.ingest_source(
                        path,
                        domain=selected,
                        subtopics=result.subtopics if domain is None else (),
                        attribution=attribution or "Publisher unverified (operator supplied source)",
                        license_note=license_note
                        or "Operator attested permitted local RAG use; exact license not supplied",
                        ocr=ocr,
                        ocr_language=ocr_language,
                    )
                    item["status"] = "imported"
                    item["source_id"] = source.source_id
                    imported += 1
            except (KnowledgeError, OSError, ValueError) as exc:
                item["status"] = "failed"
                item["reason"] = str(exc)
                failures += 1
            report.append(item)
        report_path = Path("state/knowledge-batches") / (
            "batch-" + datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ") + ".json"
        )
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        console.print(
            f"{len(paths)} files checked; {imported} imported; {review} need category review; {failures} failed."
        )
        console.print(f"Per-file results: {report_path}")
        if llm_classify:
            console.print(
                f"Generated {llm_suggestions} advisory suggestion(s); they were not imported, indexed, "
                "or used to select assessment actions."
            )
        if apply and imported and not no_index and service:
            if _cli._confirm_remote_source_transfer(
                app_config.ollama.base_url, "redacted local knowledge chunks for embedding"
            ):
                index = service.build_index()
                console.print(f"Ready for retrieval: {index.chunk_count} chunks in the active index.")
            else:
                console.print("Indexing cancelled. Sources remain registered; run 'prometheus knowledge index' later.")
        elif apply and imported:
            console.print("Run 'prometheus knowledge index' to make new sources searchable.")
        elif not apply:
            console.print("Preview only. Add --apply --confirm-use to import classified files.")
    except (KnowledgeError, OllamaError, OSError, ValueError) as exc:
        console.print(f"[red]Knowledge batch import failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        if ollama:
            ollama.close()
        if database:
            database.close()


def knowledge_classification_review(
    proposal_id: str = typer.Option(..., "--proposal-id", help="ID from the ingest-dir preview report."),
    domain: str = typer.Option(..., "--domain", help="Reviewed domain, or unclassified."),
    content_kind: str = typer.Option(..., "--kind", help="cli_tool, web_service, concept, procedure, or unclassified."),
    subtopics: str = typer.Option("", "--subtopics", help="Comma-separated taxonomy subtopics."),
    operator: str = typer.Option(..., "--operator"),
    rationale: str = typer.Option(..., "--rationale"),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Correct one cached label; the next index build uses the reviewed section label."""
    from prometheus import cli as _cli

    console = _cli.console
    try:
        label = KnowledgeClassificationProposal.model_validate(
            {
                "domain": domain,
                "subtopics": tuple(item.strip() for item in subtopics.split(",") if item.strip()),
                "content_kind": content_kind,
                "confidence": 1.0,
                "rationale": rationale,
            }
        )
        with _cli.Database(database_path) as database:
            review_proposal(
                database,
                proposal_id,
                label,
                operator=operator,
                rationale=rationale,
            )
    except (ValueError, OSError) as exc:
        console.print(f"[red]Classification review failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    console.print("Reviewed section label saved. Rebuild the knowledge index before retrieval.")
    console.print("This label does not authorize an assessment action or tool.")


def knowledge_classification_draft(
    file: Path = typer.Option(..., "--file", exists=True, dir_okay=False, readable=True),
    output: Path = typer.Option(..., "--output", help="New JSON fixture for human section labels."),
    ocr: bool = typer.Option(False, "--ocr"),
    ocr_language: str = typer.Option("eng", "--ocr-language"),
) -> None:
    """List exact PDF sections for a human to label before accuracy evaluation."""
    from prometheus import cli as _cli

    console = _cli.console
    try:
        draft = draft_fixture(file, output, ocr=ocr, ocr_language=ocr_language)
    except (OSError, ValueError) as exc:
        console.print(f"[red]Classification draft failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    console.print(f"Draft: {output} ({len(draft['cases'][0]['sections'])} sections).")
    console.print("Fill expected_domain and expected_kind from the original PDF before evaluation.")


def knowledge_classification_evaluate(
    fixtures: Path = typer.Option(..., "--fixtures", exists=True, dir_okay=False, readable=True),
) -> None:
    """Measure deterministic section-label accuracy on a frozen human-labeled PDF set."""
    from prometheus import cli as _cli

    console = _cli.console
    try:
        result = evaluate_fixture(fixtures)
    except (OSError, ValueError) as exc:
        console.print(f"[red]Classification evaluation failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    console.print(json.dumps(result, indent=2, ensure_ascii=False))
    console.print("Local evaluation only; no model or target request was made.")


def knowledge_add(
    url: str = typer.Option(..., "--url", help="Original public HTTPS learning page or PDF URL."),
    domain: str = typer.Option(
        "web_application_security", "--domain", help="Optional search category; defaults to web application security."
    ),
    attribution: str | None = typer.Option(
        None, "--attribution", help="Actual publisher, if known; otherwise the origin host is labeled unverified."
    ),
    license_note: str | None = typer.Option(None, "--license-note", help="Specific permitted-use terms, if known."),
    confirm_use: bool = typer.Option(
        False, "--confirm-use", help="Attest that local retrieval/indexing of this source is permitted."
    ),
    no_index: bool = typer.Option(False, "--no-index", help="Register now and build the index later."),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Import one public learning URL and make its content searchable."""
    from prometheus import cli as _cli

    console = _cli.console
    if domain not in DOMAIN_LABELS:
        console.print(f"Unknown domain: {domain}. Run 'prometheus knowledge domains'.")
        raise typer.Exit(code=2)
    if not confirm_use and not _cli.typer.confirm(
        "Confirm this is the original source URL and you may use it for local knowledge retrieval?",
        default=False,
    ):
        console.print("Import cancelled; no URL was fetched.")
        return
    app_config = _cli.load_app_config()
    database = _cli.Database(database_path)
    ollama = _cli.OllamaClient(app_config.ollama)
    temporary: Path | None = None
    try:
        audit_path = Path("state/knowledge-url-events.jsonl")
        audit_path.parent.mkdir(parents=True, exist_ok=True)

        def record_event(event: RequestEvent) -> None:
            fields = {
                key: value
                for key, value in asdict(event).items()
                if key
                in {
                    "stage",
                    "request_id",
                    "scope_hash",
                    "method",
                    "url",
                    "status_code",
                    "response_bytes",
                    "response_hash",
                    "elapsed_ms",
                    "reason",
                    "started_at",
                }
            }
            with audit_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(fields, ensure_ascii=False) + "\n")
                handle.flush()
                os.fsync(handle.fileno())

        fetched = _cli.fetch_public_page(
            url,
            observer=record_event,
            max_bytes=min(app_config.knowledge.maximum_source_bytes, 5_000_000),
        )
        host = urlsplit(fetched.source_url).hostname or "unknown.invalid"
        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "-", Path(urlsplit(fetched.source_url).path).stem)
        safe_name = (safe_name.strip(".-") or "page")[:80]
        temporary_root = Path("state/knowledge-imports")
        temporary_root.mkdir(parents=True, exist_ok=True)
        url_tag = hashlib.sha256(fetched.source_url.encode("utf-8")).hexdigest()[:12]
        temporary = temporary_root / f"{safe_name}-{url_tag}{fetched.extension}"
        with temporary.open("xb") as handle:
            handle.write(fetched.content)
        service = _cli._knowledge_service(database, ollama, app_config)
        source = service.ingest_source(
            temporary,
            domain=domain,
            attribution=attribution or f"Origin host: {host} (publisher unverified)",
            license_note=license_note or "Operator attested permitted local RAG use; exact license not supplied",
            source_url=fetched.source_url,
        )
        console.print(f"Added {source.source_name} from {fetched.source_url}.", markup=False)
        if no_index:
            console.print("Run 'prometheus knowledge index' before using this source in analysis.")
        else:
            index = service.build_index()
            console.print(f"Ready for retrieval: {index.chunk_count} chunks in the active index.")
    except (
        KnowledgeError,
        KnowledgeURLImportError,
        OllamaError,
        OSError,
        ValueError,
        httpx.HTTPError,
        ScopeViolation,
        AuditLoggingUnavailable,
        ClientStopped,
        ContentEncodingNotAllowed,
        ContentTypeNotAllowed,
        RateLimitSignal,
        RequestBudgetExceeded,
        ResponseTooLarge,
        ServiceUnstable,
    ) as exc:
        console.print(f"[red]Knowledge URL import failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
        ollama.close()
        database.close()


def knowledge_sources(
    include_removed: bool = typer.Option(
        False, "--include-removed", help="Also show archived sources excluded from retrieval."
    ),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """List local sources with attribution, license, hash, and update time."""
    from prometheus import cli as _cli

    console = _cli.console
    app_config = _cli.load_app_config()
    database = _cli.Database(database_path)
    ollama = _cli.OllamaClient(app_config.ollama)
    try:
        service = _cli._knowledge_service(database, ollama, app_config)
        sources = service.list_sources(include_removed=include_removed)
        active_ids = {item.source_id for item in service.list_sources()}
        if not sources:
            console.print("The knowledge library is empty.")
        for item in sources:
            console.print(
                f"{item.source_id} | {item.domain} | {item.source_name} "
                f"| {'active' if item.source_id in active_ids else 'removed'} | SHA-256 {item.source_hash}\n"
                f"  Subtopics: {', '.join(item.subtopics) or 'not tagged'}; "
                f"kind: {item.content_kind}; classification: {item.classification_status}\n"
                f"  Attribution: {item.attribution}; license/use: {item.license_note}\n"
                f"  URL: {item.source_url or 'not recorded'}; language: {item.language or 'unspecified'}; "
                f"updated: {item.ingested_at.isoformat()}"
            )
    except (KnowledgeError, OSError, ValueError) as exc:
        console.print(f"[red]Could not list knowledge sources:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        ollama.close()
        database.close()


def knowledge_remove(
    source: str = typer.Argument(..., help="Exact source filename or source ID from 'knowledge sources'."),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Exclude one source from future retrieval while retaining its audit history."""
    from prometheus import cli as _cli

    console = _cli.console
    source = source.strip()
    if not source:
        console.print("Provide a source filename, unique name fragment, or source ID.")
        raise typer.Exit(code=2)
    app_config = _cli.load_app_config()
    database = _cli.Database(database_path)
    ollama = _cli.OllamaClient(app_config.ollama)
    try:
        service = _cli._knowledge_service(database, ollama, app_config)
        active_sources = service.list_sources()
        matches = [
            item
            for item in active_sources
            if item.source_id == source or item.source_name.casefold() == source.casefold()
        ]
        if not matches:
            matches = [item for item in active_sources if source.casefold() in item.source_name.casefold()]
        if not matches:
            raise KnowledgeError("No active source matches that name or ID; run 'knowledge sources'.")
        if len(matches) > 1:
            raise KnowledgeError(
                "Several sources match; use a longer filename or the source ID from 'knowledge sources'."
            )
        removed = service.remove_source(matches[0].source_id)
        console.print(f"Removed {removed.source_name} from retrieval.", markup=False)
        console.print("Its historical raw copy and audit record remain local.")
        if service.list_sources():
            console.print("Run 'prometheus knowledge index' to rebuild with the remaining sources.")
        else:
            console.print("No active sources remain; the index is cleared.")
    except (KnowledgeError, OSError, ValueError) as exc:
        console.print(f"[red]Knowledge removal failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        ollama.close()
        database.close()


def knowledge_events(
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
    limit: int = typer.Option(50, "--limit", min=1, max=500),
) -> None:
    """Inspect recent knowledge ingestion and extraction outcomes."""
    from prometheus import cli as _cli

    console = _cli.console
    database = _cli.Database(database_path)
    try:
        with database.transaction() as connection:
            rows = connection.execute(
                """SELECT event_id, source_name, source_hash, domain, status, error_summary, created_at
                   FROM knowledge_ingestion_events ORDER BY created_at DESC, event_id DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        if not rows:
            console.print("No knowledge ingestion events are recorded.")
        for row in rows:
            console.print(
                f"{row['created_at']} | {row['status']} | {row['domain'] or 'unknown'} | "
                f"{row['source_name']} | SHA-256 {row['source_hash'] or 'unavailable'}"
            )
            if row["error_summary"]:
                console.print(f"  {row['error_summary']}")
    except OSError as exc:
        console.print(f"[red]Could not inspect knowledge events:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        database.close()


def knowledge_index(
    rebuild: bool = typer.Option(False, "--rebuild", help="Build a fresh index from the immutable source library."),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Create/reuse the local Qdrant index using the configured BGE-M3 embedding role."""
    from prometheus import cli as _cli

    console = _cli.console
    app_config = _cli.load_app_config()
    if not _cli._confirm_remote_source_transfer(
        app_config.ollama.base_url, "redacted local knowledge chunks for embedding"
    ):
        console.print("Indexing cancelled. No knowledge text was sent.")
        return
    database = _cli.Database(database_path)
    ollama = _cli.OllamaClient(app_config.ollama)
    try:
        index = _cli._knowledge_service(database, ollama, app_config).build_index(rebuild=rebuild)
        console.print(
            f"Active index {index.index_version}: {index.chunk_count} chunks, "
            f"{index.dimensions} dimensions, embedding model {index.embedding_model}."
        )
    except (KnowledgeError, OllamaError, OSError, ValueError) as exc:
        console.print(f"[red]Knowledge indexing failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        ollama.close()
        database.close()


def knowledge_search(
    query: str = typer.Option(..., "--query"),
    top_k: int | None = typer.Option(None, "--top-k", min=1, max=20),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Search the active local index and show source citations and excerpts."""
    from prometheus import cli as _cli

    console = _cli.console
    app_config = _cli.load_app_config()
    if not _cli._confirm_remote_source_transfer(app_config.ollama.base_url, "the redacted knowledge search query"):
        console.print("Search cancelled. No query was sent.")
        return
    database = _cli.Database(database_path)
    ollama = _cli.OllamaClient(app_config.ollama)
    try:
        citations = _cli._knowledge_service(database, ollama, app_config).search(query, top_k=top_k)
        if not citations:
            console.print("No matches met the configured similarity threshold.")
        for item in citations:
            location = []
            if item.heading:
                location.append(f"heading {item.heading}")
            if item.page_number is not None:
                location.append(f"page {item.page_number}")
            if item.time_start_ms is not None:
                location.append(f"time {item.time_start_ms}-{item.time_end_ms} ms")
            location.append(f"offset {item.offset_basis}:{item.start_offset}-{item.end_offset}")
            console.print(
                f"[{item.score:.3f}] {item.source_name} | {item.domain} | {', '.join(location)}\n"
                f"  Source: {item.source_path}; SHA-256 {item.source_hash}\n"
                f"  Source URL: {item.source_url or 'not recorded'}\n"
                f"  Language: {item.language or 'unspecified'}; translation: {item.translation_status}\n"
                f"  Attribution: {item.attribution}; license/use: {item.license_note}\n"
                f"  Subtopics: {', '.join(item.subtopics) or 'not tagged'}\n"
                f"  {item.excerpt}"
            )
            if item.original_excerpt:
                console.print(f"  Original source passage: {item.original_excerpt}")
    except (KnowledgeError, OllamaError, OSError, ValueError) as exc:
        console.print(f"[red]Knowledge search failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        ollama.close()
        database.close()


def knowledge_ask(
    question: str = typer.Option(..., "--question", help="Question to answer from the active knowledge index."),
    top_k: int = typer.Option(5, "--top-k", min=1, max=5, help="Maximum cited passages."),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Answer from indexed references with visible citations; no target action."""
    from prometheus import cli as _cli

    console = _cli.console
    app_config = _cli.load_app_config()
    if not _cli._confirm_remote_source_transfer(
        app_config.ollama.base_url, "the question and cited knowledge excerpts"
    ):
        console.print("Question cancelled; no content was sent.")
        return
    database = _cli.Database(database_path)
    ollama = _cli.OllamaClient(app_config.ollama)
    try:
        citations = _cli._knowledge_service(database, ollama, app_config).search(question, top_k=top_k)
        answer = answer_from_citations(
            question,
            citations,
            client=ollama,
            model=app_config.models.chat.primary,
            context_max_chars=app_config.knowledge.context_max_chars,
            context_size=app_config.analysis.context_size,
            output_tokens=app_config.analysis.maximum_output_tokens,
            pii_patterns=app_config.redaction.pii_patterns,
        )
        console.print(answer.answer, markup=False)
        console.print("References used:")
        for number in dict.fromkeys(answer.citation_numbers):
            item = citations[number - 1]
            console.print(
                f"[{number}] {item.source_name} | {item.heading or 'no heading'} | {item.source_url or 'local source'}",
                markup=False,
            )
        console.print("Reference answers are advisory; they do not verify a vulnerability or run a tool.")
    except (KnowledgeError, KnowledgeAnswerError, OllamaError, OSError, ValueError) as exc:
        console.print(f"[red]Knowledge answer failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        ollama.close()
        database.close()


def knowledge_backup(
    destination: Path = typer.Option(..., "--destination"),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Back up the SQLite manifest, immutable sources, and local Qdrant index."""
    from prometheus import cli as _cli

    console = _cli.console
    app_config = _cli.load_app_config()
    database = _cli.Database(database_path)
    ollama = _cli.OllamaClient(app_config.ollama)
    try:
        path = _cli._knowledge_service(database, ollama, app_config).create_backup(destination)
        console.print(f"Knowledge backup created at {path}")
    except (KnowledgeError, OSError, ValueError) as exc:
        console.print(f"[red]Knowledge backup failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        ollama.close()
        database.close()


def knowledge_transcribe(
    video: Path = typer.Option(..., "--video", exists=True, dir_okay=False, readable=True),
    model_file: Path = typer.Option(..., "--model-file", exists=True, dir_okay=False, readable=True),
    domain: str = typer.Option(..., "--domain"),
    attribution: str = typer.Option(..., "--attribution"),
    license_note: str = typer.Option(..., "--license-note"),
    subtopics: list[str] = typer.Option([], "--subtopic"),
    language: str | None = typer.Option(None, "--language"),
    output: Path | None = typer.Option(
        None, "--output", help="New .srt output path; defaults under knowledge/transcripts."
    ),
    device: str = typer.Option("cpu", "--device", help="cpu or cuda."),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Transcribe an authorized local video with an existing local Whisper checkpoint and ingest its SRT."""
    from prometheus import cli as _cli

    console = _cli.console
    if domain not in DOMAIN_LABELS:
        console.print("Unknown domain. Run `knowledge domains` to list valid values.")
        raise typer.Exit(code=2)
    allowed_subtopics = {item.casefold(): item for item in DOMAIN_SUBTOPICS[domain]}
    invalid_subtopics = [item for item in subtopics if item.casefold() not in allowed_subtopics]
    if invalid_subtopics:
        console.print(
            f"Unknown subtopic(s): {', '.join(invalid_subtopics)}. Run `knowledge subtopics --domain {domain}`."
        )
        raise typer.Exit(code=2)
    normalized_subtopics = tuple(allowed_subtopics[item.casefold()] for item in subtopics)
    if not _cli.sys.stdin.isatty():
        console.print("Video transcription requires an interactive operator confirmation.")
        raise typer.Exit(code=2)
    if not _cli.typer.confirm(
        "Confirm this local video is permitted for processing and has no usable captions or transcript?",
        default=False,
    ):
        console.print("Transcription cancelled.")
        return
    app_config = _cli.load_app_config()
    transcript_path = output or Path("knowledge/transcripts") / f"{video.stem}.srt"
    database = _cli.Database(database_path)
    ollama = _cli.OllamaClient(app_config.ollama)
    try:
        saved_transcript = transcribe_video_to_srt(
            video,
            model_file,
            transcript_path,
            device=device,
            pii_patterns=app_config.redaction.pii_patterns,
        )
        source = _cli._knowledge_service(database, ollama, app_config).ingest_source(
            saved_transcript,
            domain=domain,
            subtopics=normalized_subtopics,
            attribution=attribution,
            license_note=license_note,
            language=language,
        )
        console.print(f"Timestamped transcript saved and registered: {saved_transcript}")
        console.print(f"Source ID: {source.source_id}; run `knowledge index` to embed it.")
    except (KnowledgeError, TranscriptionError, OSError, ValueError) as exc:
        console.print(f"[red]Video transcription failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        ollama.close()
        database.close()


def register_knowledge_commands(knowledge_app: typer.Typer) -> None:
    knowledge_app.command("domains")(knowledge_domains)
    knowledge_app.command("taxonomies")(knowledge_taxonomies)
    knowledge_app.command("subtopics")(knowledge_subtopics)
    knowledge_app.command("ingest")(knowledge_ingest)
    knowledge_app.command("ingest-dir")(knowledge_ingest_dir)
    knowledge_app.command("classification-review")(knowledge_classification_review)
    knowledge_app.command("classification-draft")(knowledge_classification_draft)
    knowledge_app.command("classification-evaluate")(knowledge_classification_evaluate)
    knowledge_app.command("add")(knowledge_add)
    knowledge_app.command("sources")(knowledge_sources)
    knowledge_app.command("remove")(knowledge_remove)
    knowledge_app.command("events")(knowledge_events)
    knowledge_app.command("index")(knowledge_index)
    knowledge_app.command("search")(knowledge_search)
    knowledge_app.command("ask")(knowledge_ask)
    knowledge_app.command("backup")(knowledge_backup)
    knowledge_app.command("transcribe")(knowledge_transcribe)
