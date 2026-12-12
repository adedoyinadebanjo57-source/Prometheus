# SPDX-License-Identifier: AGPL-3.0-only
"""Knowledge translation, adjudication, and retrieval-evaluation CLI commands."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import typer

from prometheus.knowledge import KnowledgeError
from prometheus.knowledge_base.evaluation import KnowledgeEvaluator
from prometheus.ollama import OllamaError
from prometheus.redaction import redact_sensitive_text
from prometheus.translation import TranslationError
from prometheus.translation_evaluation import (
    TranslationQualityEvaluator,
)


def knowledge_translate(
    source_id: str = typer.Option(..., "--source-id", help="Source ID from `knowledge sources`."),
    allow_cloud_transfer: bool = typer.Option(
        False,
        "--allow-cloud-transfer",
        help="Allow the selected redacted source text to be sent to Google Cloud after the confirmation prompt.",
    ),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Translate one curated knowledge source to English using Google Cloud Translation Advanced."""
    from prometheus import cli as _cli

    console = _cli.console
    app_config = _cli.load_app_config()
    translation_settings = app_config.knowledge.translation
    if not translation_settings.enabled:
        console.print("Google Cloud Translation is disabled. Enable knowledge.translation.enabled in config/app.yaml.")
        raise typer.Exit(code=2)
    database = _cli.Database(database_path)
    ollama = _cli.OllamaClient(app_config.ollama)
    provider = None
    try:
        service = _cli._knowledge_service(database, ollama, app_config)
        plan = service.translation_plan(source_id, target_language=translation_settings.target_language)
        declared_language = plan.source.language or "unspecified (Google detection required)"
        console.print(
            f"Source: {plan.source.source_name} ({plan.source.source_hash})\n"
            f"Provider: Google Cloud Translation Advanced; target: English; location: "
            f"{translation_settings.location}; model: {translation_settings.model}; "
            f"contextual glossary: {translation_settings.contextual_glossary_enabled}; "
            f"declared source language: {declared_language}\n"
            f"Glossary configured: {'yes' if os.getenv(translation_settings.glossary_id_env) else 'no'}\n"
            f"Chunks needing translation: {len(plan.pending_chunks)}; cached: {plan.cached_chunks}; "
            f"declared English: {plan.known_english_chunks}; characters to send: {plan.character_count}; "
            f"per-run limit: {translation_settings.maximum_characters_per_run}."
        )
        if not plan.pending_chunks:
            console.print("No translation request is needed; the source is English or its translations are cached.")
            return
        if plan.character_count > translation_settings.maximum_characters_per_run:
            console.print("Translation blocked: the source exceeds the configured per-run character limit.")
            raise typer.Exit(code=2)
        if not allow_cloud_transfer:
            console.print("No text was sent. Re-run with --allow-cloud-transfer to authorize this translation run.")
            raise typer.Exit(code=2)
        if not _cli.typer.confirm(
            "Send redacted source text to Google Cloud for English translation? "
            "Review the source for code-switching and confirm the declared language applies to every pending "
            "segment. Google language detection, when used, does not prove a chunk contains only one language. "
            "Cancel and resolve any mixed or uncertain segments first. Confirm the source license permits "
            "cloud processing and that this is not raw engagement evidence. "
            "Usage charges may apply.",
            default=False,
        ):
            console.print("Translation cancelled. No source text was sent.")
            return
        project_id = os.getenv(translation_settings.project_id_env, "").strip()
        glossary_id = os.getenv(translation_settings.glossary_id_env, "").strip() or None
        provider = _cli.GoogleCloudTranslationProvider(
            project_id=project_id,
            location=translation_settings.location,
            glossary_id=glossary_id,
            model=translation_settings.model,
            contextual_glossary_enabled=translation_settings.contextual_glossary_enabled,
        )
        service = _cli._knowledge_service(database, ollama, app_config, translation_provider=provider)
        result = service.translate_source(
            source_id,
            target_language=translation_settings.target_language,
        )
        console.print(
            f"Translated {result.translated_chunks} chunks ({result.translated_characters} source characters). "
            f"Reused {result.cached_chunks} cached translations; skipped {result.skipped_english_chunks} English chunks. "
            "Translations are marked machine-translated and unreviewed. Run `knowledge index` to include them."
        )
    except (KnowledgeError, TranslationError, OSError, ValueError) as exc:
        console.print(f"[red]Knowledge translation failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        if provider is not None:
            provider.close()
        ollama.close()
        database.close()


def knowledge_translation_review(
    source_id: str = typer.Option(..., "--source-id"),
    source_chunk_id: str = typer.Option(..., "--source-chunk-id"),
    source_content_hash: str = typer.Option(..., "--source-content-hash"),
    translation_hash: str = typer.Option(..., "--translation-hash"),
    decision: str = typer.Option(..., "--decision", help="approve or reject"),
    reviewer: str = typer.Option(..., "--reviewer"),
    reviewer_qualification: str = typer.Option(..., "--reviewer-qualification"),
    rationale: str = typer.Option(..., "--rationale"),
    confirm_license: bool = typer.Option(False, "--confirm-license"),
    confirm_privacy: bool = typer.Option(False, "--confirm-privacy"),
    target_language: str = typer.Option("en", "--target-language"),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Review one exact machine translation and record license/privacy attestations."""
    from prometheus import cli as _cli

    console = _cli.console
    app_config = _cli.load_app_config()
    database = _cli.Database(database_path)
    ollama = _cli.OllamaClient(app_config.ollama)
    try:
        service = _cli._knowledge_service(database, ollama, app_config)
        preview = service.translation_review_preview(
            source_id,
            source_chunk_id,
            source_content_hash=source_content_hash,
            translation_hash=translation_hash,
            target_language=target_language,
        )
        console.print(
            f"Reviewing {preview.source_name} [{preview.source_id}/{preview.source_chunk_id}]\n"
            f"Source language: {preview.source_language}; target: {preview.target_language}\n"
            f"Source chunk SHA-256: {preview.source_content_hash}\n"
            f"Translation SHA-256: {preview.translation_hash}\n"
            f"Attribution: {preview.attribution}\nLicense/usage: {preview.license_note}\n"
            f"Location: heading={preview.heading or 'n/a'}, page={preview.page_number or 'n/a'}, "
            f"time={preview.time_start_ms}-{preview.time_end_ms} ms, "
            f"offset={preview.start_offset}-{preview.end_offset} ({preview.offset_basis})\n"
            f"Source text:\n{preview.source_text}\n\nMachine translation:\n{preview.translation_text}",
            markup=False,
        )
        if decision == "approve" and not (confirm_license and confirm_privacy):
            raise KnowledgeError("approval requires both --confirm-license and --confirm-privacy for this exact pair")
        if not _cli.typer.confirm(
            f"Record {decision} for the exact source and translation shown above? "
            + (
                "Confirm the terminology and meaning are correct, the reviewer is qualified, "
                "and license/privacy attestations are accurate."
                if decision == "approve"
                else "Confirm this exact pair should be rejected."
            ),
            default=False,
        ):
            console.print("Translation review cancelled. No review was recorded.")
            return
        result = service.review_translation(
            source_id,
            source_chunk_id,
            source_content_hash=source_content_hash,
            translation_hash=translation_hash,
            decision=decision,
            reviewer=reviewer,
            reviewer_qualification=reviewer_qualification,
            rationale=rationale,
            license_confirmed=confirm_license,
            privacy_confirmed=confirm_privacy,
            target_language=target_language,
        )
    except (KnowledgeError, OSError, ValueError) as exc:
        console.print(f"[red]Translation review failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        ollama.close()
        database.close()
    console.print(
        f"Translation review recorded: {result.decision} ({result.review_id}). "
        f"Reviewer qualification and exact source/translation hashes were saved."
    )
    if result.decision == "approved":
        console.print(
            "This exact pair is marked human-approved; this does not pass the separate translation "
            "quality gate or start any training."
        )


def knowledge_translation_adjudicate(
    fixtures: Path = typer.Option(..., "--fixtures", exists=False, dir_okay=False, readable=True),
    output: Path = typer.Option(..., "--output", exists=False, dir_okay=False),
) -> None:
    """Guide a qualified human review and write a hash-bound attested corpus copy."""
    from prometheus import cli as _cli

    console = _cli.console
    if not _cli.sys.stdin.isatty():
        console.print("Translation corpus adjudication requires an interactive terminal.")
        raise typer.Exit(code=2)
    if not fixtures.is_file():
        console.print(f"Translation evaluation corpus does not exist: {fixtures}")
        raise typer.Exit(code=2)
    if output.exists():
        console.print(
            f"Attested output already exists; refusing to overwrite: {output}. Choose a new --output path.",
            markup=False,
        )
        raise typer.Exit(code=2)
    if fixtures.resolve() == output.resolve():
        console.print("Choose a separate --output path; the draft corpus is preserved unchanged.")
        raise typer.Exit(code=2)
    if not output.parent.is_dir():
        console.print(f"Output directory does not exist: {output.parent}")
        raise typer.Exit(code=2)

    try:
        fixture_bytes = fixtures.read_bytes()
        corpus = _cli.TranslationChallengeCorpus.model_validate_json(fixture_bytes)
    except (OSError, ValueError) as exc:
        console.print(f"[red]Translation evaluation corpus is invalid:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    if corpus.human_adjudication_attested:
        console.print("This corpus already contains a human adjudication attestation.")
        raise typer.Exit(code=2)

    preview_characters = sum(
        len(case.source_document) + len(case.source_text) + len(case.reference_translation) for case in corpus.cases
    )
    if preview_characters > 20_000:
        console.print(
            "Translation review blocked: corpus preview exceeds 20,000 characters. "
            "Prepare smaller held-out review batches."
        )
        raise typer.Exit(code=2)
    content_hash = _cli.translation_corpus_content_hash(corpus)
    console.print(
        f"Corpus: {corpus.corpus_version}; cases: {len(corpus.cases)}; "
        f"reviewable content sha256: {content_hash}; "
        f"attribution/license: {corpus.attribution} / {corpus.license_note}",
        markup=False,
    )
    console.print(
        "This workflow records a qualified human's review; it cannot verify the reviewer's identity or "
        "credentials. Do not attest unless you meet the qualification and personally review each case."
    )
    console.print(
        "Phrase mappings in draft v2 are proposals, not validated annotations. Verify or correct them "
        "before approving each case."
    )
    reviewer = _cli.typer.prompt("Qualified human reviewer name").strip()
    qualification = _cli.typer.prompt(
        "Reviewer qualification relevant to source languages and security terminology"
    ).strip()
    if not reviewer or not qualification:
        console.print("Reviewer name and qualification are required; no attestation was written.")
        raise typer.Exit(code=2)
    if not _cli.typer.confirm(
        "Are you a qualified human reviewer who will personally adjudicate this corpus?",
        default=False,
    ):
        console.print("Reviewer qualification was not confirmed; no attestation was written.")
        raise typer.Exit(code=2)
    if not _cli.typer.confirm(
        "Have you verified the attribution, license, privacy status, and permission to send only "
        "these synthetic source segments to Google Cloud for evaluation?",
        default=False,
    ):
        console.print("Cloud-processing rights were not confirmed; no attestation was written.")
        raise typer.Exit(code=2)

    for case in corpus.cases:
        console.print(
            f"Case: {case.case_id} ({case.source_language} -> en)\n"
            f"Phenomena: {', '.join(case.phenomena)}\n"
            f"Source document: {case.source_document}\n"
            f"Source segment: {case.source_text}\n"
            f"Reference translation: {case.reference_translation}\n"
            f"Critical phrases: {case.critical_phrases or 'none annotated'}\n"
            f"Protected tokens: {case.protected_tokens or 'none annotated'}\n"
            f"Aligned phrases: {case.aligned_phrases or 'none annotated'}",
            markup=False,
        )
        if not _cli.typer.confirm(
            f"Have you checked and approved the source/reference pair, all labels, and required phrase/number/alignment annotations for {case.case_id}?",
            default=False,
        ):
            console.print(f"Case review was declined for {case.case_id}; no attestation was written.")
            raise typer.Exit(code=2)

    if not _cli.typer.confirm(
        f"Attest that you personally reviewed every case above and approve this exact corpus content "
        f"(sha256 {content_hash})?",
        default=False,
    ):
        console.print("Final adjudication attestation was declined; no attestation was written.")
        raise typer.Exit(code=2)
    try:
        if fixtures.read_bytes() != fixture_bytes:
            console.print("Corpus changed during review; no attestation was written. Restart the review.")
            raise typer.Exit(code=2)
        attested_data = corpus.model_dump(mode="json")
        attested_data.update(
            {
                "adjudicated_by": reviewer,
                "adjudicator_qualification": qualification,
                "human_adjudication_attested": True,
                "adjudicated_content_sha256": content_hash,
            }
        )
        attested_corpus = _cli.TranslationChallengeCorpus.model_validate(attested_data)
        serialized = (attested_corpus.model_dump_json(indent=2) + "\n").encode("utf-8")
        with output.open("xb") as stream:
            stream.write(serialized)
            stream.flush()
            os.fsync(stream.fileno())
    except typer.Exit:
        raise
    except (OSError, ValueError) as exc:
        console.print(f"[red]Could not write attested corpus copy:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    console.print(
        f"Human review recorded in {output}; the draft remains unchanged. No text was sent to Google Cloud.",
        markup=False,
    )


def knowledge_translation_evaluate(
    fixtures: Path = typer.Option(..., "--fixtures", exists=False, dir_okay=False, readable=True),
    allow_cloud_transfer: bool = typer.Option(
        False,
        "--allow-cloud-transfer",
        help="Allow synthetic source segments to be sent to Google Cloud after the confirmation prompt.",
    ),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Evaluate Google translation against a held-out, human-adjudicated synthetic corpus."""
    from prometheus import cli as _cli

    console = _cli.console
    if not fixtures.is_file():
        console.print(f"Translation evaluation corpus does not exist: {fixtures}")
        console.print(
            "Create a working copy of "
            "evaluation/translation/phase7_translation_challenge_template.json "
            "at evaluation/translation/phase7_translation_challenge_working.json."
        )
        console.print(
            "Then run `knowledge translation-adjudicate` to review every case and create a separate "
            "hash-bound attested copy. Do not set the attestation field manually."
        )
        raise typer.Exit(code=2)
    try:
        fixture_bytes = fixtures.read_bytes()
        corpus = _cli.TranslationChallengeCorpus.model_validate_json(fixture_bytes)
    except (OSError, ValueError) as exc:
        console.print(f"[red]Translation evaluation corpus is invalid:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    if not corpus.human_adjudication_attested:
        console.print(
            "Translation evaluation blocked: this corpus is not attested as human-adjudicated. "
            "Use `knowledge translation-adjudicate` to review every case and create a separate "
            "hash-bound attested copy."
        )
        raise typer.Exit(code=2)
    app_config = _cli.load_app_config()
    settings = app_config.knowledge.translation
    if not settings.enabled:
        console.print("Google Cloud Translation is disabled. Enable knowledge.translation.enabled first.")
        raise typer.Exit(code=2)
    source_characters = sum(len(case.source_text) for case in corpus.cases)
    preview_characters = sum(len(case.source_text) + len(case.reference_translation) for case in corpus.cases)
    if source_characters > settings.maximum_characters_per_run:
        console.print("Translation evaluation blocked: source text exceeds the configured per-run character cap.")
        raise typer.Exit(code=2)
    if preview_characters > 20_000:
        console.print(
            "Translation evaluation blocked: source and reference preview exceeds 20,000 characters. "
            "Split the synthetic corpus into smaller reviewed batches."
        )
        raise typer.Exit(code=2)
    for case in corpus.cases:
        if redact_sensitive_text(case.source_text, pii_patterns=app_config.redaction.pii_patterns) != case.source_text:
            console.print(
                f"Translation evaluation blocked: redaction would change source case {case.case_id}. "
                "Remove sensitive or personal data from the synthetic corpus first."
            )
            raise typer.Exit(code=2)
    console.print(
        f"Corpus: {corpus.corpus_version}; cases: {len(corpus.cases)}; source characters: {source_characters}; "
        f"sha256: {hashlib.sha256(fixture_bytes).hexdigest()}; "
        f"reviewed content sha256: {corpus.adjudicated_content_sha256}; "
        f"attribution/license: {corpus.attribution} / {corpus.license_note}; "
        f"adjudicator: {corpus.adjudicated_by} ({corpus.adjudicator_qualification}); "
        f"human adjudication attested: {corpus.human_adjudication_attested}; "
        f"model: {settings.model}; location: {settings.location}; "
        f"glossary: {os.getenv(settings.glossary_id_env, '').strip() or 'none'}; "
        f"contextual glossary: {settings.contextual_glossary_enabled}.",
        markup=False,
    )
    for case in corpus.cases:
        console.print(
            f"[{case.case_id}] {case.source_language} -> en\n"
            f"Source: {case.source_text}\nReference: {case.reference_translation}\n"
            f"Aligned phrases: {case.aligned_phrases or 'none annotated'}",
            markup=False,
        )
    if not allow_cloud_transfer:
        console.print("No text was sent. Re-run with --allow-cloud-transfer to authorize this evaluation run.")
        raise typer.Exit(code=2)
    if not _cli.typer.confirm(
        "Send only the synthetic source segments to Google Cloud for this translation evaluation? "
        "The English reference translations remain local. Confirm you reviewed and adjudicated each "
        "source/reference pair and alignment, the human-adjudication attestation and qualification are accurate, the "
        "corpus license permits cloud processing, and it contains no engagement, personal, or secret data. "
        "Usage charges may apply.",
        default=False,
    ):
        console.print("Translation evaluation cancelled. No corpus text was sent.")
        return

    project_id = os.getenv(settings.project_id_env, "").strip()
    glossary_id = os.getenv(settings.glossary_id_env, "").strip() or None
    provider = None
    database = _cli.Database(database_path)
    try:
        provider = _cli.GoogleCloudTranslationProvider(
            project_id=project_id,
            location=settings.location,
            glossary_id=glossary_id,
            model=settings.model,
            contextual_glossary_enabled=settings.contextual_glossary_enabled,
        )
        result = TranslationQualityEvaluator(provider).run(fixture_bytes)
        with database.transaction() as connection:
            connection.execute(
                """INSERT INTO translation_quality_runs(
                     evaluation_id, corpus_version, corpus_hash, provider, model,
                     metrics_json, quality_gate_passed, results_json, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    result.evaluation_id,
                    result.corpus_version,
                    result.corpus_hash,
                    result.provider,
                    result.model,
                    json.dumps(result.metrics, sort_keys=True),
                    int(result.quality_gate_passed),
                    result.model_dump_json(),
                    result.evaluated_at.isoformat(),
                ),
            )
    except (KnowledgeError, TranslationError, OSError, ValueError) as exc:
        console.print(f"[red]Translation evaluation failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        if provider is not None:
            provider.close()
        database.close()
    console.print(f"Evaluation {result.evaluation_id}: {'PASS' if result.quality_gate_passed else 'FAIL'}")
    for name, value in sorted(result.metrics.items()):
        console.print(f"{name}: {value:.4f}")
    provider_errors = [case for case in result.cases if case.error_type]
    if provider_errors:
        console.print("Provider error classes (messages and source text omitted):")
        for case in provider_errors:
            console.print(f"{case.case_id}: {case.error_type}", markup=False)
    console.print(
        "Quality scores never approve translated training examples. Each exact source/translation pair "
        "still requires qualified human review, license/privacy approval, and a separate training gate."
    )


def knowledge_evaluate(
    fixtures: Path = typer.Option(
        Path("tests/fixtures/phase7_knowledge_eval.json"), "--fixtures", exists=True, dir_okay=False
    ),
    role: str = typer.Option("primary", "--role", help="primary, fallback, or comparison."),
    work_root: Path = typer.Option(Path("evaluation/knowledge"), "--work-root"),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Run the frozen synthetic retrieval-and-answer evaluation corpus."""
    from prometheus import cli as _cli

    console = _cli.console
    if role not in {"primary", "fallback", "comparison"}:
        console.print("Role must be primary, fallback, or comparison.")
        raise typer.Exit(code=2)
    app_config = _cli.load_app_config()
    if not _cli._confirm_remote_source_transfer(
        app_config.ollama.base_url, "synthetic knowledge evaluation fixtures and queries"
    ):
        console.print("Evaluation cancelled. No fixture content was sent.")
        return
    database = _cli.Database(database_path)
    ollama = _cli.OllamaClient(app_config.ollama)
    try:
        result = KnowledgeEvaluator(database, app_config, ollama, model_role=role).run(fixtures, work_root=work_root)
        console.print(
            f"Evaluation {result.evaluation_id} ({result.model_role}/{result.model_name}; "
            f"index {result.index_version}) completed at {result.evaluated_at.isoformat()}."
        )
        for metric, value in result.metrics.items():
            console.print(f"{metric}: {value:.4f}")
        console.print("Language metrics:")
        for language, metrics in result.language_results.items():
            console.print(f"  {language}: {metrics}")
        console.print(f"Review status: {result.review_status}; use `knowledge correction` to record operator review.")
    except (KnowledgeError, OllamaError, OSError, ValueError) as exc:
        console.print(f"[red]Knowledge evaluation failed:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        ollama.close()
        database.close()


def knowledge_correction(
    evaluation_id: str = typer.Option(..., "--evaluation-id"),
    case_id: str = typer.Option(..., "--case-id"),
    operator: str = typer.Option(..., "--operator"),
    correction: str = typer.Option(..., "--correction"),
    database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database"),
) -> None:
    """Record an operator's adjudication of one evaluation case."""
    from prometheus import cli as _cli

    console = _cli.console
    app_config = _cli.load_app_config()
    database = _cli.Database(database_path)
    ollama = _cli.OllamaClient(app_config.ollama)
    try:
        result = KnowledgeEvaluator(database, app_config, ollama).add_correction(
            evaluation_id,
            case_id=case_id,
            operator_identity_label=operator,
            correction=correction,
        )
        console.print(
            f"Recorded correction for {case_id}; review status is {result.review_status}; "
            f"total corrections: {int(result.metrics['operator_correction_count'])}."
        )
    except (KnowledgeError, OSError, ValueError) as exc:
        console.print(f"[red]Could not record correction:[/red] {exc}")
        raise typer.Exit(code=2) from exc
    finally:
        ollama.close()
        database.close()


def register_knowledge_eval_commands(knowledge_app: typer.Typer) -> None:
    knowledge_app.command("translate")(knowledge_translate)
    knowledge_app.command("translation-review")(knowledge_translation_review)
    knowledge_app.command("translation-adjudicate")(knowledge_translation_adjudicate)
    knowledge_app.command("translation-evaluate")(knowledge_translation_evaluate)
    knowledge_app.command("evaluate")(knowledge_evaluate)
    knowledge_app.command("correction")(knowledge_correction)
