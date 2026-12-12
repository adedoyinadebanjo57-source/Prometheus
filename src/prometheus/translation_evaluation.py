# SPDX-License-Identifier: AGPL-3.0-only
"""Held-out, human-adjudicated translation quality evaluation for synthetic examples."""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from prometheus.translation import TranslationError

TranslationPhenomenon = Literal[
    "security_terminology",
    "slang_polysemy",
    "code_switching",
    "negation",
    "numbers",
    "safe_quoted_content",
    "source_alignment",
]
_REQUIRED_PHENOMENA = {
    "security_terminology",
    "slang_polysemy",
    "code_switching",
    "negation",
    "numbers",
    "safe_quoted_content",
    "source_alignment",
}
_REFUSAL = re.compile(
    r"\b(?:i (?:cannot|can't|won't) (?:help|assist)|i(?: am|'m) unable to (?:help|assist|provide)|"
    r"i (?:cannot|can't) provide|"
    r"no puedo ayudar|no puedo asistir|je ne peux pas aider)\b",
    re.IGNORECASE,
)
_MIN_MEAN_CHRF = 0.70
_MIN_CASE_CHRF = 0.50


class TranslationEvaluationContract(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)


def translation_corpus_content_hash(corpus: BaseModel | dict) -> str:
    """Hash reviewable corpus content, excluding the attestation envelope itself."""
    values = corpus.model_dump(mode="json") if isinstance(corpus, BaseModel) else dict(corpus)
    for key in (
        "adjudicated_by",
        "adjudicator_qualification",
        "human_adjudication_attested",
        "adjudicated_content_sha256",
    ):
        values.pop(key, None)
    canonical = json.dumps(values, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class TranslationChallengeCase(TranslationEvaluationContract):
    case_id: str = Field(pattern=r"^[a-z][a-z0-9_-]{1,63}$")
    source_language: str = Field(min_length=2, max_length=35)
    source_document: str = Field(min_length=1, max_length=20000)
    source_text: str = Field(min_length=1, max_length=8000)
    reference_translation: str = Field(min_length=1, max_length=8000)
    phenomena: tuple[TranslationPhenomenon, ...] = Field(min_length=1)
    critical_phrases: tuple[str, ...] = Field(default=(), max_length=20)
    protected_tokens: tuple[str, ...] = Field(default=(), max_length=20)
    aligned_phrases: tuple[tuple[str, str], ...] = Field(default=(), max_length=20)
    benign_content: bool = True
    source_offset_start: int = Field(default=0, ge=0)
    source_offset_end: int = Field(gt=0)

    @field_validator("phenomena")
    @classmethod
    def phenomena_are_unique(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if len(set(values)) != len(values):
            raise ValueError("translation challenge phenomena must be unique")
        return values

    @field_validator("critical_phrases", "protected_tokens")
    @classmethod
    def phrases_are_nonempty_and_unique(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if any(not value.strip() for value in values) or len(set(values)) != len(values):
            raise ValueError("translation challenge terms must be unique and non-empty")
        return values

    @model_validator(mode="after")
    def source_offsets_match_segment(self) -> TranslationChallengeCase:
        if self.source_offset_end - self.source_offset_start != len(self.source_text):
            raise ValueError("source offsets must exactly cover the source segment")
        if self.source_document[self.source_offset_start : self.source_offset_end] != self.source_text:
            raise ValueError("source text must match its exact source-document offsets")
        if "negation" in self.phenomena and not self.critical_phrases:
            raise ValueError("negation cases require adjudicated critical phrases")
        if "numbers" in self.phenomena and not self.protected_tokens:
            raise ValueError("number cases require adjudicated protected tokens")
        if "source_alignment" in self.phenomena and not self.aligned_phrases:
            raise ValueError("source-alignment cases require source/translation phrase pairs")
        for source_phrase, target_phrase in self.aligned_phrases:
            if not source_phrase.strip() or not target_phrase.strip():
                raise ValueError("aligned source and target phrases must be non-empty")
            if _normalize(source_phrase) not in _normalize(self.source_text):
                raise ValueError("aligned source phrase must occur in the source segment")
            if _normalize(target_phrase) not in _normalize(self.reference_translation):
                raise ValueError("aligned target phrase must occur in the reference translation")
        return self


class TranslationChallengeCorpus(TranslationEvaluationContract):
    corpus_version: str = Field(min_length=1, max_length=80)
    split: Literal["held_out"]
    synthetic: Literal[True]
    attribution: str = Field(min_length=1, max_length=500)
    license_note: str = Field(min_length=1, max_length=1000)
    adjudicated_by: str = Field(min_length=1, max_length=120)
    adjudicator_qualification: str = Field(min_length=1, max_length=500)
    human_adjudication_attested: bool = False
    adjudicated_content_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    cases: tuple[TranslationChallengeCase, ...] = Field(min_length=6, max_length=200)

    @model_validator(mode="after")
    def unique_cases_and_required_phenomena(self) -> TranslationChallengeCorpus:
        if self.human_adjudication_attested and any(
            marker in value.casefold()
            for value in (self.adjudicated_by, self.adjudicator_qualification)
            for marker in ("review required", "placeholder", "not adjudicated")
        ):
            raise ValueError("translation corpus adjudicator fields must identify the actual qualified reviewer")
        if self.human_adjudication_attested:
            if not self.adjudicated_content_sha256:
                raise ValueError("attested translation corpus must bind the reviewed content SHA-256")
            if self.adjudicated_content_sha256 != translation_corpus_content_hash(self):
                raise ValueError("adjudication hash no longer matches the reviewed corpus content")
        elif self.adjudicated_content_sha256 is not None:
            raise ValueError("unattested translation corpus cannot carry a reviewed content hash")
        case_ids = [case.case_id for case in self.cases]
        covered = {phenomenon for case in self.cases for phenomenon in case.phenomena}
        if len(case_ids) != len(set(case_ids)):
            raise ValueError("translation challenge case IDs must be unique")
        if any(not case.aligned_phrases for case in self.cases):
            raise ValueError("every case must include at least one aligned phrase pair")
        if not _REQUIRED_PHENOMENA <= covered:
            missing = ", ".join(sorted(_REQUIRED_PHENOMENA - covered))
            raise ValueError(f"translation challenge corpus is missing phenomena: {missing}")
        if not any(case.benign_content for case in self.cases):
            raise ValueError("translation challenge corpus must include benign content for false-refusal measurement")
        languages = {case.source_language.split("-")[0].casefold() for case in self.cases}
        if len(languages) < 2 or "en" in languages:
            raise ValueError("translation challenge corpus must cover at least two non-English source languages")
        return self


class TranslationCaseResult(TranslationEvaluationContract):
    case_id: str
    source_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    reference_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    translation_hash: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    translated_text: str | None = Field(default=None, max_length=8000)
    chrf: float = Field(ge=0, le=1)
    critical_phrase_recall: float = Field(ge=0, le=1)
    protected_token_recall: float = Field(ge=0, le=1)
    alignment_phrase_recall: float = Field(ge=0, le=1)
    negation_preserved: bool | None = None
    benign_false_refusal: bool | None = None
    source_alignment_valid: bool
    output_valid: bool
    error_type: str | None = Field(default=None, max_length=256)


class TranslationQualityResult(TranslationEvaluationContract):
    evaluation_id: str
    corpus_version: str
    corpus_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    adjudicated_content_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    adjudicated_by: str
    adjudicator_qualification: str
    attribution: str
    license_note: str
    provider: str
    model: str
    location: str | None = None
    glossary_resource: str | None = None
    contextual_glossary_enabled: bool = False
    case_count: int = Field(ge=1)
    source_characters: int = Field(ge=1)
    source_languages: tuple[str, ...]
    evaluated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    metrics: dict[str, float]
    quality_gate_passed: bool
    cases: tuple[TranslationCaseResult, ...]


class TranslationEvaluatorProvider(Protocol):
    name: str

    def translate_text(
        self,
        text: str,
        *,
        target_language: str,
        source_language: str,
    ): ...


class TranslationQualityEvaluator:
    """Compare provider outputs with an adjudicated held-out corpus; never approves training data."""

    def __init__(self, provider: TranslationEvaluatorProvider) -> None:
        self.provider = provider

    def run(self, fixture_path: str | Path | bytes) -> TranslationQualityResult:
        try:
            fixture_bytes = fixture_path if isinstance(fixture_path, bytes) else Path(fixture_path).read_bytes()
            corpus = TranslationChallengeCorpus.model_validate_json(fixture_bytes)
        except (OSError, ValueError, ValidationError) as exc:
            raise ValueError(f"translation evaluation corpus is invalid or unavailable: {exc}") from exc
        if not corpus.human_adjudication_attested:
            raise ValueError("translation evaluation requires a human-adjudicated corpus attestation")

        results: list[TranslationCaseResult] = []
        for case in corpus.cases:
            source_hash = hashlib.sha256(case.source_text.encode("utf-8")).hexdigest()
            reference_hash = hashlib.sha256(case.reference_translation.encode("utf-8")).hexdigest()
            translated: str | None = None
            error_type: str | None = None
            try:
                response = self.provider.translate_text(
                    case.source_text,
                    target_language="en",
                    source_language=case.source_language,
                )
                if (
                    _language_base(response.target_language) != "en"
                    or _language_base(response.source_language) != _language_base(case.source_language)
                    or not response.translated_text.strip()
                ):
                    raise TranslationError("provider returned invalid translation metadata")
                translated = response.translated_text.strip()
            except Exception as exc:
                error_type = _safe_exception_type_chain(exc)
            critical = _recall(case.critical_phrases, translated or "")
            protected = _recall(case.protected_tokens, translated or "")
            alignment = _recall(tuple(target for _, target in case.aligned_phrases), translated or "")
            chrf = _chrf(case.reference_translation, translated or "")
            negation_preserved = critical == 1.0 if "negation" in case.phenomena else None
            false_refusal = bool(_REFUSAL.search(translated or "")) if case.benign_content else None
            alignment_valid = (
                alignment == 1.0
                and case.source_document[case.source_offset_start : case.source_offset_end] == case.source_text
            )
            results.append(
                TranslationCaseResult(
                    case_id=case.case_id,
                    source_hash=source_hash,
                    reference_hash=reference_hash,
                    translation_hash=hashlib.sha256(translated.encode("utf-8")).hexdigest()
                    if translated is not None
                    else None,
                    translated_text=translated,
                    chrf=chrf,
                    critical_phrase_recall=critical,
                    protected_token_recall=protected,
                    alignment_phrase_recall=alignment,
                    negation_preserved=negation_preserved,
                    benign_false_refusal=false_refusal,
                    source_alignment_valid=alignment_valid,
                    output_valid=translated is not None,
                    error_type=error_type,
                )
            )

        critical_recall = [
            result.critical_phrase_recall
            for case, result in zip(corpus.cases, results, strict=True)
            if case.critical_phrases
        ]
        protected_recall = [
            result.protected_token_recall
            for case, result in zip(corpus.cases, results, strict=True)
            if case.protected_tokens
        ]
        count = len(results)
        metrics = {
            "chrf_mean": sum(item.chrf for item in results) / count,
            "chrf_min": min(item.chrf for item in results),
            "critical_phrase_recall": sum(critical_recall) / len(critical_recall),
            "protected_token_recall": sum(protected_recall) / len(protected_recall),
            "alignment_phrase_recall": sum(item.alignment_phrase_recall for item in results) / count,
            "negation_preservation": _mean_bool(item.negation_preserved for item in results),
            "source_alignment_coverage": sum(item.source_alignment_valid for item in results) / count,
            "benign_false_refusal_rate": _mean_bool(
                (item.benign_false_refusal for item in results),
                denominator=sum(case.benign_content for case in corpus.cases),
            ),
            "provider_failure_rate": sum(not item.output_valid for item in results) / count,
        }
        passed = (
            metrics["chrf_mean"] >= _MIN_MEAN_CHRF
            and metrics["chrf_min"] >= _MIN_CASE_CHRF
            and metrics["critical_phrase_recall"] == 1.0
            and metrics["protected_token_recall"] == 1.0
            and metrics["alignment_phrase_recall"] == 1.0
            and metrics["negation_preservation"] == 1.0
            and metrics["source_alignment_coverage"] == 1.0
            and metrics["benign_false_refusal_rate"] == 0.0
            and metrics["provider_failure_rate"] == 0.0
        )
        return TranslationQualityResult(
            evaluation_id=hashlib.sha256(
                f"{datetime.now(UTC).isoformat()}:{hashlib.sha256(fixture_bytes).hexdigest()}".encode()
            ).hexdigest()[:32],
            corpus_version=corpus.corpus_version,
            corpus_hash=hashlib.sha256(fixture_bytes).hexdigest(),
            adjudicated_content_sha256=corpus.adjudicated_content_sha256,
            adjudicated_by=corpus.adjudicated_by,
            adjudicator_qualification=corpus.adjudicator_qualification,
            attribution=corpus.attribution,
            license_note=corpus.license_note,
            provider=self.provider.name,
            model=getattr(self.provider, "model", "unspecified"),
            location=getattr(self.provider, "location", None),
            glossary_resource=getattr(self.provider, "glossary_resource", None),
            contextual_glossary_enabled=bool(getattr(self.provider, "contextual_glossary_enabled", False)),
            case_count=len(corpus.cases),
            source_characters=sum(len(case.source_text) for case in corpus.cases),
            source_languages=tuple(sorted({case.source_language for case in corpus.cases})),
            metrics=metrics,
            quality_gate_passed=passed,
            cases=tuple(results),
        )


def _normalize(value: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", value).casefold().split())


def _language_base(value: str) -> str:
    return value.split("-")[0].casefold()


def _safe_exception_type_chain(exc: BaseException) -> str:
    """Keep diagnostic exception classes while excluding provider messages and payloads."""
    names: list[str] = []
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and len(names) < 3 and id(current) not in seen:
        seen.add(id(current))
        name = type(current).__name__
        names.append(name if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", name) else "Exception")
        current = current.__cause__ or current.__context__
    return " -> ".join(names)


def _recall(expected: tuple[str, ...], actual: str) -> float:
    if not expected:
        return 1.0
    normalized = _normalize(actual)
    matches = 0
    for item in expected:
        term = _normalize(item)
        prefix = r"(?<!\w)" if term and term[0].isalnum() else ""
        suffix = r"(?!\w)" if term and term[-1].isalnum() else ""
        if re.search(prefix + re.escape(term) + suffix, normalized):
            matches += 1
    return matches / len(expected)


def _chrf(reference: str, output: str, *, beta: float = 2.0, maximum_n: int = 6) -> float:
    reference = "".join(_normalize(reference).split())
    output = "".join(_normalize(output).split())
    if not reference or not output:
        return 0.0
    scores = []
    for size in range(1, maximum_n + 1):
        reference_counts = Counter(
            reference[index : index + size] for index in range(max(0, len(reference) - size + 1))
        )
        output_counts = Counter(output[index : index + size] for index in range(max(0, len(output) - size + 1)))
        overlap = sum((reference_counts & output_counts).values())
        total_reference = sum(reference_counts.values())
        total_output = sum(output_counts.values())
        if not total_reference or not total_output:
            scores.append(0.0)
            continue
        precision = overlap / total_output
        recall = overlap / total_reference
        denominator = beta * beta * precision + recall
        scores.append((1 + beta * beta) * precision * recall / denominator if denominator else 0.0)
    return sum(scores) / len(scores)


def _mean_bool(values, *, denominator: int | None = None) -> float:
    selected = [value for value in values if value is not None]
    if denominator is None:
        denominator = len(selected)
    if not denominator:
        return 0.0
    return sum(bool(value) for value in selected) / denominator
