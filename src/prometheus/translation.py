# SPDX-License-Identifier: AGPL-3.0-only
"""Optional Google Cloud Translation Advanced adapter.

The adapter never logs source text. Callers must obtain explicit consent before
transmitting source material to Google Cloud.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Protocol


class TranslationError(RuntimeError):
    """Translation failed without exposing source content in the error message."""


class TranslationConfigurationError(TranslationError):
    """The optional Google translation client is unavailable or misconfigured."""


@dataclass(frozen=True, slots=True)
class DetectedLanguage:
    language_code: str
    confidence: float


@dataclass(frozen=True, slots=True)
class TranslationResult:
    translated_text: str
    source_language: str
    target_language: str
    provider: str = "google_cloud_translation_advanced"
    model: str = "general/nmt"


class TranslationProvider(Protocol):
    name: str

    def detect_language(self, text: str) -> DetectedLanguage: ...

    def translate_text(
        self,
        text: str,
        *,
        target_language: str,
        source_language: str,
    ) -> TranslationResult: ...


class GoogleCloudTranslationProvider:
    """Google Cloud Translation Advanced v3 using Application Default Credentials."""

    name = "google_cloud_translation_advanced"

    def __init__(
        self,
        *,
        project_id: str,
        location: str = "global",
        glossary_id: str | None = None,
        model: str = "general/nmt",
        contextual_glossary_enabled: bool = False,
        client=None,
    ) -> None:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9:._-]{3,127}", project_id):
            raise TranslationConfigurationError("Google Cloud project ID is missing or invalid")
        if not re.fullmatch(r"[A-Za-z0-9-]{1,63}", location):
            raise TranslationConfigurationError("Google Cloud Translation location is invalid")
        if glossary_id is not None and not re.fullmatch(r"[A-Za-z0-9_-]{1,63}", glossary_id):
            raise TranslationConfigurationError("Google Cloud Translation glossary ID is invalid")
        if model not in {"general/nmt", "general/translation-llm"}:
            raise TranslationConfigurationError("Google Cloud Translation model is not supported")
        if contextual_glossary_enabled and model != "general/translation-llm":
            raise TranslationConfigurationError("contextual glossary translation requires the Translation LLM model")
        if contextual_glossary_enabled and not glossary_id:
            raise TranslationConfigurationError("contextual glossary translation requires a configured glossary")
        if client is None:
            try:
                from google.cloud import translate_v3
            except ImportError as exc:
                raise TranslationConfigurationError(
                    "Google translation support is not installed; install prometheus[google-translation]"
                ) from exc
            try:
                client = translate_v3.TranslationServiceClient()
            except Exception as exc:
                raise TranslationConfigurationError(
                    "Google Cloud Application Default Credentials could not be loaded"
                ) from exc
        self.client = client
        self.project_id = project_id
        self.location = location
        self.glossary_id = glossary_id
        self.model = model
        self.contextual_glossary_enabled = contextual_glossary_enabled
        self.parent = f"projects/{project_id}/locations/{location}"
        self.glossary_resource = f"{self.parent}/glossaries/{glossary_id}" if glossary_id else None

    def detect_language(self, text: str) -> DetectedLanguage:
        if not isinstance(text, str) or not text.strip():
            raise TranslationError("language detection requires non-empty text")
        try:
            response = self.client.detect_language(
                request={"parent": self.parent, "content": text, "mime_type": "text/plain"},
                timeout=30,
                retry=None,
            )
        except Exception as exc:
            raise TranslationError(f"Google Cloud language detection failed ({type(exc).__name__})") from exc
        languages = getattr(response, "languages", None) or ()
        if not languages:
            raise TranslationError("Google Cloud returned no language detection result")
        candidate = max(languages, key=lambda item: float(getattr(item, "confidence", 0.0)))
        code = getattr(candidate, "language_code", "")
        try:
            confidence = float(getattr(candidate, "confidence", 0.0))
        except (TypeError, ValueError) as exc:
            raise TranslationError("Google Cloud returned an invalid language confidence") from exc
        if not code or not 0.0 <= confidence <= 1.0:
            raise TranslationError("Google Cloud returned invalid language detection data")
        return DetectedLanguage(language_code=code, confidence=confidence)

    def translate_text(
        self,
        text: str,
        *,
        target_language: str,
        source_language: str,
    ) -> TranslationResult:
        if not isinstance(text, str) or not text.strip():
            raise TranslationError("translation requires non-empty text")
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{1,34}", target_language):
            raise TranslationConfigurationError("target language code is invalid")
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{1,34}", source_language):
            raise TranslationConfigurationError("source language code is invalid")
        if source_language.casefold() == target_language.casefold():
            raise TranslationError("source and target languages are identical")
        request = {
            "parent": self.parent,
            "contents": [text],
            "mime_type": "text/plain",
            "source_language_code": source_language,
            "target_language_code": target_language,
            "model": f"{self.parent}/models/{self.model}",
        }
        if self.glossary_resource:
            request["glossary_config"] = {"glossary": self.glossary_resource}
            if self.contextual_glossary_enabled:
                request["glossary_config"]["contextual_translation_enabled"] = True
        try:
            response = self.client.translate_text(request=request, timeout=45, retry=None)
        except Exception as exc:
            raise TranslationError(f"Google Cloud translation failed ({type(exc).__name__})") from exc
        translations = (
            (getattr(response, "glossary_translations", None) if self.glossary_resource else None)
            or getattr(response, "translations", None)
            or ()
        )
        if len(translations) != 1:
            raise TranslationError("Google Cloud returned an unexpected translation count")
        translated = getattr(translations[0], "translated_text", None)
        if not isinstance(translated, str) or not translated.strip():
            raise TranslationError("Google Cloud returned an empty translation")
        detected = getattr(translations[0], "detected_language_code", None) or source_language
        return TranslationResult(
            translated_text=translated,
            source_language=detected,
            target_language=target_language,
            model=self.model,
        )

    def close(self) -> None:
        close = getattr(self.client, "close", None)
        if callable(close):
            close()
