# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

from types import SimpleNamespace

import pytest

from prometheus.translation import (
    GoogleCloudTranslationProvider,
    TranslationConfigurationError,
    TranslationError,
)


class FakeGoogleClient:
    def __init__(self):
        self.detection_requests = []
        self.translation_requests = []

    def detect_language(self, *, request, timeout, retry):
        self.detection_requests.append((request, timeout, retry))
        return SimpleNamespace(
            languages=[
                SimpleNamespace(language_code="es", confidence=0.97),
                SimpleNamespace(language_code="pt", confidence=0.03),
            ]
        )

    def translate_text(self, *, request, timeout, retry):
        self.translation_requests.append((request, timeout, retry))
        return SimpleNamespace(
            translations=[
                SimpleNamespace(translated_text="The access control check is missing.", detected_language_code="es")
            ]
        )


def test_google_cloud_translation_advanced_uses_v3_parent_and_glossary() -> None:
    client = FakeGoogleClient()
    provider = GoogleCloudTranslationProvider(
        project_id="cyber-research-123456",
        location="global",
        glossary_id="security-en",
        client=client,
    )
    try:
        detection = provider.detect_language("La comprobación de acceso está ausente.")
        translation = provider.translate_text(
            "La comprobación de acceso está ausente.",
            source_language="es",
            target_language="en",
        )

        assert detection.language_code == "es"
        assert detection.confidence == 0.97
        assert translation.translated_text == "The access control check is missing."
        assert translation.model == "general/nmt"
        assert client.detection_requests[0][0]["parent"] == "projects/cyber-research-123456/locations/global"
        request = client.translation_requests[0][0]
        assert request["source_language_code"] == "es"
        assert request["target_language_code"] == "en"
        assert request["model"] == ("projects/cyber-research-123456/locations/global/models/general/nmt")
        assert request["glossary_config"]["glossary"] == (
            "projects/cyber-research-123456/locations/global/glossaries/security-en"
        )
        assert client.translation_requests[0][2] is None
    finally:
        provider.close()


def test_google_translation_rejects_invalid_configuration_and_same_language() -> None:
    client = FakeGoogleClient()
    with pytest.raises(TranslationConfigurationError, match="project ID"):
        GoogleCloudTranslationProvider(project_id="bad", client=client)

    provider = GoogleCloudTranslationProvider(project_id="cyber-research-123456", client=client)
    with pytest.raises(TranslationError, match="identical"):
        provider.translate_text("hello", source_language="en", target_language="en")


def test_translation_llm_can_use_contextual_security_glossary() -> None:
    client = FakeGoogleClient()
    provider = GoogleCloudTranslationProvider(
        project_id="cyber-research-123456",
        location="us-central1",
        glossary_id="security-en",
        model="general/translation-llm",
        contextual_glossary_enabled=True,
        client=client,
    )
    result = provider.translate_text("Spanish source text.", source_language="es", target_language="en")
    request = client.translation_requests[0][0]
    assert result.model == "general/translation-llm"
    assert request["model"].endswith("/models/general/translation-llm")
    assert request["glossary_config"]["contextual_translation_enabled"] is True

    with pytest.raises(TranslationConfigurationError, match="requires the Translation LLM"):
        GoogleCloudTranslationProvider(
            project_id="cyber-research-123456",
            glossary_id="security-en",
            contextual_glossary_enabled=True,
            client=FakeGoogleClient(),
        )


def test_google_translation_errors_do_not_echo_source_text() -> None:
    class FailingClient(FakeGoogleClient):
        def translate_text(self, *, request, timeout, retry):
            raise RuntimeError("secret source phrase was included by remote error")

    provider = GoogleCloudTranslationProvider(project_id="cyber-research-123456", client=FailingClient())
    with pytest.raises(TranslationError) as error:
        provider.translate_text("secret source phrase", source_language="es", target_language="en")
    assert "secret source phrase" not in str(error.value)
