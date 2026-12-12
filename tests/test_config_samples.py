# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from prometheus.config import CaidoConfig, KnowledgeTranslationConfig, load_app_config, load_program_config

ROOT = Path(__file__).resolve().parents[1]


def test_app_config_keeps_chat_and_embedding_roles_separate() -> None:
    config = yaml.safe_load((ROOT / "config" / "app.yaml").read_text(encoding="utf-8"))
    models = config["models"]

    assert models["chat"] == {
        "primary": "qwen3.5:4b",
        "fallback": "qwen2.5:3b-instruct",
        "comparison": "gemma3:4b",
    }
    assert models["embeddings"] == {
        "provider": "ollama",
        "model": "bge-m3:latest",
    }
    assert config["model_loading"]["max_simultaneous_models"] == 1


def test_sample_program_uses_reserved_example_domain_and_no_credentials() -> None:
    config = yaml.safe_load((ROOT / "config" / "programs" / "example-program.yaml").read_text(encoding="utf-8"))

    assert config["program_url"] == "https://example.test/security"
    assert all(host.endswith(".example.test") for host in config["scope"]["in_scope_hosts"])
    assert not any("token" in key.lower() or "password" in key.lower() for key in config)


def test_application_config_uses_independent_validated_model_roles() -> None:
    config = load_app_config(ROOT / "config" / "app.yaml")
    assert config.models.chat.primary == "qwen3.5:4b"
    assert config.models.chat.fallback == "qwen2.5:3b-instruct"
    assert config.models.chat.comparison == "gemma3:4b"
    assert config.models.embeddings.model == "bge-m3:latest"
    assert config.knowledge.translation.enabled is True
    assert KnowledgeTranslationConfig().enabled is False
    assert config.knowledge.translation.target_language == "en"
    assert config.caido.replay_enabled is True
    assert CaidoConfig().replay_enabled is False


def test_duplicate_yaml_keys_and_invalid_limits_fail_closed(tmp_path) -> None:
    duplicate_yaml = tmp_path / "duplicate.yaml"
    duplicate_yaml.write_text("value: first\nvalue: second\n", encoding="utf-8")
    with pytest.raises(yaml.YAMLError):
        load_program_config(duplicate_yaml)

    data = yaml.safe_load((ROOT / "config" / "programs" / "example-program.yaml").read_text())
    data["limits"]["maximum_requests"] = True
    with pytest.raises(ValidationError):
        from prometheus.config import ProgramConfig

        ProgramConfig.model_validate(data)


def test_contextual_glossary_requires_translation_llm() -> None:
    with pytest.raises(ValidationError, match="Translation LLM"):
        KnowledgeTranslationConfig(contextual_glossary_enabled=True)
