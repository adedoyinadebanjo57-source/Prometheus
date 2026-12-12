# SPDX-License-Identifier: AGPL-3.0-only
"""Validated, immutable configuration contracts and safe YAML loading."""

from __future__ import annotations

import ipaddress
import re
from datetime import date
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_validator, model_serializer, model_validator

from prometheus.native.config import NativeToolsConfig


class FrozenModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)


def _canonical_host(value: str, *, wildcard: bool = False) -> str:
    host = value.strip().rstrip(".")
    if not host or any(char in host for char in "/@?#%[]\\"):
        raise ValueError("host must be a hostname or IP address without URL syntax")
    is_wildcard = wildcard and host.startswith("*.")
    if "*" in host and not is_wildcard:
        raise ValueError("only a leading '*.' hostname wildcard is supported")
    value_to_normalize = host[2:] if is_wildcard else host
    if not value_to_normalize:
        raise ValueError("wildcard must include a base hostname")
    try:
        import ipaddress

        address = ipaddress.ip_address(value_to_normalize)
    except ValueError:
        try:
            normalized = value_to_normalize.encode("idna").decode("ascii").lower()
            normalized.encode("ascii").decode("idna")
        except UnicodeError as exc:
            raise ValueError("hostname is not valid IDNA") from exc
        labels = normalized.split(".")
        if any(
            not label or len(label) > 63 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
            for label in labels
        ):
            raise ValueError("hostname contains an invalid DNS label") from None
        if len(normalized) > 253:
            raise ValueError("hostname is too long") from None
        if "." not in normalized:
            raise ValueError("hostname must be fully qualified") from None
        if labels[-1].isdigit():
            raise ValueError("numeric-ending hostnames are ambiguous; use a canonical IP address") from None
        result = normalized
    else:
        result = address.compressed.lower()
        if is_wildcard:
            raise ValueError("IP addresses cannot use wildcard scope patterns")
    return f"*.{result}" if is_wildcard else result


def _validate_path_pattern(value: str) -> str:
    pattern = value.strip()
    if not pattern.startswith("/") or "\\" in pattern or "?" in pattern or "#" in pattern:
        raise ValueError("path patterns must be absolute URL paths without query or fragment")
    if any(ord(char) < 32 or ord(char) == 127 for char in pattern):
        raise ValueError("path patterns cannot contain control characters")
    if "%" in pattern:
        raise ValueError("path patterns must use decoded characters, not percent encoding")
    for component in pattern.split("/"):
        if component in {".", ".."}:
            raise ValueError("path patterns cannot contain traversal segments")
    return pattern


class OllamaConfig(FrozenModel):
    base_url: str = "http://localhost:11434"
    timeout_seconds: float = Field(default=180.0, strict=True, gt=0, le=600)

    @field_validator("base_url")
    @classmethod
    def local_http_endpoint(cls, value: str) -> str:
        parsed = urlsplit(value)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("Ollama base_url must be an HTTP(S) origin without credentials or path")
        if parsed.scheme == "http":
            try:
                loopback = ipaddress.ip_address(parsed.hostname).is_loopback
            except ValueError:
                loopback = parsed.hostname.lower() == "localhost"
            if not loopback:
                raise ValueError("unencrypted Ollama endpoints are limited to loopback")
        try:
            if parsed.port is not None and not 1 <= parsed.port <= 65535:
                raise ValueError("Ollama base_url port must be between 1 and 65535")
        except ValueError as exc:
            raise ValueError("Ollama base_url has an invalid port") from exc
        return value.rstrip("/")


class ChatModels(FrozenModel):
    primary: str = Field(min_length=1)
    fallback: str = Field(min_length=1)
    comparison: str = Field(min_length=1)
    specialist: str | None = Field(default=None, min_length=1)


class EmbeddingModel(FrozenModel):
    provider: Literal["ollama"]
    model: str = Field(min_length=1)


class ModelConfig(FrozenModel):
    chat: ChatModels
    embeddings: EmbeddingModel

    @model_validator(mode="after")
    def require_distinct_model_roles(self) -> ModelConfig:
        chat_models = (self.chat.primary, self.chat.fallback, self.chat.comparison)
        if len(set(chat_models)) != len(chat_models):
            raise ValueError("primary, fallback, and comparison models must be distinct roles")
        all_chat = chat_models + ((self.chat.specialist,) if self.chat.specialist else ())
        if self.embeddings.model in all_chat:
            raise ValueError("the embedding model must remain independent from chat models")
        return self


class ModelLoadingConfig(FrozenModel):
    max_simultaneous_models: Literal[1] = 1
    retrieval_batch_size: int = Field(default=8, strict=True, ge=1, le=32)
    session_keep_alive_seconds: int = Field(default=30, strict=True, ge=1, le=60)


class AnalysisConfig(FrozenModel):
    temperature: float = Field(default=0.1, strict=True, ge=0, le=1)
    context_size: int = Field(default=8192, strict=True, ge=2048, le=32768)
    maximum_output_tokens: int = Field(default=1200, strict=True, ge=64, le=8192)
    chunk_max_tokens: int = Field(default=800, strict=True, ge=32, le=4096)
    chunk_overlap_tokens: int = Field(default=100, strict=True, ge=0, le=2048)
    chunk_max_bytes: int = Field(default=12000, strict=True, ge=64, le=1_000_000)
    maximum_source_bytes: int = Field(default=5_000_000, strict=True, ge=1, le=25_000_000)
    maximum_chunks_per_source: int = Field(default=1000, strict=True, ge=1, le=10000)
    validation_retries: int = Field(default=1, strict=True, ge=0, le=2)

    @model_validator(mode="after")
    def coherent_chunk_and_context_budgets(self) -> AnalysisConfig:
        if self.chunk_overlap_tokens >= self.chunk_max_tokens:
            raise ValueError("chunk overlap must be smaller than the chunk token limit")
        if self.maximum_output_tokens >= self.context_size:
            raise ValueError("maximum output tokens must be smaller than the context size")
        return self


class RedactionConfig(FrozenModel):
    pii_patterns: tuple[str, ...] = Field(default=(), max_length=25)

    @field_validator("pii_patterns")
    @classmethod
    def valid_pii_patterns(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        import re

        patterns = tuple(value.strip() for value in values)
        if any(not pattern or len(pattern) > 250 for pattern in patterns):
            raise ValueError("PII patterns must be non-empty and no longer than 250 characters")
        if len(set(patterns)) != len(patterns):
            raise ValueError("PII patterns must be unique")
        try:
            for pattern in patterns:
                re.compile(pattern)
        except re.error as exc:
            raise ValueError("PII patterns must be valid regular expressions") from exc
        return patterns


class SearXNGProviderConfig(FrozenModel):
    enabled: bool = False
    base_url: str | None = None
    max_results: int = Field(default=20, strict=True, ge=1, le=100)
    timeout_seconds: float = Field(default=15, strict=True, gt=0, le=60)
    retry_attempts: int = Field(default=2, strict=True, ge=1, le=2)

    @field_validator("base_url")
    @classmethod
    def validate_base_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        parsed = urlsplit(value)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("SearXNG base_url must be an HTTP(S) origin or path without credentials")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError("SearXNG base_url has an invalid port") from exc
        if port is not None and not 1 <= port <= 65535:
            raise ValueError("SearXNG port must be between 1 and 65535")
        if parsed.scheme == "http":
            host = parsed.hostname.lower()
            try:
                is_loopback = ipaddress.ip_address(host).is_loopback
            except ValueError:
                is_loopback = host == "localhost"
            if not is_loopback:
                raise ValueError("unencrypted SearXNG endpoints are limited to loopback")
        return value.rstrip("/")

    @model_validator(mode="after")
    def enabled_provider_has_endpoint(self) -> SearXNGProviderConfig:
        if self.enabled and not self.base_url:
            raise ValueError("enabled SearXNG provider requires a configured base_url")
        return self


class GitHubProviderConfig(FrozenModel):
    enabled: bool = True
    api_base_url: str = "https://api.github.com"
    token_env: str = "GITHUB_TOKEN"
    public_only: bool = True
    allow_selected_private_access: bool = False
    selected_repositories: tuple[str, ...] = Field(default=(), max_length=5)
    max_results: int = Field(default=20, strict=True, ge=1, le=100)
    timeout_seconds: float = Field(default=15, strict=True, gt=0, le=60)

    @field_validator("api_base_url")
    @classmethod
    def official_github_api_only(cls, value: str) -> str:
        parsed = urlsplit(value)
        if (
            parsed.scheme != "https"
            or parsed.hostname != "api.github.com"
            or parsed.path not in {"", "/"}
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("GitHub provider must use the official HTTPS api.github.com origin")
        if parsed.port not in {None, 443}:
            raise ValueError("GitHub provider must use the standard HTTPS port")
        return "https://api.github.com"

    @field_validator("token_env")
    @classmethod
    def valid_token_env_name(cls, value: str) -> str:
        if not re.fullmatch(r"[A-Z_][A-Z0-9_]*", value):
            raise ValueError("token_env must be an environment variable name")
        return value

    @field_validator("selected_repositories")
    @classmethod
    def selected_repo_identifiers(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        normalized = tuple(value.lower() for value in values)
        if any(not re.fullmatch(r"[a-z0-9_.-]+/[a-z0-9_.-]+", value) for value in normalized):
            raise ValueError("selected repositories must use owner/repository identifiers")
        if len(set(normalized)) != len(normalized):
            raise ValueError("selected repository identifiers must be unique")
        return normalized

    @model_validator(mode="after")
    def private_access_is_explicit_and_selected(self) -> GitHubProviderConfig:
        if self.allow_selected_private_access:
            if self.public_only:
                raise ValueError("private repository access cannot be enabled in public_only mode")
            if not self.selected_repositories:
                raise ValueError("private access requires an explicit selected_repositories allowlist")
        return self


class ProviderConfig(FrozenModel):
    search: SearXNGProviderConfig = SearXNGProviderConfig()
    github: GitHubProviderConfig = GitHubProviderConfig()


class CrawlConfig(FrozenModel):
    include_css: bool = False
    include_source_maps: bool = True
    beautify_javascript: bool = True
    cache_ttl_seconds: int = Field(default=3600, strict=True, ge=0, le=604800)
    maximum_queued_urls: int = Field(default=1000, strict=True, ge=1, le=10000)


class KnowledgeTranslationConfig(FrozenModel):
    enabled: bool = False
    project_id_env: str = Field(default="GOOGLE_CLOUD_PROJECT", min_length=1, max_length=100)
    location: str = Field(default="global", min_length=1, max_length=63)
    glossary_id_env: str = Field(default="GOOGLE_TRANSLATE_GLOSSARY_ID", min_length=1, max_length=100)
    model: Literal["general/nmt", "general/translation-llm"] = "general/nmt"
    contextual_glossary_enabled: bool = False
    target_language: Literal["en"] = "en"
    maximum_characters_per_run: int = Field(default=100_000, strict=True, ge=1, le=2_000_000)
    minimum_language_confidence: float = Field(default=0.80, strict=True, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def contextual_glossary_requires_tllm(self) -> KnowledgeTranslationConfig:
        if self.contextual_glossary_enabled and self.model != "general/translation-llm":
            raise ValueError("contextual glossary translation requires the Translation LLM model")
        return self


class KnowledgeConfig(FrozenModel):
    vector_store: Literal["qdrant_local"] = "qdrant_local"
    source_root: str = Field(default="knowledge/sources", min_length=1, max_length=500)
    vector_root: str = Field(default="knowledge/index/qdrant", min_length=1, max_length=500)
    maximum_source_bytes: int = Field(default=25_000_000, strict=True, ge=1024, le=250_000_000)
    chunk_max_chars: int = Field(default=3000, strict=True, ge=128, le=8000)
    chunk_overlap_chars: int = Field(default=300, strict=True, ge=0, le=2000)
    embedding_batch_size: int = Field(default=8, strict=True, ge=1, le=64)
    search_top_k: int = Field(default=5, strict=True, ge=1, le=20)
    minimum_similarity: float = Field(default=0.0, strict=True, ge=-1, le=1)
    context_max_chars: int = Field(default=6000, strict=True, ge=512, le=30000)
    translation: KnowledgeTranslationConfig = KnowledgeTranslationConfig()

    @model_validator(mode="after")
    def coherent_chunk_limits(self) -> KnowledgeConfig:
        if self.chunk_overlap_chars >= self.chunk_max_chars:
            raise ValueError("knowledge chunk overlap must be smaller than the chunk limit")
        if Path(self.source_root) == Path(self.vector_root):
            raise ValueError("knowledge source and vector roots must be different")
        return self


class CaidoConfig(FrozenModel):
    replay_enabled: bool = False
    maximum_har_bytes: int = Field(default=25_000_000, strict=True, ge=1024, le=250_000_000)
    maximum_har_entries: int = Field(default=10_000, strict=True, ge=1, le=100_000)


class VerificationIdentity(FrozenModel):
    """An operator-supplied test identity, resolved from environment variables."""

    label: str = Field(pattern=r"^[a-z][a-z0-9_-]{0,31}$")
    cookie_env: str | None = Field(default=None, pattern=r"^[A-Z][A-Z0-9_]{0,63}$")
    authorization_env: str | None = Field(default=None, pattern=r"^[A-Z][A-Z0-9_]{0,63}$")

    @model_validator(mode="after")
    def at_least_one_credential_source(self) -> VerificationIdentity:
        if self.cookie_env is None and self.authorization_env is None:
            raise ValueError("a verification identity needs a cookie or authorization env var")
        return self


class VerificationConfig(FrozenModel):
    """Opt-in native verification policy; every capability is off by default."""

    enabled_skills: tuple[str, ...] = ()
    identities: tuple[VerificationIdentity, ...] = ()
    callback_url: str | None = None
    callback_token_env: str = Field(default="PROMETHEUS_CALLBACK_TOKEN", pattern=r"^[A-Z][A-Z0-9_]{0,63}$")
    callback_poll_url: str | None = None
    owned_lab_only_for_dangerous: StrictBool = True
    allow_active_xss_poc: StrictBool = False
    allow_metacharacter_probes: StrictBool = False
    allow_state_change: StrictBool = False
    allow_destructive_checks: StrictBool = False
    max_requests_per_skill: int = Field(default=30, strict=True, ge=1, le=500)

    @field_validator("enabled_skills")
    @classmethod
    def validate_enabled_skills(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        normalized = tuple(value.strip() for value in values)
        if any(not re.fullmatch(r"[a-z][a-z0-9_-]{0,39}", value) for value in normalized):
            raise ValueError("enabled skills must be lowercase skill identifiers")
        if len(set(normalized)) != len(normalized):
            raise ValueError("enabled skills must be unique")
        return normalized

    @field_validator("identities")
    @classmethod
    def validate_identity_labels(cls, values: tuple[VerificationIdentity, ...]) -> tuple[VerificationIdentity, ...]:
        labels = [value.label for value in values]
        if len(set(labels)) != len(labels):
            raise ValueError("verification identity labels must be unique")
        return values

    @field_validator("callback_url", "callback_poll_url")
    @classmethod
    def validate_callback_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        parsed = urlsplit(value)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.fragment
        ):
            raise ValueError("callback URLs must be HTTPS without credentials or fragment")
        return value


class AppConfig(FrozenModel):
    """Validated application settings; model roles and provider origins are data."""

    ollama: OllamaConfig = OllamaConfig()
    models: ModelConfig
    model_loading: ModelLoadingConfig = ModelLoadingConfig()
    analysis: AnalysisConfig = AnalysisConfig()
    redaction: RedactionConfig = RedactionConfig()
    providers: ProviderConfig = ProviderConfig()
    crawling: CrawlConfig = CrawlConfig()
    knowledge: KnowledgeConfig = KnowledgeConfig()
    caido: CaidoConfig = CaidoConfig()
    native_tools: NativeToolsConfig = NativeToolsConfig()
    verification: VerificationConfig = VerificationConfig()


class ScopeConfig(FrozenModel):
    in_scope_hosts: tuple[str, ...] = Field(min_length=1)
    private_lab_hosts: tuple[str, ...] = ()
    permitted_schemes: tuple[Literal["http", "https"], ...] = ("https",)
    permitted_ports: tuple[Annotated[int, Field(strict=True, ge=1, le=65535)], ...] = ()
    path_allowlist: tuple[str, ...] = ()
    path_exclusions: tuple[str, ...] = ()
    excluded_hosts: tuple[str, ...] = ()
    excluded_paths: tuple[str, ...] = ()
    excluded_ip_ranges: tuple[str, ...] = ()
    excluded_asset_types: tuple[str, ...] = ()

    @field_validator("in_scope_hosts", "excluded_hosts", "private_lab_hosts")
    @classmethod
    def normalize_hosts(cls, values: tuple[str, ...], info) -> tuple[str, ...]:
        allow_wildcard = info.field_name in {"in_scope_hosts", "excluded_hosts"}
        normalized = tuple(_canonical_host(host, wildcard=allow_wildcard) for host in values)
        if len(set(normalized)) != len(normalized):
            raise ValueError("host entries must be unique after normalization")
        return normalized

    @field_validator("permitted_schemes")
    @classmethod
    def unique_schemes(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if not values or len(set(values)) != len(values):
            raise ValueError("permitted_schemes must contain unique HTTP(S) schemes")
        return values

    @field_validator("permitted_ports")
    @classmethod
    def valid_ports(cls, values: tuple[int, ...]) -> tuple[int, ...]:
        if any(port < 1 or port > 65535 for port in values):
            raise ValueError("permitted ports must be between 1 and 65535")
        if len(set(values)) != len(values):
            raise ValueError("permitted ports must be unique")
        return values

    @field_validator("path_allowlist", "path_exclusions", "excluded_paths")
    @classmethod
    def validate_path_patterns(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        normalized = tuple(_validate_path_pattern(value) for value in values)
        if len(set(normalized)) != len(normalized):
            raise ValueError("path patterns must be unique")
        return normalized

    @field_validator("excluded_ip_ranges")
    @classmethod
    def validate_ip_ranges(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        import ipaddress

        try:
            normalized = tuple(str(ipaddress.ip_network(value, strict=False)) for value in values)
        except ValueError as exc:
            raise ValueError("excluded IP ranges must use valid CIDR notation") from exc
        if len(set(normalized)) != len(normalized):
            raise ValueError("excluded IP ranges must be unique")
        return normalized

    @field_validator("excluded_asset_types")
    @classmethod
    def validate_asset_types(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        normalized = tuple(value.strip().lower() for value in values)
        if any(not re.fullmatch(r"[a-z0-9.+*-]+", value) for value in normalized):
            raise ValueError("excluded asset types must be simple non-empty labels")
        if len(set(normalized)) != len(normalized):
            raise ValueError("excluded asset types must be unique")
        return normalized

    @model_validator(mode="after")
    def private_lab_entries_are_explicit(self) -> ScopeConfig:
        if any(host.startswith("*.") or host not in self.in_scope_hosts for host in self.private_lab_hosts):
            raise ValueError("private_lab_hosts must be exact hosts explicitly listed in in_scope_hosts")
        return self


class ActivityConfig(FrozenModel):
    permitted_classes: tuple[Literal["passive_collection", "low_impact_validation", "active_validation"], ...] = (
        "passive_collection",
    )
    rules_of_engagement: str = Field(min_length=1)
    prohibited_categories: tuple[str, ...] = Field(min_length=1)

    @field_validator("permitted_classes")
    @classmethod
    def unique_activity_classes(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if not values or len(set(values)) != len(values):
            raise ValueError("at least one unique permitted activity class is required")
        return values

    @field_validator("prohibited_categories")
    @classmethod
    def unique_prohibitions(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        normalized = tuple(value.strip() for value in values)
        if any(not value for value in normalized) or len(set(normalized)) != len(normalized):
            raise ValueError("prohibited categories must be non-empty and unique")
        return normalized


class ExecutionPolicyLimits(FrozenModel):
    requests_per_host_per_second: float = Field(default=1, strict=True, gt=0, le=20)
    max_concurrency: int = Field(default=1, strict=True, ge=1, le=10)
    max_requests_per_run: int = Field(default=100, strict=True, ge=1, le=100_000)
    max_response_bytes: int = Field(default=2_000_000, strict=True, ge=1, le=25_000_000)
    max_crawl_depth: int = Field(default=2, strict=True, ge=0, le=30)


class ExecutionPolicyStopConditions(FrozenModel):
    out_of_scope_target: Literal[True] = True
    redirect_scope_escape: Literal[True] = True
    sensitive_data_exposure: Literal[True] = True
    repeated_server_errors: Literal[True] = True
    service_instability: Literal[True] = True
    rate_limit_signal: Literal[True] = True
    budget_exhaustion: Literal[True] = True
    operator_stop: Literal[True] = True


class VulnerabilityValidationPolicy(FrozenModel):
    idor_bola: StrictBool = False
    sqli_non_destructive: StrictBool = False
    xss_safe_poc: StrictBool = False
    ssrf_controlled_callback: StrictBool = False
    authentication_test_accounts: StrictBool = False


class ExecutionToolSwitches(FrozenModel):
    passive_recon: StrictBool = False
    low_impact_validation: StrictBool = False
    header_security_observation: StrictBool = False
    custom_payload_validation: StrictBool = False
    nmap: StrictBool = False
    nuclei: StrictBool = False
    directory_enumeration: StrictBool = False
    caido_mcp: StrictBool = False
    hexstrike_mcp: StrictBool = False
    playwright: StrictBool = False
    interactsh: StrictBool = False


class ExecutionPolicyConfig(FrozenModel):
    mode: Literal["autonomous_authorized_assessment"] = "autonomous_authorized_assessment"
    require_initial_scope_confirmation: Literal[True] = True
    individual_action_approval: StrictBool = False
    pause_on_policy_mismatch: Literal[True] = True
    tools: ExecutionToolSwitches = ExecutionToolSwitches()
    enabled_mcp_servers: tuple[str, ...] = ()
    mcp_tool_allowlist: tuple[str, ...] = ()
    native_tool_allowlist: tuple[str, ...] = ()
    vulnerability_validation: VulnerabilityValidationPolicy = VulnerabilityValidationPolicy()
    limits: ExecutionPolicyLimits = ExecutionPolicyLimits()
    stop_conditions: ExecutionPolicyStopConditions = ExecutionPolicyStopConditions()

    @field_validator("native_tool_allowlist")
    @classmethod
    def validate_native_tools(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        from prometheus.native.config import NATIVE_CAPABILITIES

        if len(values) != len(set(values)) or not set(values).issubset(NATIVE_CAPABILITIES):
            raise ValueError("Native allowlist must contain unique reviewed capability identifiers")
        return values

    @model_serializer(mode="wrap")
    def preserve_historical_serialization(self, handler):
        """Absent new permissions must not alter pre-existing frozen hashes."""
        result = handler(self)
        if not self.native_tool_allowlist:
            result.pop("native_tool_allowlist", None)
        if not self.tools.custom_payload_validation and isinstance(result.get("tools"), dict):
            result["tools"].pop("custom_payload_validation", None)
        return result

    @field_validator("mcp_tool_allowlist")
    @classmethod
    def validate_mcp_tool_allowlist(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        normalized = tuple(value.strip() for value in values)
        if any(not re.fullmatch(r"[a-z][a-z0-9_-]{0,62}/[A-Za-z][A-Za-z0-9_.-]{0,127}", value) for value in normalized):
            raise ValueError("MCP allowlist entries must use an exact server/tool identifier")
        if len(set(normalized)) != len(normalized):
            raise ValueError("MCP tool allowlist entries must be unique")
        return normalized

    @field_validator("enabled_mcp_servers")
    @classmethod
    def validate_enabled_mcp_servers(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        normalized = tuple(value.strip() for value in values)
        if any(not re.fullmatch(r"[a-z][a-z0-9_-]{0,62}", value) for value in normalized):
            raise ValueError("enabled MCP server IDs must be lowercase identifiers")
        if len(set(normalized)) != len(normalized):
            raise ValueError("enabled MCP server IDs must be unique")
        return normalized

    @property
    def policy_hash(self) -> str:
        import hashlib
        import json

        canonical = json.dumps(
            self.model_dump(mode="json"),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()


class LimitsConfig(FrozenModel):
    requests_per_second: float = Field(strict=True, gt=0, le=20)
    concurrency: int = Field(strict=True, ge=1, le=10)
    maximum_requests: int = Field(strict=True, ge=1, le=100_000)
    maximum_response_bytes: int = Field(strict=True, ge=1, le=25_000_000)
    maximum_crawl_depth: int = Field(strict=True, ge=0, le=30)
    request_timeout_seconds: float = Field(default=15, strict=True, gt=0, le=60)
    allowed_content_types: tuple[str, ...] = (
        "text/html",
        "application/xhtml+xml",
        "application/javascript",
        "text/javascript",
        "text/plain",
        "application/json",
        "text/css",
    )

    @field_validator("allowed_content_types")
    @classmethod
    def validate_content_types(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        normalized = tuple(value.strip().lower() for value in values)
        if not normalized or any("/" not in value for value in normalized):
            raise ValueError("allowed_content_types must contain MIME types")
        if any(not re.fullmatch(r"[a-z0-9.+-]+/(?:[a-z0-9.+-]+|\*)", value) for value in normalized):
            raise ValueError("allowed_content_types contains an invalid MIME type pattern")
        if len(set(normalized)) != len(normalized):
            raise ValueError("allowed_content_types must be unique")
        return normalized


class ProgramRuleSource(FrozenModel):
    """Operator-supplied copy of written rules; not proof of publisher identity."""

    source_url: str
    version: str = Field(min_length=1, max_length=100)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size_bytes: int = Field(ge=1, le=2_000_000)
    captured_at: str = Field(min_length=1, max_length=40)

    @field_validator("source_url")
    @classmethod
    def https_source_without_secrets(cls, value: str) -> str:
        parsed = urlsplit(value)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("rules source must be an HTTPS URL without credentials or query")
        return value


class ProgramConfig(FrozenModel):
    """Reviewed program rules that become immutable in a run scope snapshot."""

    program_id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")
    program_name: str = Field(min_length=1)
    program_url: str = Field(min_length=1)
    authorization_reference: str = Field(min_length=1)
    reviewed_at: date
    reviewed_by: str = Field(min_length=1)
    scope: ScopeConfig
    activity: ActivityConfig
    limits: LimitsConfig
    execution_policy: ExecutionPolicyConfig
    approved_test_resources: tuple[str, ...] = ()
    rules_source: ProgramRuleSource | None = Field(
        default=None,
        exclude_if=lambda value: value is None,
    )

    @field_validator("program_url")
    @classmethod
    def valid_program_url(cls, value: str) -> str:
        parsed = urlsplit(value)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or any(ord(char) < 32 or ord(char) == 127 for char in value)
        ):
            raise ValueError("program_url must be an absolute HTTP(S) URL without credentials")
        try:
            if parsed.port is not None and not 1 <= parsed.port <= 65535:
                raise ValueError("program_url port must be between 1 and 65535")
        except ValueError as exc:
            raise ValueError("program_url has an invalid port") from exc
        return value

    @field_validator("approved_test_resources")
    @classmethod
    def opaque_resource_labels_only(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        for value in values:
            if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,63}", value):
                raise ValueError("approved test resources must be opaque labels, never URLs or credentials")
        return values

    @model_validator(mode="after")
    def require_authorization_metadata(self) -> ProgramConfig:
        if self.rules_source is not None and self.authorization_reference != self.rules_source.source_url:
            raise ValueError("attached rules source must match the profile authorization reference")
        if not self.scope.in_scope_hosts:
            raise ValueError("at least one explicitly authorized in-scope host is required")
        policy_limits = self.execution_policy.limits
        if (
            policy_limits.requests_per_host_per_second > self.limits.requests_per_second
            or policy_limits.max_concurrency > self.limits.concurrency
            or policy_limits.max_requests_per_run > self.limits.maximum_requests
            or policy_limits.max_response_bytes > self.limits.maximum_response_bytes
            or policy_limits.max_crawl_depth > self.limits.maximum_crawl_depth
        ):
            raise ValueError("execution policy limits cannot exceed program limits")
        return self


class _UniqueKeyLoader(yaml.SafeLoader):
    pass


def _construct_unique_mapping(loader: _UniqueKeyLoader, node, deep: bool = False):
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"duplicate key {key!r}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeyLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping)


def load_yaml(path: str | Path) -> object:
    """Load YAML with safe types and reject duplicate mapping keys."""
    source = Path(path)
    with source.open("r", encoding="utf-8") as handle:
        return yaml.load(handle, Loader=_UniqueKeyLoader)


def default_config_path(name: str) -> Path:
    import os

    base = Path(os.environ["PROMETHEUS_HOME"]).expanduser() if os.environ.get("PROMETHEUS_HOME") else Path.cwd()
    local = base / "config" / name
    return local if local.is_file() else Path(__file__).resolve().parent / "defaults" / name


def load_app_config(path: str | Path | None = None) -> AppConfig:
    return AppConfig.model_validate(load_yaml(path if path is not None else default_config_path("app.yaml")))


def load_program_config(path: str | Path) -> ProgramConfig:
    return ProgramConfig.model_validate(load_yaml(path))
