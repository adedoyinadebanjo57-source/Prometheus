# SPDX-License-Identifier: AGPL-3.0-only
"""Contracts and taxonomy for the local cybersecurity knowledge library."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

KnowledgeDomain = Literal[
    "networking_infrastructure",
    "web_application_security",
    "api_security",
    "active_directory_enterprise_security",
    "cloud_security",
    "ai_llm_security",
    "modern_vulnerability_research",
]

DOMAIN_LABELS: dict[str, str] = {
    "networking_infrastructure": "Networking and infrastructure",
    "web_application_security": "Web application security",
    "api_security": "API security",
    "active_directory_enterprise_security": "Active Directory and enterprise security",
    "cloud_security": "Cloud security",
    "ai_llm_security": "AI and LLM security",
    "modern_vulnerability_research": "Modern vulnerability research",
}

DOMAIN_SUBTOPICS: dict[str, tuple[str, ...]] = {
    "networking_infrastructure": (
        "TCP/IP",
        "OSI model",
        "DNS",
        "HTTP/HTTPS",
        "TLS/SSL",
        "routing and switching",
        "firewalls",
        "VPNs",
        "Linux",
        "Windows internals",
        "Active Directory",
        "Kerberos",
        "LDAP",
        "SMB",
        "reconnaissance",
        "Nmap",
        "Netcraft",
        "DNS zones",
    ),
    "web_application_security": (
        "SQL injection",
        "XSS",
        "CSRF",
        "SSRF",
        "IDOR/BOLA",
        "authentication bypass",
        "authorization flaws",
        "session fixation",
        "JWT",
        "OAuth",
        "SSTI",
        "LFI/RFI",
        "XXE",
        "HTTP request smuggling",
        "web cache poisoning",
        "race conditions",
        "business logic",
        "GraphQL",
        "WebSocket",
        "file upload",
        "deserialization",
    ),
    "api_security": (
        "REST",
        "GraphQL",
        "API authentication",
        "API authorization",
        "BOLA",
        "Broken Object Level Authorization",
        "mass assignment",
        "rate limiting",
        "parameter pollution",
        "inventory management",
        "JWT",
        "OAuth",
    ),
    "active_directory_enterprise_security": (
        "domain enumeration",
        "Kerberoasting",
        "AS-REP Roasting",
        "Pass-the-Hash",
        "Pass-the-Ticket",
        "BloodHound",
        "ACL abuse",
        "delegation attacks",
        "privilege escalation",
        "Windows authentication",
    ),
    "cloud_security": (
        "AWS",
        "Azure",
        "GCP",
        "IAM",
        "cloud storage",
        "metadata service security",
        "containers",
        "Kubernetes",
        "serverless",
    ),
    "ai_llm_security": (
        "prompt injection",
        "indirect prompt injection",
        "insecure output handling",
        "RAG poisoning",
        "vector database security",
        "training data poisoning",
        "model denial of service",
        "sensitive information disclosure",
        "excessive agency",
        "MCP security",
        "AI agent security",
        "tool abuse",
    ),
    "modern_vulnerability_research": (
        "CVE",
        "NVD",
        "CISA KEV",
        "GitHub Security Advisories",
        "OWASP",
        "PortSwigger Web Security Academy",
        "security research publications",
        "responsible disclosure",
        "bug bounty writeups",
        "red teaming",
        "penetration testing",
    ),
}

SUPPORTED_EXTENSIONS = frozenset(
    {
        ".pdf",
        ".md",
        ".markdown",
        ".txt",
        ".html",
        ".htm",
        ".srt",
        ".vtt",
        ".py",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".java",
        ".go",
        ".rs",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".cs",
        ".rb",
        ".php",
        ".sh",
        ".ps1",
        ".sql",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".xml",
        ".css",
        ".graphql",
        ".proto",
    }
)


class KnowledgeModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)


class KnowledgeSourceRecord(KnowledgeModel):
    source_id: str
    source_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    source_name: str = Field(min_length=1, max_length=255)
    stored_path: str = Field(min_length=1, max_length=4096)
    extension: str = Field(min_length=2, max_length=12)
    domain: KnowledgeDomain
    subtopics: tuple[str, ...] = Field(default=(), max_length=30)
    attribution: str = Field(min_length=1, max_length=500)
    license_note: str = Field(min_length=1, max_length=1000)
    source_url: str | None = Field(default=None, max_length=2000)
    language: str | None = Field(default=None, max_length=35)
    ocr_language: str | None = Field(default=None, max_length=64)
    ingested_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    extraction_version: str = "knowledge-extraction-v1"

    @field_validator("ingested_at")
    @classmethod
    def timestamp_is_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("knowledge source timestamp must include a timezone")
        return value

    @field_validator("subtopics")
    @classmethod
    def subtopics_are_unique(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        if any(not value.strip() for value in values) or len({value.casefold() for value in values}) != len(values):
            raise ValueError("knowledge subtopics must be non-empty and unique")
        return values


class KnowledgeChunkRecord(KnowledgeModel):
    chunk_id: str
    source_id: str
    text: str = Field(min_length=1)
    original_excerpt: str | None = Field(default=None, max_length=8000)
    content_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    domain: KnowledgeDomain
    subtopics: tuple[str, ...] = ()
    content_kind: Literal["cli_tool", "web_service", "concept", "procedure", "unclassified"] = "unclassified"
    classification_status: Literal["section", "source_fallback", "operator_reviewed"] = "source_fallback"
    source_name: str
    source_path: str
    attribution: str
    license_note: str
    source_url: str | None = None
    language: str | None = None
    original_chunk_id: str | None = None
    translation_status: Literal["not_translated", "machine_unreviewed", "human_approved"] = "not_translated"
    translation_provider: str | None = None
    translation_model: str | None = None
    translation_target_language: str | None = None
    translation_glossary_resource: str | None = None
    heading: str | None = None
    page_number: int | None = Field(default=None, ge=1)
    time_start_ms: int | None = Field(default=None, ge=0)
    time_end_ms: int | None = Field(default=None, ge=0)
    start_offset: int = Field(ge=0)
    end_offset: int = Field(ge=0)
    offset_basis: Literal[
        "source_text_characters",
        "page_text_characters",
        "extracted_text_characters",
        "subtitle_file_characters",
    ]


class KnowledgeCitation(KnowledgeModel):
    chunk_id: str
    source_id: str
    source_name: str
    source_path: str
    source_hash: str
    domain: KnowledgeDomain
    subtopics: tuple[str, ...] = ()
    content_kind: Literal["cli_tool", "web_service", "concept", "procedure", "unclassified"] = "unclassified"
    classification_status: Literal["section", "source_fallback", "operator_reviewed"] = "source_fallback"
    attribution: str
    license_note: str
    source_url: str | None = None
    language: str | None = None
    heading: str | None = None
    page_number: int | None = Field(default=None, ge=1)
    time_start_ms: int | None = Field(default=None, ge=0)
    time_end_ms: int | None = Field(default=None, ge=0)
    start_offset: int = Field(ge=0)
    end_offset: int = Field(ge=0)
    offset_basis: Literal[
        "source_text_characters",
        "page_text_characters",
        "extracted_text_characters",
        "subtitle_file_characters",
    ]
    excerpt: str = Field(min_length=1, max_length=6000)
    original_excerpt: str | None = Field(default=None, max_length=8000)
    original_chunk_id: str | None = None
    translation_status: Literal["not_translated", "machine_unreviewed", "human_approved"] = "not_translated"
    translation_provider: str | None = None
    translation_model: str | None = None
    translation_target_language: str | None = None
    translation_glossary_resource: str | None = None
    score: float = Field(ge=-1, le=1)


class TranslationReviewRecord(KnowledgeModel):
    review_id: str
    source_id: str
    source_chunk_id: str
    source_content_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    translation_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    target_language: str = Field(min_length=2, max_length=35)
    decision: Literal["approved", "rejected"]
    reviewer: str = Field(min_length=1, max_length=120)
    reviewer_qualification: str = Field(min_length=1, max_length=500)
    rationale: str = Field(min_length=1, max_length=2000)
    license_confirmed: bool
    privacy_confirmed: bool
    reviewed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @field_validator("reviewed_at")
    @classmethod
    def review_time_is_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("translation review timestamp must include a timezone")
        return value


class TranslationReviewPreview(KnowledgeModel):
    source_id: str
    source_chunk_id: str
    source_name: str
    source_content_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    translation_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    source_language: str
    target_language: str
    source_text: str = Field(min_length=1, max_length=8000)
    translation_text: str = Field(min_length=1, max_length=8000)
    attribution: str
    license_note: str
    heading: str | None = None
    page_number: int | None = Field(default=None, ge=1)
    time_start_ms: int | None = Field(default=None, ge=0)
    time_end_ms: int | None = Field(default=None, ge=0)
    start_offset: int = Field(ge=0)
    end_offset: int = Field(ge=0)
    offset_basis: Literal[
        "source_text_characters",
        "page_text_characters",
        "extracted_text_characters",
        "subtitle_file_characters",
    ]


class KnowledgeIndexRecord(KnowledgeModel):
    index_id: str
    index_version: str
    manifest_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    embedding_model: str = Field(min_length=1)
    vector_store: Literal["qdrant_local"] = "qdrant_local"
    collection_name: str = Field(min_length=1, max_length=64)
    dimensions: int = Field(gt=0)
    chunk_count: int = Field(gt=0)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
