# SPDX-License-Identifier: AGPL-3.0-only
"""Source-linked taxonomy hints and conservative, offline document classification.

Search engines are discovery aids, not authorities on taxonomy or source rights.
Only titles, headings, and a bounded excerpt are inspected here; no network call is
made and classification never changes assessment scope or tool permissions.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from prometheus.knowledge_base.extraction import KnowledgeSegment, extract_document
from prometheus.knowledge_base.models import DOMAIN_SUBTOPICS, KnowledgeDomain


@dataclass(frozen=True, slots=True)
class TaxonomySource:
    name: str
    url: str
    domain: KnowledgeDomain


SOURCES = (
    TaxonomySource(
        "OWASP WSTG 4.2", "https://owasp.org/www-project-web-security-testing-guide/v42/", "web_application_security"
    ),
    TaxonomySource("OWASP ASVS 5.0", "https://asvs.owasp.org/", "web_application_security"),
    TaxonomySource(
        "OWASP Top 10 2025", "https://top10.owasp.org/2025/0x00_2025-Introduction/", "web_application_security"
    ),
    TaxonomySource(
        "OWASP API Security Top 10 2023", "https://owasp.org/API-Security/editions/2023/en/0x11-t10/", "api_security"
    ),
    TaxonomySource("MITRE CWE downloads", "https://cwe.mitre.org/data/downloads", "modern_vulnerability_research"),
    TaxonomySource("MITRE CAPEC downloads", "https://capec.mitre.org/data/downloads", "modern_vulnerability_research"),
    TaxonomySource(
        "MITRE ATT&CK data",
        "https://attack.mitre.org/resources/attack-data-and-tools/",
        "active_directory_enterprise_security",
    ),
    TaxonomySource("MITRE ATLAS", "https://atlas.mitre.org/", "ai_llm_security"),
    TaxonomySource("NIST SP 800-115", "https://csrc.nist.gov/pubs/sp/800/115/final", "modern_vulnerability_research"),
    TaxonomySource("NIST CSF 2.0", "https://www.nist.gov/cyberframework", "modern_vulnerability_research"),
    TaxonomySource("OWASP LLM Top 10", "https://genai.owasp.org/llm-top-10/", "ai_llm_security"),
)


# Extra headings and synonyms complement the established seven-domain taxonomy.
# The terms are category hints, not copied source content or vulnerability claims.
DOMAIN_HINTS: dict[KnowledgeDomain, tuple[str, ...]] = {
    "networking_infrastructure": (
        "reconnaissance",
        "information gathering",
        "subdomain enumeration",
        "port scanning",
        "network discovery",
        "network infrastructure",
        "linux administration",
        "linux security",
        "linux",
        "dns enumeration",
        "host discovery",
        "operating systems",
        "nmap",
        "netcraft",
        "dns zones",
        "dns zone transfer",
    ),
    "web_application_security": (
        "web application",
        "web security testing",
        "owasp wstg",
        "cross site scripting",
        "sql injection",
        "web vulnerability",
        "session management",
        "browser security",
        "owasp asvs",
    ),
    "api_security": (
        "api security",
        "rest api",
        "graphql api",
        "api testing",
        "api top 10",
        "broken object level authorization",
        "bola",
        "mass assignment",
    ),
    "active_directory_enterprise_security": (
        "active directory",
        "enterprise security",
        "windows domain",
        "kerberos attack",
        "domain controller",
        "mitre att&ck",
        "lateral movement",
    ),
    "cloud_security": (
        "cloud security",
        "amazon web services",
        "microsoft azure",
        "google cloud",
        "kubernetes security",
        "container security",
        "cloud iam",
        "aws",
        "azure",
        "gcp",
    ),
    "ai_llm_security": (
        "llm security",
        "ai security",
        "prompt injection",
        "model security",
        "rag poisoning",
        "agent security",
        "owasp llm",
        "mitre atlas",
    ),
    "modern_vulnerability_research": (
        "cwe",
        "capec",
        "cve",
        "nvd",
        "vulnerability research",
        "security advisory",
        "exploitability",
        "nist sp 800-115",
        "nist csf",
        "red teaming",
        "penetration testing",
    ),
}


@dataclass(frozen=True, slots=True)
class Classification:
    domain: KnowledgeDomain | None
    subtopics: tuple[str, ...]
    score: int
    reason: str
    section_counts: tuple[tuple[str, int], ...] = ()
    unclassified_sections: int = 0
    sections: tuple[SectionPreview, ...] = ()


@dataclass(frozen=True, slots=True)
class SectionPreview:
    page: int | None
    heading: str | None
    domain: KnowledgeDomain | None
    subtopics: tuple[str, ...]
    content_kind: str
    reason: str


@dataclass(frozen=True, slots=True)
class SectionClassification:
    domain: KnowledgeDomain | None
    subtopics: tuple[str, ...]
    content_kind: str
    reason: str


def classify_section(heading: str | None, text: str) -> SectionClassification:
    """Classify one passage; uncertainty stays explicit for downstream review."""
    label = heading or ""
    result = classify_text(label, label, text)
    if _occurs("nmap", label.casefold()) or (re.search(r"(?m)^\s*(?:\$|#|>)\s*nmap\b", text, re.IGNORECASE)):
        kind = "cli_tool"
    elif _occurs("netcraft", label.casefold()):
        kind = "web_service"
    elif _occurs("dns zones", label.casefold()) or _occurs("dns zone", label.casefold()):
        kind = "concept"
    elif re.search(r"(?m)^\s*(?:\$|>)\s*[a-z][a-z0-9_-]+\b", text, re.IGNORECASE):
        kind = "cli_tool"
    elif "website" in label.casefold() or "web portal" in label.casefold():
        kind = "web_service"
    elif "procedure" in label.casefold() or "steps" in label.casefold():
        kind = "procedure"
    elif label:
        kind = "concept"
    else:
        kind = "unclassified"
    return SectionClassification(result.domain, result.subtopics, kind, result.reason)


def _occurs(phrase: str, text: str) -> bool:
    return re.search(r"(?<!\w)" + re.escape(phrase.casefold()) + r"(?!\w)", text) is not None


def classify_text(title: str, headings: str, excerpt: str) -> Classification:
    """Select a domain only when bounded evidence clearly favors one category."""
    title_text = title.casefold().replace("_", "-")
    heading_text = headings[:8_000].casefold()
    body_text = excerpt[:12_000].casefold()
    scores: dict[KnowledgeDomain, int] = {}
    matched_subtopics: dict[KnowledgeDomain, tuple[str, ...]] = {}
    for domain, hints in DOMAIN_HINTS.items():
        score = sum(
            5 * _occurs(term, title_text) + 3 * _occurs(term, heading_text) + _occurs(term, body_text) for term in hints
        )
        subtopics = tuple(
            subtopic
            for subtopic in DOMAIN_SUBTOPICS[domain]
            if _occurs(subtopic, title_text) or _occurs(subtopic, heading_text)
        )
        score += 2 * len(subtopics)
        scores[domain] = score
        matched_subtopics[domain] = subtopics[:10]
    ranked = sorted(scores.items(), key=lambda item: item[1], reverse=True)
    winner, top = ranked[0]
    second = ranked[1][1]
    if top < 3 or top - second < 2:
        return Classification(None, (), top, "no clear domain; review or provide --domain")
    return Classification(winner, matched_subtopics[winner], top, "title/heading terms")


def classify_file(
    path: Path,
    *,
    ocr: bool = False,
    ocr_language: str = "eng",
    segments: tuple[KnowledgeSegment, ...] | None = None,
) -> Classification:
    """Estimate a source's primary domain, retaining mixed PDF section counts."""
    title = path.stem
    if path.suffix.casefold() == ".pdf":
        try:
            sections = segments if segments is not None else extract_document(path, ocr=ocr, ocr_language=ocr_language)
        except Exception as exc:
            raise ValueError("PDF sections could not be read; check PyMuPDF and optional OCR") from exc
        labels = [classify_section(section.heading, section.text) for section in sections]
        previews = tuple(
            SectionPreview(
                section.page_number, section.heading, label.domain, label.subtopics, label.content_kind, label.reason
            )
            for section, label in zip(sections, labels, strict=True)
        )
        counts = Counter(label.domain for label in labels if label.domain)
        unknown = sum(label.domain is None for label in labels)
        if not counts:
            return Classification(None, (), 0, "no clearly classified PDF sections", (), unknown, previews)
        primary, count = counts.most_common(1)[0]
        return Classification(
            primary,
            (),
            count,
            "primary PDF domain; passages retain separate labels",
            tuple(sorted(counts.items())),
            unknown,
            previews,
        )
    else:
        try:
            with path.open("r", encoding="utf-8-sig") as handle:
                excerpt = handle.read(24_000)
        except (OSError, UnicodeError) as exc:
            raise ValueError("opening text could not be read as UTF-8") from exc
    headings = "\n".join(
        line[:200]
        for line in excerpt.splitlines()[:120]
        if line.lstrip().startswith("#")
        or (3 <= len(line) < 100 and len(line.split()) <= 12 and not line.rstrip().endswith((".", ";", ":")))
    )
    return classify_text(title, headings, excerpt)
