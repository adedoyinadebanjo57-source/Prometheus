# SPDX-License-Identifier: AGPL-3.0-only
"""Offline, frozen human-label evaluation for PDF section classification."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from prometheus.knowledge_base.extraction import extract_document
from prometheus.knowledge_base.models import DOMAIN_LABELS
from prometheus.knowledge_base.taxonomy import classify_section

_KINDS = {"cli_tool", "web_service", "concept", "procedure", "unclassified"}


def _source_hash(path: Path) -> str:
    if path.is_symlink() or not path.is_file() or path.suffix.casefold() != ".pdf":
        raise ValueError("evaluation source must be a local PDF file")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def draft_fixture(
    source: str | Path,
    output: str | Path,
    *,
    ocr: bool = False,
    ocr_language: str = "eng",
) -> dict[str, object]:
    """Create a section inventory for a human to label; never infer references."""
    path = Path(source)
    if path.is_symlink():
        raise ValueError("evaluation source must be a local PDF file")
    path = path.resolve()
    digest = _source_hash(path)
    segments = extract_document(path, ocr=ocr, ocr_language=ocr_language)
    if _source_hash(path) != digest:
        raise ValueError("evaluation source hash changed during extraction")
    if not segments:
        raise ValueError("evaluation source contains no extracted sections")
    draft = {
        "version": 1,
        "cases": [
            {
                "file": str(path),
                "sha256": digest,
                "ocr": ocr,
                "ocr_language": ocr_language,
                "sections": [
                    {
                        "index": index,
                        "page": segment.page_number,
                        "heading": segment.heading,
                        "expected_domain": None,
                        "expected_kind": None,
                    }
                    for index, segment in enumerate(segments)
                ],
            }
        ],
    }
    destination = Path(output)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("x", encoding="utf-8") as handle:
        json.dump(draft, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    return draft


def evaluate_fixture(fixtures: str | Path) -> dict[str, object]:
    """Compare exact source sections to human labels without model/network access."""
    fixture_path = Path(fixtures)
    data = json.loads(fixture_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("cases"), list):
        raise ValueError("classification fixture must contain version 1 and a cases list")
    if not data["cases"]:
        raise ValueError("classification fixture has no cases")
    total = domain_correct = kind_correct = 0
    mismatches: list[dict[str, object]] = []
    for case in data["cases"]:
        if not isinstance(case, dict) or not isinstance(case.get("sections"), list) or not case["sections"]:
            raise ValueError("classification case must list exact sections")
        if not isinstance(case.get("file"), str) or not case["file"].strip():
            raise ValueError("classification case needs a source file")
        if not isinstance(case.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", case["sha256"]):
            raise ValueError("classification case needs a source SHA-256 hash")
        if type(case.get("ocr", False)) is not bool:
            raise ValueError("classification OCR option must be true or false")
        path = Path(case["file"])
        if not path.is_absolute():
            path = fixture_path.parent / path
        if _source_hash(path) != case.get("sha256"):
            raise ValueError(f"evaluation source hash changed: {path.name}")
        segments = extract_document(
            path,
            ocr=bool(case.get("ocr", False)),
            ocr_language=str(case.get("ocr_language", "eng")),
        )
        if _source_hash(path) != case["sha256"]:
            raise ValueError(f"evaluation source hash changed: {path.name}")
        seen: set[int] = set()
        for expected in case["sections"]:
            if not isinstance(expected, dict) or type(expected.get("index")) is not int:
                raise ValueError("classification section needs an integer index")
            index = expected["index"]
            if index < 0 or index >= len(segments) or index in seen:
                raise ValueError("classification section index is missing or duplicated")
            seen.add(index)
            segment = segments[index]
            if segment.page_number != expected.get("page") or segment.heading != expected.get("heading"):
                raise ValueError("classification section heading/page changed; re-draft labels")
            expected_domain = expected.get("expected_domain")
            expected_kind = expected.get("expected_kind")
            if (
                not isinstance(expected_domain, str)
                or not isinstance(expected_kind, str)
                or expected_domain not in {*DOMAIN_LABELS, "unclassified"}
                or expected_kind not in _KINDS
            ):
                raise ValueError("human domain and kind labels are required for every section")
            actual = classify_section(segment.heading, segment.text)
            actual_domain = actual.domain or "unclassified"
            domain_correct += actual_domain == expected_domain
            kind_correct += actual.content_kind == expected_kind
            total += 1
            if actual_domain != expected_domain or actual.content_kind != expected_kind:
                mismatches.append(
                    {
                        "file": path.name,
                        "index": index,
                        "page": segment.page_number,
                        "expected_domain": expected_domain,
                        "actual_domain": actual_domain,
                        "expected_kind": expected_kind,
                        "actual_kind": actual.content_kind,
                    }
                )
        if len(seen) != len(segments):
            raise ValueError("human labels are required for every extracted section")
    if not total:
        raise ValueError("classification fixture contains no labeled sections")
    return {
        "sections": total,
        "domain_accuracy": domain_correct / total,
        "kind_accuracy": kind_correct / total,
        "mismatches": mismatches,
    }
