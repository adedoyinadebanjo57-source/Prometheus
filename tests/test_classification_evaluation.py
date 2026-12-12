# SPDX-License-Identifier: AGPL-3.0-only
"""Frozen human labels measure mixed-PDF section routing without model calls."""

import json

import fitz
import pytest
from typer.testing import CliRunner

from prometheus.classification_evaluation import draft_fixture, evaluate_fixture
from prometheus.cli import app
from prometheus.knowledge_base.taxonomy import classify_section


def test_draft_and_evaluate_pdf_sections_fail_on_changed_source(tmp_path) -> None:
    pdf = tmp_path / "mixed.pdf"
    document = fitz.open()
    page = document.new_page()
    page.insert_text((72, 72), "DNS Zones", fontsize=18)
    page.insert_text((72, 94), "DNS zones contain records for a domain.", fontsize=10)
    second = document.new_page()
    second.insert_text((72, 72), "HTTP Headers", fontsize=18)
    second.insert_text((72, 94), "HTTP responses can carry security headers.", fontsize=10)
    document.save(pdf)
    document.close()
    fixture_path = tmp_path / "labels.json"
    draft = draft_fixture(pdf, fixture_path)
    assert draft["cases"][0]["sections"]
    sections = draft["cases"][0]["sections"]
    for section in sections:
        from prometheus.knowledge_base.extraction import extract_document

        segment = extract_document(pdf)[section["index"]]
        label = classify_section(segment.heading, segment.text)
        section["expected_domain"] = label.domain or "unclassified"
        section["expected_kind"] = label.content_kind
    fixture_path.write_text(json.dumps(draft), encoding="utf-8")
    result = evaluate_fixture(fixture_path)
    assert result["sections"] == len(sections)
    assert result["domain_accuracy"] == 1.0
    assert result["kind_accuracy"] == 1.0
    assert len(sections) > 1
    incomplete = json.loads(fixture_path.read_text(encoding="utf-8"))
    incomplete["cases"][0]["sections"].pop()
    fixture_path.write_text(json.dumps(incomplete), encoding="utf-8")
    with pytest.raises(ValueError, match="every extracted section"):
        evaluate_fixture(fixture_path)
    fixture_path.write_text(json.dumps(draft), encoding="utf-8")
    command = CliRunner().invoke(
        app,
        [
            "knowledge",
            "classification-evaluate",
            "--fixtures",
            str(fixture_path),
        ],
    )
    assert command.exit_code == 0, command.output
    assert '"domain_accuracy": 1.0' in command.output
    pdf.write_bytes(pdf.read_bytes() + b"changed")
    with pytest.raises(ValueError, match="hash changed"):
        evaluate_fixture(fixture_path)


def test_evaluator_rejects_incomplete_or_ambiguous_human_labels(tmp_path) -> None:
    fixture = tmp_path / "labels.json"
    fixture.write_text(json.dumps({"version": 1, "cases": [{"sections": [{}]}]}), encoding="utf-8")
    with pytest.raises(ValueError, match="source file"):
        evaluate_fixture(fixture)
