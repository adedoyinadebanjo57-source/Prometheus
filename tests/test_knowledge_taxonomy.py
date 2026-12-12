# SPDX-License-Identifier: AGPL-3.0-only
"""Bulk RAG intake must classify conservatively and avoid implicit imports."""

import json

from typer.testing import CliRunner

from prometheus.cli import app
from prometheus.knowledge_base.taxonomy import classify_file, classify_text


def test_heading_classification_keeps_uncertain_material_for_review() -> None:
    linux = classify_text("Linux reconnaissance", "Information Gathering", "DNS enumeration")
    api = classify_text("GraphQL API security", "Broken Object Level Authorization", "API testing")
    uncertain = classify_text("Course notes", "Introduction", "General notes")
    assert linux.domain == "networking_infrastructure"
    assert api.domain == "api_security"
    assert uncertain.domain is None


def test_mixed_pdf_preview_counts_passages_in_multiple_domains(tmp_path) -> None:
    import fitz

    source = tmp_path / "course.pdf"
    document = fitz.open()
    page = document.new_page()
    for y, title in ((72, "Nmap"), (165, "Cloud Security"), (258, "SQL Injection")):
        page.insert_text((72, y), title, fontsize=18)
        page.insert_text((72, y + 22), f"Introductory material about {title}.", fontsize=10)
    document.save(source)
    document.close()

    preview = classify_file(source)
    assert dict(preview.section_counts) == {
        "networking_infrastructure": 1,
        "cloud_security": 1,
        "web_application_security": 1,
    }
    assert preview.unclassified_sections == 0


def test_folder_preview_then_explicit_local_import(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    folder = tmp_path / "research"
    folder.mkdir()
    (folder / "GraphQL API security.md").write_text(
        "# GraphQL API security\nBroken Object Level Authorization in API testing.\n",
        encoding="utf-8",
    )
    (folder / "Course notes.txt").write_text("General notes.\n", encoding="utf-8")
    runner = CliRunner()
    preview = runner.invoke(app, ["knowledge", "ingest-dir", "--directory", str(folder)])
    assert preview.exit_code == 0, preview.output
    assert "Preview only" in preview.output
    assert not (tmp_path / "knowledge").exists()
    denied = runner.invoke(app, ["knowledge", "ingest-dir", "--directory", str(folder), "--apply"])
    assert denied.exit_code == 2
    imported = runner.invoke(
        app,
        [
            "knowledge",
            "ingest-dir",
            "--directory",
            str(folder),
            "--apply",
            "--confirm-use",
            "--no-index",
            "--database",
            str(tmp_path / "state" / "test.sqlite3"),
        ],
    )
    assert imported.exit_code == 0, imported.output
    assert "1 imported; 1 need category review" in imported.output
    reports = sorted((tmp_path / "state" / "knowledge-batches").glob("*.json"))
    entries = json.loads(reports[-1].read_text(encoding="utf-8"))
    assert {item["status"] for item in entries} == {"imported", "review"}
    assert list((tmp_path / "knowledge" / "sources" / "api_security").glob("*.md"))
