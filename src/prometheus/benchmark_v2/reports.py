# SPDX-License-Identifier: AGPL-3.0-only
"""Standalone, escaped HTML and JSON evaluation reports."""

from __future__ import annotations

import json
from html import escape
from pathlib import Path


def render_html(report: dict) -> str:
    """Treat model responses as text; never interpolate them into HTML attributes."""
    summary = {k: v for k, v in report.items() if k not in {"rows", "by_category", "models"}}

    def table(headers, rows):
        return (
            "<table><thead><tr>"
            + "".join("<th>" + escape(h) + "</th>" for h in headers)
            + "</tr></thead><tbody>"
            + "".join(
                "<tr>"
                + "".join(
                    "<td>"
                    + escape(
                        "n/a" if value is None else str(round(value, 4)) if isinstance(value, float) else str(value)
                    )
                    + "</td>"
                    for value in row
                )
                + "</tr>"
                for row in rows
            )
            + "</tbody></table>"
        )

    model_table = (
        table(
            [
                "Model",
                "Context / RAG",
                "Attempted",
                "Valid",
                "Accuracy (attempted)",
                "Macro F1",
                "Skills F1",
                "Mean latency ms",
            ],
            [
                [
                    m["model"],
                    str(m.get("mode", "integrated")) + " / " + str(m.get("rag", False)),
                    m["attempted"],
                    m["completed_valid"],
                    m["classification_accuracy_attempted"],
                    m["macro_f1"],
                    m["skills"]["f1"],
                    m["latency_ms"]["mean"],
                ]
                for m in report.get("models", [])
            ],
        )
        if report.get("models")
        else ""
    )
    category_table = table(
        ["Category", "Attempted", "Valid", "Accuracy", "Macro F1"],
        [
            [name, m["attempted"], m["completed_valid"], m["classification_accuracy_attempted"], m["macro_f1"]]
            for name, m in report.get("by_category", {}).items()
        ],
    )
    rows = "".join(
        "<details><summary>"
        + escape(str(r.get("case_id", "case")) + " — " + str(r.get("status", "unknown")))
        + "</summary><pre>"
        + escape(json.dumps(r, indent=2, ensure_ascii=False))
        + "</pre></details>"
        for r in report.get("rows", [])
    )
    categories = "".join(
        "<details><summary>"
        + escape(k)
        + "</summary><pre>"
        + escape(json.dumps({a: b for a, b in v.items() if a != "rows"}, indent=2))
        + "</pre></details>"
        for k, v in report.get("by_category", {}).items()
    )
    return (
        '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
        + "<title>Prometheus Benchmark V2</title><style>body{margin:0;background:#111018;color:#ece9f3;font:16px system-ui}"
        + "main{max-width:1100px;margin:auto;padding:2rem}h1{color:#c3a4ff}aside{border-left:4px solid #ffaf65;padding:1rem;background:#251d24}"
        + "details{margin:1rem 0;padding:1rem;background:#201d2c;border-radius:10px}summary{cursor:pointer;color:#dabdff}"
        + "pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:14px;line-height:1.5}"
        + "table{width:100%;border-collapse:collapse}td,th{padding:.7rem;text-align:left;border-bottom:1px solid #484056}</style><main>"
        + "<h1>Prometheus — Benchmark V2</h1><aside>Provisional author-defined labels. Independent review pending. "
        + "Functional or model scores are not proof of production vulnerability-detection effectiveness.</aside>"
        + "<h2>Model comparison</h2>"
        + model_table
        + "<h2>Summary, model identity and metrics</h2><pre>"
        + escape(json.dumps(summary, indent=2, ensure_ascii=False))
        + "</pre><h2>Category performance</h2>"
        + category_table
        + categories
        + "<h2>Case outcomes and failure analysis</h2>"
        + rows
        + "</main></html>"
    )


def write_reports(directory: Path, report: dict) -> None:
    """Preserve prior reports by allocating a distinct report directory."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=False)
    (directory / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (directory / "report.html").write_text(render_html(report), encoding="utf-8")
