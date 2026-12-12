# SPDX-License-Identifier: AGPL-3.0-only
"""Operator-facing advisory skill review; no new testing or execution commands."""

from __future__ import annotations

import json
from pathlib import Path

import typer

from prometheus.config import load_app_config
from prometheus.database import Database
from prometheus.engagement_ops.cli import select_run
from prometheus.engagement_ops.state import EngagementStore
from prometheus.platform_runtime import application_root
from prometheus.skill_ops.review import explain_recommendations, review_engagement


def register_skill_review_commands(assessment_app: typer.Typer, console) -> None:
    """Reuse assessment selection and storage while keeping review non-executable."""

    @assessment_app.command("skill-review")
    def skill_review(
        database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database", exists=True, dir_okay=False),
        run_id: str | None = typer.Option(None, "--run"),
        skills_directory: Path | None = typer.Option(None, "--skills-directory", exists=True, file_okay=False),
        include_manual: bool = typer.Option(
            False, "--include-manual", help="Explicitly include manual-only analysis guidance; no tool runs."
        ),
        maximum: int = typer.Option(8, "--maximum", min=1, max=20),
        save: bool = typer.Option(False, "--save", help="Save advisory recommendations in an active assessment."),
        with_model: bool = typer.Option(
            False, "--with-model", help="Ask the configured local model for a non-executable explanation."
        ),
        with_knowledge: bool = typer.Option(
            False,
            "--with-knowledge",
            help="Retrieve cited local knowledge before --with-model; requires an existing index.",
        ),
        refresh_inventory: bool = typer.Option(
            False,
            "--refresh-inventory",
            help="With --save, normalize already captured records using the existing engagement store; no target requests.",
        ),
        json_output: bool = typer.Option(False, "--json"),
    ):
        """Review recorded endpoint evidence; never discover, test or verify a vulnerability."""
        try:
            if with_knowledge and not with_model:
                raise ValueError("--with-knowledge requires --with-model")
            if refresh_inventory and not save:
                raise ValueError("--refresh-inventory requires --save")
            config = load_app_config()
            directory = skills_directory or application_root() / "skills"
            with Database(database_path) as database:
                selected, snapshot = select_run(database, run_id)
                if refresh_inventory:
                    database.require_active_assessment(selected, snapshot)
                    EngagementStore(database, snapshot).refresh(selected)
                rows = review_engagement(
                    database,
                    snapshot,
                    selected,
                    skills_directory=directory,
                    include_manual=include_manual,
                    maximum=maximum,
                    save=save,
                )
                result = {
                    "run_id": selected,
                    "scope_hash": snapshot.scope_hash,
                    "execution_authorized": False,
                    "recommendations": [r.model_dump(mode="json") for r in rows],
                    "model_review": None,
                    "saved": save,
                    "limitations": [
                        "Advisory analysis only; no tools executed and no findings verified.",
                        "Capability references do not establish availability or authorization.",
                        "Editorial review is by the implementation author, not independent adjudication.",
                    ],
                }
                if with_model:
                    from prometheus.ollama import OllamaClient

                    with OllamaClient(config.ollama) as client:
                        retriever = None
                        if with_knowledge:
                            from prometheus.cli import _knowledge_service

                            retriever = _knowledge_service(database, client, config).search
                        result["model_review"] = explain_recommendations(
                            client, config, rows, knowledge_retriever=retriever
                        )
                    if save and result["model_review"]["status"] == "reviewed":
                        from prometheus.skill_ops.history import save_model_review

                        save_model_review(database, snapshot, selected, rows, result["model_review"])
            if json_output:
                typer.echo(json.dumps(result, indent=2))
            else:
                console.print(f"Skill review: {len(rows)} advisory questions; no tool execution.", markup=False)
                for row in rows:
                    console.print(f"  {row.skill_id}: priority {row.priority_score} | {row.disposition}", markup=False)
                    console.print(f"    {row.question}", markup=False)
                    console.print(f"    Evidence: {', '.join(row.evidence_ids)}", markup=False)
                    console.print(f"    Missing: {'; '.join(row.missing_preconditions)}", markup=False)
                if result["model_review"]:
                    console.print(json.dumps(result["model_review"], indent=2), markup=False, highlight=False)
                console.print(
                    "Recommendations are not verified findings. Review the saved evidence and prerequisites.",
                    markup=False,
                )
        except Exception as exc:
            # Exception text from a model/provider can contain private inputs.
            message = "Check assessment state, same-assessment evidence, skill metadata and local model availability. No tool execution was authorized."
            if json_output:
                typer.echo(
                    json.dumps(
                        {
                            "status": "failed",
                            "error_category": type(exc).__name__,
                            "message": message,
                            "execution_authorized": False,
                        }
                    )
                )
            else:
                console.print(f"Skill review failed ({type(exc).__name__}). {message}", markup=False)
            raise typer.Exit(2) from exc

    @assessment_app.command("skill-history")
    def skill_history(
        database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database", exists=True, dir_okay=False),
        run_id: str | None = typer.Option(None, "--run"),
        json_output: bool = typer.Option(False, "--json"),
    ):
        """Read saved advisory review history; tests and verified findings remain separate."""
        try:
            from prometheus.skill_ops.history import review_history

            with Database(database_path) as database:
                selected, snapshot = select_run(database, run_id)
                result = review_history(database, snapshot, selected)
            if json_output:
                typer.echo(json.dumps(result, indent=2))
            else:
                console.print(
                    f"Skill review history: {result['question_count']} advisory questions; "
                    f"{len(result['completed_tests'])} completed execution records; "
                    f"{len(result['verified_findings'])} operator-verified findings.",
                    markup=False,
                )
                for row in result["questions"][:20]:
                    console.print(
                        f"  {row['skill_id']} | {row['disposition']} | revisions: {row['revision_count']}", markup=False
                    )
                    console.print(f"    {row['question']}", markup=False)
                console.print(
                    f"Saved model reviews: {len(result['model_reviews'])}; "
                    "advisory content never grants execution or verification authority.",
                    markup=False,
                )
        except Exception as exc:
            message = "Review history could not be read. Check the assessment and saved evidence references."
            if json_output:
                typer.echo(json.dumps({"status": "failed", "error_category": type(exc).__name__, "message": message}))
            else:
                console.print(message, markup=False)
            raise typer.Exit(2) from exc
