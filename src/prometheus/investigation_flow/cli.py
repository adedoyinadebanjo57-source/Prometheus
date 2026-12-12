# SPDX-License-Identifier: AGPL-3.0-only
"""Read recommendations and reconcile saved results; never dispatch validation."""

from __future__ import annotations

import json
from pathlib import Path

import typer

from prometheus.config import load_app_config
from prometheus.database import Database
from prometheus.engagement_ops.cli import select_run
from prometheus.investigation import investigation_view
from prometheus.investigation_flow.reconcile import bind_action, reconcile_results
from prometheus.platform_runtime import application_root


def register_investigation_commands(assessment_app: typer.Typer, console) -> None:
    """Extend the established assessment CLI with non-executing operator views."""

    def failure(exc, json_output):
        message = (
            "Review the selected assessment, saved skill provenance, evidence and existing action preview. "
            "No validation was initiated or approved. Refresh stale skill reviews before retrying."
        )
        from prometheus.ollama import OllamaError

        if isinstance(exc, OllamaError):
            message = (
                "Local Ollama review failed; no validation was initiated or approved. "
                "Check the configured model, context budget and local Ollama service diagnostics."
            )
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
            console.print(f"Investigation review failed ({type(exc).__name__}). {message}", markup=False)
        raise typer.Exit(2) from exc

    @assessment_app.command("investigations")
    def investigations(
        database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database", exists=True, dir_okay=False),
        run_id: str | None = typer.Option(None, "--run"),
        skills_directory: Path | None = typer.Option(None, "--skills-directory", exists=True, file_okay=False),
        include_manual: bool = typer.Option(
            False, "--include-manual", help="Show manual-only questions for operator analysis; no activation."
        ),
        with_model: bool = typer.Option(
            False, "--with-model", help="Journal a local review/stop decision; no executable proposals."
        ),
        data_root: Path = typer.Option(
            Path("recon_data"), "--data-root", help="Saved artifact directory for non-executing intelligence review."
        ),
        hypothesis: str | None = typer.Option(
            None, "--hypothesis", help="Focus on a number in the current view or a full hypothesis reference."
        ),
        json_output: bool = typer.Option(False, "--json"),
    ):
        """Inspect supported investigations, missing prerequisites and prior outcomes."""
        try:
            with Database(database_path) as database:
                selected, snapshot = select_run(database, run_id)
                projection = investigation_view(
                    database,
                    snapshot,
                    selected,
                    skills_directory=skills_directory or application_root() / "skills",
                    include_manual=include_manual,
                )
                if hypothesis:
                    chosen = (
                        [projection.hypotheses[int(hypothesis) - 1]]
                        if hypothesis.isdecimal() and 1 <= int(hypothesis) <= len(projection.hypotheses)
                        else [h for h in projection.hypotheses if h.hypothesis_id == hypothesis]
                    )
                    if len(chosen) != 1:
                        raise ValueError("Selected hypothesis is unavailable")
                    projection = projection.model_copy(update={"hypotheses": tuple(chosen)})
                result = projection.model_dump(mode="json")
                result["model_review"] = None
                if with_model:
                    from prometheus.investigation_flow.planning import review_with_model
                    from prometheus.ollama import OllamaClient

                    config = load_app_config()
                    with OllamaClient(config.ollama) as client:
                        result["model_review"] = review_with_model(
                            database, snapshot, projection, client, config, data_root=data_root
                        )
            if json_output:
                typer.echo(json.dumps(result, indent=2))
            else:
                console.print("Operator investigations — recommendations only; no validation initiated.", markup=False)
                for number, h in enumerate(projection.hypotheses, 1):
                    console.print(f"{number}. {h.skill_id} | {h.target} | {h.investigation_status}", markup=False)
                    console.print(
                        f"   Capability: {h.compatibility.capability or 'missing'} | {h.compatibility.status}",
                        markup=False,
                    )
                    console.print(f"   Evidence: {', '.join(h.evidence_ids)}", markup=False)
                    console.print(
                        f"   Prerequisites: {'; '.join(h.missing_prerequisites) or 'Review original evidence'}",
                        markup=False,
                    )
                    console.print(
                        f"   Prior operations: {len(h.prior_results)} | repeat suppressed: {h.repeat_suppressed}",
                        markup=False,
                    )
                for gap in projection.gaps:
                    console.print(f"Review gap: {gap}", markup=False)
                if result["model_review"]:
                    console.print(json.dumps(result["model_review"], indent=2), markup=False, highlight=False)
        except Exception as exc:
            failure(exc, json_output)

    @assessment_app.command("investigation-link")
    def investigation_link(
        hypothesis: str = typer.Option(
            ..., "--hypothesis", help="Number in the current manual-inclusive view, or full hypothesis reference."
        ),
        action: str = typer.Option(
            ..., "--action", help="Exact existing action preview; this command does not approve or execute it."
        ),
        operator: str = typer.Option(..., "--operator"),
        rationale: str = typer.Option(..., "--rationale"),
        database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database", exists=True, dir_okay=False),
        run_id: str | None = typer.Option(None, "--run"),
        skills_directory: Path | None = typer.Option(None, "--skills-directory", exists=True, file_okay=False),
        cycle: str | None = typer.Option(None, "--cycle"),
        json_output: bool = typer.Option(False, "--json"),
    ):
        """Associate a reviewed hypothesis with an existing preview before execution."""
        try:
            with Database(database_path) as database:
                selected, snapshot = select_run(database, run_id)
                if hypothesis.isdecimal():
                    view = investigation_view(
                        database,
                        snapshot,
                        selected,
                        skills_directory=skills_directory or application_root() / "skills",
                        include_manual=True,
                    )
                    index = int(hypothesis) - 1
                    if not 0 <= index < len(view.hypotheses):
                        raise ValueError("Hypothesis number is outside the current view")
                    hypothesis = view.hypotheses[index].hypothesis_id
                result = bind_action(
                    database,
                    snapshot,
                    selected,
                    hypothesis,
                    action,
                    operator=operator,
                    rationale=rationale,
                    cycle_id=cycle,
                    skills_directory=skills_directory or application_root() / "skills",
                )
            if json_output:
                typer.echo(json.dumps(result, indent=2))
            else:
                console.print(
                    "Investigation association saved. Existing workflow approval and execution remain separate.",
                    markup=False,
                )
        except Exception as exc:
            failure(exc, json_output)

    @assessment_app.command("investigation-reconcile")
    def investigation_reconcile(
        database_path: Path = typer.Option(Path("state/prometheus.sqlite3"), "--database", exists=True, dir_okay=False),
        skills_directory: Path | None = typer.Option(None, "--skills-directory", exists=True, file_okay=False),
        run_id: str | None = typer.Option(None, "--run"),
        json_output: bool = typer.Option(False, "--json"),
    ):
        """Reconcile explicitly linked, saved assessment results; perform no requests."""
        try:
            with Database(database_path) as database:
                selected, snapshot = select_run(database, run_id)
                result = reconcile_results(
                    database, snapshot, selected, skills_directory=skills_directory or application_root() / "skills"
                )
            if json_output:
                typer.echo(json.dumps(result, indent=2))
            else:
                console.print(
                    f"Saved result reconciliations: {result['new_reconciliations']}; pending: {result['pending_actions']}.",
                    markup=False,
                )
                for row in result["outcomes"]:
                    console.print(
                        f"  {row['investigation_status']} | evidence: {', '.join(row['evidence_ids'])}", markup=False
                    )
                console.print("No validation executed and no vulnerability verified.", markup=False)
        except Exception as exc:
            failure(exc, json_output)
