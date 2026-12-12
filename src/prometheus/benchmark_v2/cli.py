# SPDX-License-Identifier: AGPL-3.0-only
"""Typer evaluation commands; no assessment execution entry points."""

from __future__ import annotations

import json
from pathlib import Path

import typer

from prometheus.benchmark_v2.adapters import ROOT
from prometheus.benchmark_v2.corpus import load_dataset, load_labels
from prometheus.benchmark_v2.experiments import Experiment
from prometheus.benchmark_v2.reports import write_reports
from prometheus.benchmark_v2.scoring import summarize
from prometheus.config import load_app_config

_STEP_NAMES = {
    "classify": "classify",
    "skills": "select_skills",
    "select_skills": "select_skills",
    "capability": "choose_capability",
    "choose_capability": "choose_capability",
}


def _pipeline_model_overrides(values: list[str] | None, named: dict[str, str | None]) -> dict[str, str]:
    """Normalize CLI aliases without inference, configuration writes or silent overrides."""
    result: dict[str, str] = {}

    def add(step: str, model: str) -> None:
        if any(ord(char) < 32 or ord(char) == 127 for char in model):
            raise typer.BadParameter("Model name must contain no control characters.", param_hint="--model")
        value = model.strip()
        if not value or "=" in value or any(char.isspace() for char in value):
            raise typer.BadParameter(
                "Model name must be non-empty and contain no whitespace or '='.", param_hint="--model"
            )
        if step in result:
            raise typer.BadParameter(f"More than one model was supplied for step {step!r}.", param_hint="--model")
        result[step] = value

    for step, model in named.items():
        if model is not None:
            add(step, model)
    for assignment in values or ():
        if any(ord(char) < 32 or ord(char) == 127 for char in assignment):
            raise typer.BadParameter("STEP=MODEL must contain no control characters.", param_hint="--model")
        if assignment.count("=") != 1:
            raise typer.BadParameter("Expected STEP=MODEL with a non-empty step and model.", param_hint="--model")
        step, model = assignment.split("=", 1)
        step = step.strip()
        if not step or not model.strip():
            raise typer.BadParameter("Expected STEP=MODEL with a non-empty step and model.", param_hint="--model")
        if step not in _STEP_NAMES:
            raise typer.BadParameter(
                f"Unknown pipeline step {step[:80]!r}. Use classify, skills or capability "
                "(canonical select_skills and choose_capability are also accepted).",
                param_hint="--model",
            )
        add(_STEP_NAMES[step], model)
    return result


def register_benchmark_v2(app: typer.Typer, console) -> None:
    group = typer.Typer(help="Provisional, local-only Benchmark V2 evaluation; no tool execution.")
    app.add_typer(group, name="benchmark-v2")

    def error(exc):
        typer.echo(
            json.dumps(
                {
                    "status": "failed",
                    "error_category": type(exc).__name__,
                    "message": "Inspect corpus hashes, selected model availability, run identity and saved state. No target operation was executed.",
                }
            )
        )
        raise typer.Exit(2) from exc

    @group.command("audit")
    def audit(dataset: Path = typer.Option(ROOT / "evaluation/benchmark_v2", "--dataset")):
        """Check corpus hashes, split isolation, public-input cues and draft labels."""
        try:
            data = load_dataset(dataset)
            labels = load_labels(data)
            typer.echo(
                json.dumps(
                    {
                        "status": "passed",
                        "dataset_hash": data.manifest_hash,
                        "cases": len(data.cases),
                        "splits": {s: len(data.select(s)) for s in ("development", "validation", "holdout")},
                        "classes": {
                            s: sum(label.outcomes == (s,) for label in labels.values())
                            for s in ("positive", "negative", "inconclusive")
                        },
                        "label_status": "author drafts; independent review pending",
                        "execution_authorized": False,
                    },
                    indent=2,
                )
            )
        except Exception as exc:
            error(exc)

    @group.command("run")
    def run(
        output: Path = typer.Option(
            ..., "--output", help="New run directory; use --resume to continue matching identity."
        ),
        dataset: Path = typer.Option(ROOT / "evaluation/benchmark_v2", "--dataset"),
        role: str = typer.Option("primary", "--role"),
        split: str = typer.Option("development", "--split"),
        mode: str = typer.Option("integrated", "--mode"),
        case: list[str] = typer.Option(None, "--case"),
        rag: bool = typer.Option(False, "--rag"),
        resume: bool = typer.Option(False, "--resume"),
        maximum_cases: int | None = typer.Option(None, "--maximum-cases", min=1, max=200),
        pipeline: bool = typer.Option(
            False, "--pipeline", help="Deterministic pre-checks plus narrow per-question calls."
        ),
        single_prompt: bool = typer.Option(
            False, "--single-prompt", help="Explicit legacy one-prompt analysis for comparison runs."
        ),
        classify_model: str | None = typer.Option(
            None, "--classify-model", help="Override the classification step model."
        ),
        skill_model: str | None = typer.Option(None, "--skill-model", help="Override the skill-selection step model."),
        capability_model: str | None = typer.Option(
            None, "--capability-model", help="Override the capability-choice step model."
        ),
        step_models: list[str] | None = typer.Option(
            None,
            "--model",
            help="Repeat STEP=MODEL: classify, skills, capability. Requires --pipeline; dedicated flags remain valid.",
        ),
    ):
        """Evaluate installed configured models sequentially; never download or dispatch."""
        # Argument errors must be clear and must precede opening any client.
        if pipeline and single_prompt:
            raise typer.BadParameter("Choose --pipeline or --single-prompt, not both.", param_hint="--pipeline")
        overrides = _pipeline_model_overrides(
            step_models,
            {"classify": classify_model, "select_skills": skill_model, "choose_capability": capability_model},
        )
        if overrides and not pipeline:
            raise typer.BadParameter("Per-step model overrides require --pipeline.", param_hint="--model")
        try:
            from prometheus.benchmark_v2.runner import evaluate
            from prometheus.ollama import OllamaClient

            config = load_app_config()
            with OllamaClient(config.ollama) as client:
                report = evaluate(
                    dataset,
                    output,
                    client,
                    config,
                    role=role,
                    split=split,
                    case_ids=tuple(case or ()),
                    mode=mode,
                    rag=rag,
                    resume=resume,
                    maximum_cases=maximum_cases,
                    pipeline=pipeline,
                    pipeline_models=overrides or None,
                    on_event=lambda event: console.print(json.dumps(event), markup=False, highlight=False),
                )
            typer.echo(
                json.dumps(
                    {
                        **{
                            k: report[k]
                            for k in (
                                "status",
                                "attempted",
                                "completed_valid",
                                "not_executed",
                                "timeouts",
                                "schema_invalid",
                                "classification_accuracy_attempted",
                                "macro_f1",
                                "subquestions",
                            )
                        },
                        "analysis_pipeline": report["experiment_identity"]["analysis_pipeline"],
                        "pipeline_models": report["experiment_identity"]["pipeline_models"],
                    },
                    indent=2,
                )
            )
            if any(
                report[key] for key in ("timeouts", "schema_invalid", "model_errors", "leakage_blocked", "cancelled")
            ):
                raise typer.Exit(2)
        except typer.Exit:
            raise
        except Exception as exc:
            error(exc)

    @group.command("review-status")
    def reviewer_status(
        dataset: Path = typer.Option(ROOT / "evaluation/benchmark_v2", "--dataset"),
        packet: Path | None = typer.Option(
            None, "--packet", help="Read-only human-attestation packet; never writes labels or forms."
        ),
        trusted_reviewer: list[str] = typer.Option(
            None, "--trusted-reviewer", help="Human identity already checked externally by the operator."
        ),
        author: list[str] = typer.Option(
            None, "--author", help="Known author identities, excluded from independent review."
        ),
        run: list[Path] = typer.Option(
            None, "--run", help="Saved experiments to verify for previous holdout exposure."
        ),
    ):
        """Validate human-review readiness and exposure without certifying answers."""
        try:
            from prometheus.benchmark_v2.corpus import read_json
            from prometheus.benchmark_v2.review import exposure_status, review_status

            data = load_dataset(dataset)
            if packet and (packet.is_symlink() or packet.stat().st_size > 2_000_000):
                raise ValueError("Review packet must be a bounded regular input")
            result = review_status(
                data,
                read_json(packet) if packet else None,
                trusted_reviewers=frozenset(trusted_reviewer or ()),
                author_ids=frozenset(author or ()),
            )
            result["exposure"] = exposure_status(data, list(run or ())) if run else {"status": "not_inspected"}
            typer.echo(json.dumps(result, indent=2))
        except Exception as exc:
            error(exc)

    @group.command("report")
    def report(
        run: Path = typer.Option(..., "--run"),
        output: Path = typer.Option(..., "--output"),
        dataset: Path = typer.Option(ROOT / "evaluation/benchmark_v2", "--dataset"),
    ):
        """Score saved attempts separately from inference; preserve earlier reports."""
        try:
            data = load_dataset(dataset)
            identity = json.loads((run / "identity.json").read_text())
            if identity["dataset_manifest"] != data.manifest_hash:
                raise ValueError("Report dataset differs from run")
            experiment = Experiment.resume(run, identity, read_only=True)
            labels = load_labels(data)
            selected = {key: labels[key] for key in identity["selected_cases"]}
            result = summarize(selected, list(experiment.records.values()), metadata=data.metadata)
            result.update(experiment_identity=identity, status="provisional", independent_reviews_completed=0)
            write_reports(output, result)
            typer.echo(f"Provisional reports written: {output}")
        except Exception as exc:
            error(exc)

    @group.command("compare")
    def comparison(
        run: list[Path] = typer.Option(..., "--run"),
        output: Path = typer.Option(..., "--output"),
        case: list[str] = typer.Option(None, "--case"),
        ablation: bool = typer.Option(
            False, "--ablation", help="Explicit same-model context/RAG ablation, not a matched-model ranking."
        ),
        dataset: Path = typer.Option(ROOT / "evaluation/benchmark_v2", "--dataset"),
    ):
        """Create a matched-task model comparison; no inference or tool execution."""
        try:
            from prometheus.benchmark_v2.comparison import compare

            result = compare(dataset, run, case_ids=tuple(case or ()), ablation=ablation)
            write_reports(output, result)
            typer.echo("Provisional matched comparison written.")
        except Exception as exc:
            error(exc)
