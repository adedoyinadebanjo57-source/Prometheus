# SPDX-License-Identifier: AGPL-3.0-only
"""Compare only matched immutable prompts; never infer a winner from tiny samples."""

from __future__ import annotations

import json
from pathlib import Path

from prometheus.benchmark_v2.corpus import load_dataset, load_labels
from prometheus.benchmark_v2.experiments import Experiment
from prometheus.benchmark_v2.scoring import summarize


def compare(dataset_root: Path, runs: list[Path], *, case_ids: tuple[str, ...] = (), ablation: bool = False) -> dict:
    """Permit a matched subset of larger runs; reject changed tasks or settings."""
    if len(runs) < 2:
        raise ValueError("Comparison requires at least two recorded experiments")
    dataset = load_dataset(dataset_root)
    labels = load_labels(dataset)
    models = []
    reference = None
    reference_prompts = None
    selected = case_ids
    for path in runs:
        identity = json.loads((Path(path) / "identity.json").read_text())
        if identity["dataset_manifest"] != dataset.manifest_hash:
            raise ValueError("Comparison corpus differs")
        if not selected:
            selected = tuple(identity["selected_cases"])
        if not case_ids and selected != tuple(identity["selected_cases"]):
            raise ValueError("Comparison case sets differ; select an explicit matched subset")
        if not set(selected) <= set(identity["selected_cases"]):
            raise ValueError("Comparison subset is absent from a run")
        task = {
            k: identity[k]
            for k in (
                "dataset_manifest",
                "runtime_code_hash",
                "ollama_version",
                "prompt_hash",
                "response_schema_hash",
                "skills",
                "mode",
                "rag",
                "embedding_model",
                "embedding_digest",
                "generation",
                "timeout_seconds",
            )
        }
        if reference is not None:
            fixed = [k for k in task if not ablation or k not in {"mode", "rag", "embedding_model", "embedding_digest"}]
            if any(task[k] != reference[k] for k in fixed):
                raise ValueError("Comparison conditions differ")
            if ablation and identity["model"] != models[0]["model"]:
                raise ValueError("Context ablation requires the same model")
        reference = task
        run = Experiment.resume(Path(path), identity, read_only=True)
        prompts = {key: run.records[key].get("prompt_hash") for key in selected if key in run.records}
        if reference_prompts is not None:
            for key in set(prompts) & set(reference_prompts):
                if not ablation and prompts[key] != reference_prompts[key]:
                    raise ValueError("Assembled case inputs differ between models")
        else:
            reference_prompts = prompts
        report = summarize(
            {key: labels[key] for key in selected},
            [run.records[key] for key in selected if key in run.records],
            metadata=dataset.metadata,
        )
        report.update(
            model=identity["model"],
            model_digest=identity["model_digest"],
            role=identity["model_role"],
            mode=identity["mode"],
            rag=identity["rag"],
        )
        models.append(report)
    return {
        "status": "provisional",
        "comparison_kind": "explicit_context_ablation" if ablation else "matched_model_comparison",
        "comparison_cases": list(selected),
        "models": models,
        "independent_reviews_completed": 0,
        "conditions": reference,
        "limitations": [
            "Author draft labels; small matched subsets do not establish model superiority.",
            "Missing, failed and invalid attempts are reported separately; no tool executes during scoring.",
        ],
    }
