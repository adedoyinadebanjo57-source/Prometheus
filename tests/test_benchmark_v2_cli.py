# SPDX-License-Identifier: AGPL-3.0-only
"""Offline benchmark commands must not touch a production assessment database."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner


def test_public_audit_does_not_open_default_assessment_database(monkeypatch, tmp_path):
    from prometheus import cli

    root = Path.cwd()
    monkeypatch.chdir(tmp_path)

    def forbidden(*args, **kwargs):
        raise AssertionError("Benchmark touched assessment storage")

    monkeypatch.setattr(cli, "_preserve_existing_database", forbidden)
    result = CliRunner().invoke(cli.app, ["benchmark-v2", "audit", "--dataset", str(root / "evaluation/benchmark_v2")])
    assert result.exit_code == 0, result.stdout
    assert json.loads(result.stdout)["cases"] == 60
    assert not (tmp_path / "state").exists()


def _run_stub(monkeypatch):
    from prometheus.benchmark_v2 import cli as benchmark_cli
    from prometheus.benchmark_v2 import runner
    from prometheus.config import load_app_config

    config = load_app_config()
    seen = {}

    class Client:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def evaluate(dataset, output, client, cfg, **kwargs):
        seen.update(kwargs)
        models = {step: cfg.models.chat.primary for step in ("classify", "select_skills", "choose_capability")}
        models.update(kwargs.get("pipeline_models") or {})
        result = {
            key: 0
            for key in (
                "attempted",
                "completed_valid",
                "not_executed",
                "timeouts",
                "schema_invalid",
                "classification_accuracy_attempted",
                "macro_f1",
                "subquestions",
                "model_errors",
                "leakage_blocked",
                "cancelled",
            )
        }
        result.update(
            status="provisional",
            experiment_identity={
                "analysis_pipeline": "narrow-calls" if kwargs["pipeline"] else "single-prompt",
                "pipeline_models": models if kwargs["pipeline"] else None,
            },
        )
        return result

    monkeypatch.setattr(benchmark_cli, "load_app_config", lambda: config)
    monkeypatch.setattr(runner, "evaluate", evaluate)
    monkeypatch.setattr("prometheus.ollama.OllamaClient", lambda cfg: Client())
    return config, seen


@pytest.mark.parametrize("step", ["skills", "select_skills"])
def test_repeatable_models_forward_canonical_steps_and_show_resolved_defaults(monkeypatch, tmp_path, step):
    from prometheus.cli import app

    config, seen = _run_stub(monkeypatch)
    result = CliRunner().invoke(
        app,
        [
            "benchmark-v2",
            "run",
            "--output",
            str(tmp_path / "run"),
            "--pipeline",
            "--model",
            "classify=synthetic:8b",
            "--model",
            f"{step}=hf.co/fixture/model:Q4_K_M",
        ],
    )
    assert result.exit_code == 0, result.output
    assert seen["pipeline"] is True
    assert seen["pipeline_models"] == {"classify": "synthetic:8b", "select_skills": "hf.co/fixture/model:Q4_K_M"}
    output = json.loads(result.stdout)
    assert output["analysis_pipeline"] == "narrow-calls"
    assert output["pipeline_models"] == {
        "classify": "synthetic:8b",
        "select_skills": "hf.co/fixture/model:Q4_K_M",
        "choose_capability": config.models.chat.primary,
    }


@pytest.mark.parametrize("step", ["capability", "choose_capability"])
def test_named_flags_and_nonconflicting_repeatable_choices_remain_compatible(monkeypatch, tmp_path, step):
    from prometheus.cli import app

    _, seen = _run_stub(monkeypatch)
    result = CliRunner().invoke(
        app,
        [
            "benchmark-v2",
            "run",
            "--output",
            str(tmp_path / "run"),
            "--pipeline",
            "--classify-model",
            "first:8b",
            "--skill-model",
            "second:4b",
            "--model",
            f"{step}=third:3b",
        ],
    )
    assert result.exit_code == 0, result.output
    assert seen["pipeline_models"] == {
        "classify": "first:8b",
        "select_skills": "second:4b",
        "choose_capability": "third:3b",
    }


@pytest.mark.parametrize(
    "options,expected",
    [
        (["--pipeline", "--model", "unknown=small:1b"], "Unknown pipeline step"),
        (["--pipeline", "--model", "skills"], "Expected STEP=MODEL"),
        (["--pipeline", "--model", "=small:1b"], "Expected STEP=MODEL"),
        (["--pipeline", "--model", "skills="], "Expected STEP=MODEL"),
        (["--pipeline", "--model", "skills==small:1b"], "Expected STEP=MODEL"),
        (["--pipeline", "--model", "skills=two models"], "whitespace"),
        (["--pipeline", "--model", "skills=small\n:1b"], "control"),
        (["--pipeline", "--model", "skills\n=small:1b"], "control"),
        (["--pipeline", "--model", "skills=small:1b\x7f"], "control"),
        (["--pipeline", "--model", "skills=one", "--model", "select_skills=two"], "More than one"),
        (["--pipeline", "--classify-model", "one", "--model", "classify=two"], "More than one"),
        (["--pipeline", "--skill-model", ""], "non-empty"),
        (["--model", "classify=small:1b"], "require --pipeline"),
        (["--pipeline", "--single-prompt"], "Choose --pipeline"),
    ],
)
def test_bad_step_selections_fail_clearly_before_any_model_client(monkeypatch, tmp_path, options, expected):
    from prometheus.cli import app

    def forbidden(*args, **kwargs):
        pytest.fail("Invalid model selection opened configuration, inference or assessment storage")

    monkeypatch.setattr("prometheus.benchmark_v2.cli.load_app_config", forbidden)
    monkeypatch.setattr("prometheus.ollama.OllamaClient", forbidden)
    monkeypatch.setattr("prometheus.cli._preserve_existing_database", forbidden)
    result = CliRunner().invoke(app, ["benchmark-v2", "run", "--output", str(tmp_path / "run"), *options])
    assert result.exit_code == 2, result.output
    assert expected in result.output, result.output
    assert not (tmp_path / "run").exists()


def test_single_prompt_default_still_works_and_does_not_claim_step_models(monkeypatch, tmp_path):
    from prometheus.cli import app

    _, seen = _run_stub(monkeypatch)
    result = CliRunner().invoke(app, ["benchmark-v2", "run", "--output", str(tmp_path / "run")])
    assert result.exit_code == 0, result.output
    assert seen["pipeline"] is False and seen["pipeline_models"] is None
    assert json.loads(result.stdout)["pipeline_models"] is None


def test_actual_runner_persists_selected_models_and_uses_them_without_network(monkeypatch, tmp_path):
    from prometheus.benchmark_v2.corpus import load_dataset
    from prometheus.benchmark_v2.pipeline import deterministic_verdict
    from prometheus.cli import app
    from tests.test_benchmark_v2_runtime import Client as BaseClient

    models = {
        "classify": "synthetic-classify:8b",
        "select_skills": "synthetic-skills:4b",
        "choose_capability": "synthetic-choice:3b",
    }

    class Client(BaseClient):
        def __init__(self):
            super().__init__()
            self.called_models = []

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def _request_json(self, method, path, body=None):
            data = super()._request_json(method, path, body)
            if path == "/api/tags":
                data["models"].extend({"name": name, "digest": "b" * 64} for name in models.values())
            return data

        def chat(self, model, messages, **kwargs):
            self.called_models.append(model)
            assert kwargs["tools"] == ()
            properties = kwargs["output_schema"]["properties"]
            context = json.loads(messages[1]["content"])
            if "outcome" in properties:
                response = {
                    "outcome": "inconclusive",
                    "observation_refs": [context["case"]["observations"][0]["id"]],
                    "rationale": "Synthetic contract check.",
                    "uncertainty": "No impact verified.",
                    "citations": [],
                }
            elif "skills" in properties:
                response = {"skills": [], "hypotheses": []}
            else:
                response = {
                    "capability": None,
                    "compatibility": "analysis_only",
                    "decision": "review",
                    "missing_prerequisites": True,
                    "reason": "Synthetic review only.",
                }
            return SimpleNamespace(
                content=json.dumps(response),
                tool_calls=(),
                elapsed_ms=1,
                prompt_tokens=1,
                completion_tokens=1,
                raw_metadata={},
            )

    def forbidden(*args, **kwargs):
        pytest.fail("Benchmark opened production assessment storage")

    client = Client()
    monkeypatch.setattr("prometheus.ollama.OllamaClient", lambda cfg: client)
    monkeypatch.setattr("prometheus.cli._preserve_existing_database", forbidden)
    case = next(
        c
        for c in load_dataset(Path("evaluation/benchmark_v2")).select("development")
        if deterministic_verdict(c) is None
    )
    output = tmp_path / "run"
    result = CliRunner().invoke(
        app,
        [
            "benchmark-v2",
            "run",
            "--output",
            str(output),
            "--case",
            case.case_id,
            "--pipeline",
            "--model",
            f"classify={models['classify']}",
            "--model",
            f"skills={models['select_skills']}",
            "--model",
            f"capability={models['choose_capability']}",
        ],
    )
    assert result.exit_code == 0, result.output
    identity = json.loads((output / "identity.json").read_text(encoding="utf-8"))
    assert identity["pipeline_models"] == models
    decoder = json.JSONDecoder()
    remaining = result.stdout.lstrip()
    outputs = []
    while remaining:
        value, end = decoder.raw_decode(remaining)
        outputs.append(value)
        remaining = remaining[end:].lstrip()
    assert outputs[-1]["pipeline_models"] == models
    assert client.called_models == list(models.values()) and client.closed
