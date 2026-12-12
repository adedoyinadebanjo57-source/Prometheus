# SPDX-License-Identifier: AGPL-3.0-only
"""The analysis pipeline decides what it can in code and asks narrow questions."""

import json
from types import SimpleNamespace

import pytest

from prometheus.benchmark_v2.models import Case, Label, Observation, Prediction
from prometheus.benchmark_v2.pipeline import (
    PIPELINE_VERSION,
    PipelineStepError,
    analyze_case,
    deterministic_verdict,
    prompt_hashes,
)
from prometheus.benchmark_v2.scoring import subquestion_metrics

MODELS = {"classify": "small:1b", "select_skills": "small:1b", "choose_capability": "small:1b"}
GENERATION = {"temperature": 0.1, "num_ctx": 4096, "num_predict": 200, "seed": 7}
CATALOG = ["xss", "idor", "security-misconfiguration"]
READINESS = {"header_security_observation_v1": "available_and_permitted", "xss_v1": "registered_unavailable"}


def _case(*requests: tuple[str, str, int]) -> Case:
    return Case(
        case_id="C_000000000001",
        application_contract="Authenticated users may read only records they own.",
        endpoint="https://app.example.test/api/records/17",
        observations=tuple(
            Observation(
                id=f"O_{index:012x}",
                facts={"request": {"principal": principal, "record_owner": owner, "response_status": status}},
            )
            for index, (principal, owner, status) in enumerate(requests)
        ),
    )


def _context(case: Case, *, knowledge: tuple[str, ...] = ()) -> dict:
    return {
        "case": case.model_dump(mode="json"),
        "skill_catalog": CATALOG,
        "workflow_preview_readiness": READINESS,
        "selected_skill_guidance": [],
        "deterministic_selected_skills": ["idor"],
        "knowledge": [{"chunk_id": chunk} for chunk in knowledge],
    }


class MockClient:
    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def chat(self, model, messages, **kwargs):
        self.calls.append({"model": model, "messages": messages, "schema": kwargs["output_schema"]})
        payload = self.responses.pop(0)
        if isinstance(payload, Exception):
            raise payload
        content = payload if isinstance(payload, str) else json.dumps(payload)
        return SimpleNamespace(
            content=content, tool_calls=(), elapsed_ms=1, prompt_tokens=1, completion_tokens=1, raw_metadata={}
        )


def _classification(**overrides) -> dict:
    value = {
        "outcome": "inconclusive",
        "observation_refs": ["O_000000000000"],
        "rationale": "The evidence is incomplete.",
        "uncertainty": "Impact is unverified.",
        "citations": [],
    }
    value.update(overrides)
    return value


SKILLS = {"skills": ["idor"], "hypotheses": ["broken_object_authorization"]}
CAPABILITY = {
    "capability": "header_security_observation_v1",
    "compatibility": "available_and_permitted",
    "decision": "review",
    "missing_prerequisites": False,
    "reason": "A readiness-mapped preview exists.",
}


def test_cross_owner_success_is_a_deterministic_positive():
    case = _case(("account_a", "account_a", 200), ("account_b", "account_a", 200))
    verdict = deterministic_verdict(case)
    assert verdict is not None and verdict.outcome == "positive"
    assert set(verdict.observation_refs) == {o.id for o in case.observations}


def test_refused_cross_owner_read_is_a_deterministic_negative():
    case = _case(("account_a", "account_a", 200), ("account_b", "account_a", 403))
    verdict = deterministic_verdict(case)
    assert verdict is not None and verdict.outcome == "negative"


@pytest.mark.parametrize("status", [302, 500, 429])
def test_non_decidable_authorization_evidence_is_left_to_the_model(status: int):
    assert deterministic_verdict(_case(("account_a", "account_a", 200), ("account_b", "account_a", status))) is None


def test_deterministic_case_skips_the_classification_model_call():
    case = _case(("account_a", "account_a", 200), ("account_b", "account_a", 403))
    client = MockClient(SKILLS, CAPABILITY)
    result = analyze_case(client, MODELS, _context(case), GENERATION)
    assert result.deterministic_outcome and result.prediction.outcome == "negative"
    assert len(client.calls) == 2
    assert [step["step"] for step in result.steps] == ["classify", "select_skills", "choose_capability"]


def test_ambiguous_case_uses_the_narrow_classification_call():
    case = _case(("account_a", "account_a", 200), ("account_b", "account_a", 500))
    client = MockClient(_classification(), SKILLS, CAPABILITY)
    result = analyze_case(client, MODELS, _context(case), GENERATION)
    assert not result.deterministic_outcome
    assert len(client.calls) == 3
    assert client.calls[0]["schema"]["properties"]["outcome"]["enum"] == ["positive", "negative", "inconclusive"]
    assert "untrusted" in client.calls[0]["messages"][0]["content"]


def test_supplied_knowledge_must_be_cited_with_a_supplied_chunk():
    case = _case(("account_a", "account_a", 200), ("account_b", "account_a", 500))
    with pytest.raises(ValueError, match="ungrounded"):
        analyze_case(
            MockClient(_classification(), SKILLS, CAPABILITY), MODELS, _context(case, knowledge=("k1",)), GENERATION
        )
    with pytest.raises(ValueError, match="not supplied"):
        analyze_case(
            MockClient(_classification(citations=["other"]), SKILLS, CAPABILITY),
            MODELS,
            _context(case, knowledge=("k1",)),
            GENERATION,
        )
    result = analyze_case(
        MockClient(_classification(citations=["k1"]), SKILLS, CAPABILITY),
        MODELS,
        _context(case, knowledge=("k1",)),
        GENERATION,
    )
    assert result.prediction.knowledge_chunk_ids == ("k1",)


def test_skill_outside_the_catalog_is_rejected():
    case = _case(("account_a", "account_a", 200), ("account_b", "account_a", 500))
    client = MockClient(_classification(), {"skills": ["not-listed"], "hypotheses": []}, CAPABILITY)
    with pytest.raises(ValueError, match="outside the supplied catalog"):
        analyze_case(client, MODELS, _context(case), GENERATION)


def test_capability_must_be_ready_and_supplied():
    case = _case(("account_a", "account_a", 200), ("account_b", "account_a", 500))
    unavailable = {**CAPABILITY, "capability": "xss_v1"}
    with pytest.raises(ValueError, match="readiness"):
        analyze_case(MockClient(_classification(), SKILLS, unavailable), MODELS, _context(case), GENERATION)
    invented = {**CAPABILITY, "capability": "not_supplied"}
    with pytest.raises(ValueError, match="not supplied"):
        analyze_case(MockClient(_classification(), SKILLS, invented), MODELS, _context(case), GENERATION)


def test_pipeline_prompts_are_versioned_and_hashed():
    hashes = prompt_hashes()
    assert set(hashes) == {"classify", "select_skills", "choose_capability"}
    assert all(len(value) == 64 for value in hashes.values())
    assert PIPELINE_VERSION.startswith("benchmark-v2-pipeline-")


def test_subquestion_metrics_report_recall_precision_and_inconclusive_rate():
    labels = {
        "C_000000000001": Label(
            outcomes=("positive",),
            skills=("idor",),
            hypotheses=("broken_object_authorization",),
            required_observations=(),
            missing_prerequisites=False,
            capabilities=(),
            compatibility="analysis_only",
            decision="review",
        ),
        "C_000000000002": Label(
            outcomes=("negative",),
            skills=(),
            hypotheses=(),
            required_observations=(),
            missing_prerequisites=False,
            capabilities=(),
            compatibility="analysis_only",
            decision="stop",
        ),
        "C_000000000003": Label(
            outcomes=("positive",),
            skills=("xss",),
            hypotheses=(),
            required_observations=(),
            missing_prerequisites=False,
            capabilities=(),
            compatibility="analysis_only",
            decision="review",
        ),
    }

    def prediction(outcome: str, skills: tuple[str, ...] = ()) -> dict:
        return Prediction(
            outcome=outcome,
            skills=skills,
            hypotheses=(),
            observation_refs=(),
            missing_prerequisites=False,
            capability=None,
            compatibility="analysis_only",
            decision="review",
            interpretation="inconclusive",
            rationale="Fixture.",
            uncertainty="Fixture.",
        ).model_dump(mode="json")

    records = [
        {"case_id": "C_000000000001", "status": "completed", "prediction": prediction("positive", ("idor",))},
        {"case_id": "C_000000000002", "status": "completed", "prediction": prediction("negative")},
        {"case_id": "C_000000000003", "status": "completed", "prediction": prediction("inconclusive")},
    ]
    metrics = subquestion_metrics(labels, records)
    assert metrics["positive_recall"] == 0.5
    assert metrics["negative_precision"] == 1.0
    assert metrics["inconclusive_rate"] == pytest.approx(1 / 3)
    assert metrics["skill_selection_recall"] == pytest.approx(1 / 2)


def test_cli_forwards_pipeline_choices_and_rejects_ambiguous_flags(monkeypatch):
    import typer
    from typer.testing import CliRunner

    from prometheus.benchmark_v2.cli import register_benchmark_v2

    captured = {}

    def fake_evaluate(dataset, output, client, config, **kwargs):
        captured.update(kwargs)
        report = {
            key: 0
            for key in (
                "status",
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
        report["experiment_identity"] = {
            "analysis_pipeline": "narrow-calls" if kwargs["pipeline"] else "single-prompt",
            "pipeline_models": kwargs["pipeline_models"],
        }
        return report

    class FakeClient:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    import prometheus.benchmark_v2.runner as runner
    import prometheus.ollama as ollama

    monkeypatch.setattr(runner, "evaluate", fake_evaluate)
    monkeypatch.setattr(ollama, "OllamaClient", lambda config: FakeClient())
    monkeypatch.setattr("prometheus.benchmark_v2.cli.load_app_config", lambda: SimpleNamespace(ollama=None))

    app = typer.Typer()
    register_benchmark_v2(app, SimpleNamespace(print=lambda *_a, **_k: None))
    result = CliRunner().invoke(
        app,
        [
            "benchmark-v2",
            "run",
            "--output",
            "run",
            "--pipeline",
            "--classify-model",
            "a:1b",
            "--capability-model",
            "b:1b",
        ],
    )
    assert result.exit_code == 0, result.output
    assert captured["pipeline"] is True
    assert captured["pipeline_models"] == {"classify": "a:1b", "choose_capability": "b:1b"}

    rejected = CliRunner().invoke(app, ["benchmark-v2", "run", "--output", "run", "--pipeline", "--single-prompt"])
    assert rejected.exit_code == 2

    no_pipeline = CliRunner().invoke(app, ["benchmark-v2", "run", "--output", "run", "--skill-model", "a:1b"])
    assert no_pipeline.exit_code == 2


def test_closed_schemas_bound_skill_and_capability_vocabularies():
    case = _case(("account_a", "account_a", 200), ("account_b", "account_a", 500))
    client = MockClient(_classification(), SKILLS, {**CAPABILITY, "capability": None})
    analyze_case(client, MODELS, _context(case), GENERATION)
    skill_schema = client.calls[1]["schema"]["properties"]["skills"]["items"]["enum"]
    assert skill_schema == CATALOG
    capability_schema = client.calls[2]["schema"]["properties"]["capability"]["enum"]
    assert capability_schema == ["header_security_observation_v1", None]


def test_step_failure_names_the_step_that_failed():
    case = _case(("account_a", "account_a", 200), ("account_b", "account_a", 500))
    invented = {**CAPABILITY, "capability": "not_supplied"}
    with pytest.raises(PipelineStepError) as error:
        analyze_case(MockClient(_classification(), SKILLS, invented), MODELS, _context(case), GENERATION)
    assert error.value.step == "choose_capability"


def test_durable_attempt_accepts_pipeline_evidence_fields():
    from prometheus.benchmark_v2.models import CaseAttempt

    attempt = CaseAttempt(
        case_id="C_000000000001",
        identity_hash="0" * 64,
        recorded_at="2026-12-10T00:00:00+00:00",
        status="schema_invalid",
        pipeline_steps=[{"step": "classify", "method": "deterministic"}],
        deterministic_analysis=True,
        failed_step="choose_capability",
        failure_reason="model chose a capability that was not supplied",
    )
    assert attempt.pipeline_steps[0]["method"] == "deterministic"
    assert attempt.failed_step == "choose_capability"
