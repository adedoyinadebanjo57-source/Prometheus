# SPDX-License-Identifier: AGPL-3.0-only
"""QA deadlines account for sequential local retrieval and inference, without relaxing application timeouts."""

import json
import subprocess
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest


def test_rag_review_outer_deadline_preserves_both_existing_request_windows():
    from tools.qa.skill_review_e2e import review_deadline_seconds

    config = SimpleNamespace(ollama=SimpleNamespace(timeout_seconds=180))
    assert review_deadline_seconds(config, with_model=False, with_knowledge=False) == 220
    assert review_deadline_seconds(config, with_model=True, with_knowledge=False) == 220
    assert review_deadline_seconds(config, with_model=True, with_knowledge=True) == 420
    assert config.ollama.timeout_seconds == 180


@pytest.mark.parametrize("timeout,expected", [(15, 220), (180, 420), (1200, 600)])
def test_rag_review_outer_deadline_remains_bounded(timeout, expected):
    from tools.qa.skill_review_e2e import review_deadline_seconds

    config = SimpleNamespace(ollama=SimpleNamespace(timeout_seconds=timeout))
    assert review_deadline_seconds(config, with_model=True, with_knowledge=True) == expected


def test_qa_timeout_is_recorded_as_failure_with_stage_and_deadline(monkeypatch):
    from tools.qa.skill_review_e2e import run

    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], kwargs["timeout"])

    monkeypatch.setattr(subprocess, "run", timeout)
    Path("tmp").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="qa-timeout-test-", dir=Path("tmp").resolve()) as folder:
        output = Path(folder) / "result.json"
        with pytest.raises(subprocess.TimeoutExpired):
            run(output)
        report = json.loads(output.read_text())
        assert report["status"] == "failed" and report["error_category"] == "TimeoutExpired"
        stage = report["stages"][0]
        assert stage["stage"] == "start" and stage["status"] == "timeout"
        assert stage["timeout_seconds"] == 220 and "exit_code" not in stage
        assert report.get("findings_verified", 0) == 0


def test_qa_configuration_failure_is_recorded_and_closes_owned_fixture(monkeypatch):
    from tools.qa import skill_review_e2e

    def invalid_config():
        raise ValueError("synthetic invalid configuration")

    monkeypatch.setattr(skill_review_e2e, "load_app_config", invalid_config)
    Path("tmp").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="qa-config-test-", dir=Path("tmp").resolve()) as folder:
        output = Path(folder) / "result.json"
        with pytest.raises(ValueError, match="invalid configuration"):
            skill_review_e2e.run(output, with_model=True, with_knowledge=True)
        report = json.loads(output.read_text())
        assert report["status"] == "failed" and report["error_category"] == "ValueError"
        assert report["stages"] == [] and report["elapsed_seconds"] >= 0
