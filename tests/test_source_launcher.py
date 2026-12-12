# SPDX-License-Identifier: AGPL-3.0-only
"""The personal-project launcher uses source and never installs itself."""

import importlib.util
import json
import os
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def launcher():
    path = ROOT / "run_prometheus.py"
    assert path.exists(), "Direct source launcher is missing"
    spec = importlib.util.spec_from_file_location("source_launcher", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_requirements_match_existing_project_runtime_contract():
    from packaging.requirements import Requirement

    expected = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["dependencies"]
    actual = [
        line for line in (ROOT / "requirements.txt").read_text().splitlines() if line and not line.startswith("#")
    ]
    assert {str(Requirement(x)) for x in actual} == {str(Requirement(x)) for x in expected}


def test_kali_jsbeautifier_two_is_within_the_reviewed_runtime_range():
    from packaging.requirements import Requirement
    from packaging.version import Version

    requirements = [
        Requirement(line)
        for line in (ROOT / "requirements.txt").read_text().splitlines()
        if line and not line.startswith("#")
    ]
    selected = next(item for item in requirements if item.name == "jsbeautifier")
    assert Version("2.0.3") in selected.specifier


def test_incompatible_dependency_has_clear_apt_guidance(tmp_path, monkeypatch):
    module = launcher()
    (tmp_path / "requirements.txt").write_text("pydantic>=2.9\n")
    (tmp_path / "requirements-kali.txt").write_text("python3-pydantic\n")
    monkeypatch.setattr(module.metadata, "version", lambda name: "1.0")
    result = module.runtime_report(tmp_path)
    assert result["status"] == "unavailable" and "pydantic" in result["errors"][0]
    assert result["apt_command"] == "sudo apt install -y python3-pydantic"


def test_source_launch_wins_over_a_different_installed_module(tmp_path):
    module = launcher()
    repo = tmp_path / "project"
    (repo / "src/prometheus").mkdir(parents=True)
    (repo / "run_prometheus.py").write_bytes(Path(module.__file__).read_bytes())
    (repo / "requirements.txt").write_text("packaging>=24\n")
    (repo / "requirements-kali.txt").write_text("python3-packaging\n")
    (repo / "src/prometheus/__init__.py").write_text("")
    (repo / "src/prometheus/cli.py").write_text('def run():\n print("CURRENT SOURCE")\n')
    competing = tmp_path / "other"
    (competing / "prometheus").mkdir(parents=True)
    (competing / "prometheus/__init__.py").write_text('raise AssertionError("Wrong module loaded")\n')
    env = os.environ.copy()
    env["PYTHONPATH"] = str(competing)
    result = subprocess.run(
        [sys.executable, "-B", str(repo / "run_prometheus.py")], cwd=tmp_path, env=env, capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr
    assert "CURRENT SOURCE" in result.stdout
    assert not list(repo.rglob("*.pyc"))


def test_incomplete_checkout_never_falls_back_to_an_installed_copy(tmp_path):
    repo = tmp_path / "project"
    repo.mkdir()
    (repo / "run_prometheus.py").write_bytes((ROOT / "run_prometheus.py").read_bytes())
    (repo / "requirements.txt").write_text("packaging>=24\n")
    (repo / "requirements-kali.txt").write_text("python3-packaging\n")
    competing = tmp_path / "other"
    (competing / "prometheus").mkdir(parents=True)
    (competing / "prometheus/__init__.py").write_text("")
    (competing / "prometheus/cli.py").write_text('def run():\n print("WRONG COPY")\n')
    env = os.environ.copy()
    env["PYTHONPATH"] = str(competing)
    result = subprocess.run(
        [sys.executable, "-B", str(repo / "run_prometheus.py"), "--help"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 2
    assert "incomplete" in result.stderr and "src/prometheus" in result.stderr
    assert "WRONG COPY" not in result.stdout


def test_missing_bootstrap_dependency_fails_cleanly_without_installing():
    launcher()
    result = subprocess.run(
        [sys.executable, "-S", "-B", str(ROOT / "run_prometheus.py"), "--help"], capture_output=True, text=True
    )
    assert result.returncode == 2
    assert "sudo apt install" in result.stderr and "Traceback" not in result.stderr
    assert "--break-system-packages" not in result.stderr


def test_dependency_report_does_not_require_a_prometheus_distribution(tmp_path, monkeypatch):
    module = launcher()
    (tmp_path / "requirements.txt").write_text("packaging>=24\n")
    (tmp_path / "requirements-kali.txt").write_text("python3-packaging\n")
    original = module.metadata.version

    def version(name):
        assert name != "prometheus", "Source execution must not need a project distribution"
        return original(name)

    monkeypatch.setattr(module.metadata, "version", version)
    assert module.runtime_report(tmp_path)["status"] == "ready"


def test_dependency_report_is_machine_readable():
    launcher()
    result = subprocess.run(
        [sys.executable, "-B", str(ROOT / "run_prometheus.py"), "--check-dependencies"], capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["status"] == "ready" and "pydantic" in data["dependencies"]


@pytest.mark.parametrize("value", ["--yes", "python3-rich;echo", "python3-rich extra"])
def test_apt_guidance_rejects_non_package_tokens(tmp_path, value):
    module = launcher()
    (tmp_path / "requirements-kali.txt").write_text(value + "\n")
    with pytest.raises(ValueError, match="package"):
        module.apt_command(tmp_path)
