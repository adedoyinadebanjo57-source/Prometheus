# SPDX-License-Identifier: AGPL-3.0-only
"""Portable contracts for Linux installation preparation, not native acceptance."""

import importlib.util
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("kali_install_check", ROOT / "tools/qa/kali_install_check.py")
assert spec and spec.loader
qa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(qa)


@pytest.fixture
def package_source(tmp_path):
    repo = tmp_path / "repo"
    (repo / "src/demo/defaults").mkdir(parents=True)
    (repo / "src/demo/__init__.py").write_text("# source\n")
    (repo / "src/demo/defaults/app.yaml").write_bytes(b"enabled: false\n")
    (repo / "src/demo/__pycache__").mkdir()
    (repo / "src/demo/__pycache__/ignored.pyc").write_bytes(b"old")
    (repo / "src/demo.egg-info").mkdir()
    (repo / "src/demo.egg-info/PKG-INFO").write_bytes(b"old")
    (repo / "README.md").write_bytes(b"# Demo\n")
    (repo / "LICENSE").write_bytes(b"license\r\n")
    for name in (
        "run_prometheus.py",
        "NOTICE",
        "AUTHORS.md",
        "DISCLAIMER.md",
        "RESPONSIBLE_USE.md",
        "docs/THIRD_PARTY_NOTICES.md",
    ):
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("# fixture\n")
    (repo / "requirements.txt").write_text("packaging>=24\n")
    (repo / "requirements-kali.txt").write_text("python3-packaging\n")
    (repo / "pyproject.toml").write_text(
        '[project]\nreadme="README.md"\nlicense-files=["LICENSE"]\n[tool.setuptools.packages.find]\nwhere=["src"]\n'
    )
    return repo


def test_staged_install_inputs_preserve_bytes_and_real_checkout(package_source, tmp_path):
    before = qa.tree_state(package_source)
    target = tmp_path / "build-source"
    hashes = qa.stage_source(package_source, target)
    assert hashes and qa.tree_state(package_source) == before
    assert (target / "LICENSE").read_bytes() == b"license\r\n"
    assert (target / "src/demo/defaults/app.yaml").read_bytes() == b"enabled: false\n"
    assert not list(target.rglob("*.pyc")) and not list(target.rglob("*.egg-info"))


def test_staging_cannot_write_into_checkout(package_source):
    target = package_source / "build"
    with pytest.raises(ValueError, match="outside"):
        qa.stage_source(package_source, target)
    assert not target.exists()


def test_runtime_snapshot_excludes_operator_configuration_and_evidence(package_source, tmp_path):
    (package_source / ".env").write_text("PRIVATE_FIXTURE=not-a-real-secret\n")
    (package_source / "config").mkdir()
    (package_source / "config/app.yaml").write_text("operator fixture\n")
    (package_source / "state").mkdir()
    (package_source / "state/operator.sqlite3").write_bytes(b"not a database")
    target = tmp_path / "source"
    qa.stage_source(package_source, target)
    assert not (target / ".env").exists() and not (target / "config").exists() and not (target / "state").exists()


def test_missing_license_is_an_explicit_failure(package_source, tmp_path):
    (package_source / "LICENSE").unlink()
    with pytest.raises(ValueError, match="source file is missing: LICENSE"):
        qa.stage_source(package_source, tmp_path / "build-source")


def test_runtime_environment_does_not_inherit_operator_settings(monkeypatch, tmp_path):
    monkeypatch.setenv("PROMETHEUS_HOME", "operator-data")
    monkeypatch.setenv("OLLAMA_HOST", "private-service")
    monkeypatch.setenv("PYTHONPATH", "checkout-src")
    env = qa.offline_environment(tmp_path, tmp_path / "guard", tmp_path / "events")
    assert "PROMETHEUS_HOME" not in env and "OLLAMA_HOST" not in env
    assert env["PYTHONPATH"] == str(tmp_path / "guard")
    assert env["PATH"] == str(tmp_path / "empty-bin")


def test_directory_fingerprint_catches_mutations(tmp_path):
    before = qa.tree_state(tmp_path)
    (tmp_path / "unexpected").write_text("changed")
    assert qa.tree_state(tmp_path) != before


@pytest.mark.parametrize(
    "statement,event",
    [
        ("socket.getaddrinfo('example.invalid',80)", "socket.getaddrinfo"),
        ("socket.socket().connect(('127.0.0.1',9))", "socket.connect"),
        ("subprocess.run([sys.executable,'-c','pass'])", "subprocess.Popen"),
    ],
)
def test_caught_network_or_child_tool_denial_still_fails_acceptance(tmp_path, monkeypatch, statement, event):
    for name in ("run", "guard", "empty-bin", "home", "temp"):
        (tmp_path / name).mkdir()
    (tmp_path / "guard/sitecustomize.py").write_text(qa.OFFLINE_GUARD)
    # Host subprocess startup variables are test-only; the acceptance entry point
    # is Linux-only. This does not grant access to any optional tool or service.
    original = qa.offline_environment

    def env(*args):
        value = original(*args)
        if "SystemRoot" in os.environ:
            value["SystemRoot"] = os.environ["SystemRoot"]
        return value

    monkeypatch.setattr(qa, "offline_environment", env)
    source = f"import socket,subprocess,sys\ntry:\n {statement}\nexcept RuntimeError:\n pass\n"
    record, _ = qa.run_offline([sys.executable, "-c", source], tmp_path, tmp_path / "guard", "denial")
    assert record["exit_code"] == 0 and record["guard_ready"]
    assert record["denied_events"] == [event] and not record["passed"]


def test_missing_guard_bootstrap_never_passes(tmp_path, monkeypatch):
    (tmp_path / "run").mkdir()
    monkeypatch.setattr(
        qa.subprocess, "run", lambda *a, **k: type("Done", (), {"stdout": b"ok", "stderr": b"", "returncode": 0})()
    )
    record, _ = qa.run_offline(["unused"], tmp_path, tmp_path / "guard", "missing")
    assert not record["guard_ready"] and not record["passed"]


def test_main_rejects_checkout_work_root_before_creating_it(package_source, monkeypatch):
    target = package_source / "workspace"
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(sys, "argv", ["check", str(package_source), "--work-root", str(target)])
    with pytest.raises(SystemExit):
        qa.main()
    assert not target.exists()


def test_default_temp_parent_is_validated_without_probing_checkout(package_source, monkeypatch):
    target = package_source / "temporary"
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(sys, "argv", ["check", str(package_source)])
    monkeypatch.setenv("TMPDIR", str(target))

    def forbidden():
        pytest.fail("Default temp discovery can probe the checkout before validating its boundary")

    monkeypatch.setattr(qa.tempfile, "gettempdir", forbidden)
    with pytest.raises(SystemExit) as exc:
        qa.main()
    assert exc.value.code == 2 and not target.exists()


def test_ci_gate_is_debian_core_only_and_labelled_equivalent():
    import yaml

    workflow = yaml.safe_load((ROOT / ".github/workflows/compatibility.yml").read_text())
    job = workflow["jobs"]["kali-install"]
    assert "Kali-equivalent" in job["name"]
    assert job["container"] == "debian:testing-slim"
    assert any("bash tools/qa/kali_install_check.sh" in step.get("run", "") for step in job["steps"])


def test_source_check_never_installs_project_or_creates_environments(package_source, tmp_path, monkeypatch):
    calls = []

    def execute(command, **kwargs):
        pytest.fail("The source acceptance helper tried to execute an installer or other ungated process")

    def offline(command, work, guard, name):
        calls.append(command)
        if "-c" in command:
            compile(command[command.index("-c") + 1], "source-runtime-probe", "exec")
        return {"passed": True}, (
            '"status": "ready" Usage: AGPL-3.0-only No saved engagements The core application remains operational '
            "Official MCP Python SDK: not installed"
        )

    monkeypatch.setattr(qa.subprocess, "run", execute)
    monkeypatch.setattr(qa, "run_offline", offline)
    monkeypatch.setattr(qa, "system_python", lambda: True)
    monkeypatch.setattr(qa.platform, "freedesktop_os_release", lambda: {"ID": "fixture"})
    monkeypatch.setattr(qa.platform, "platform", lambda: "fixture")
    monkeypatch.setattr(qa.platform, "machine", lambda: "fixture")
    work = tmp_path / "work"
    work.mkdir()
    result = qa.check(package_source, work)
    assert result["status"] == "passed" and result["checkout_unchanged"]
    assert result["mode"] == "source-system-python" and result["system_python"]
    assert all(command[0] == sys.executable for command in calls)
    assert all("pip" not in command and "venv" not in command for command in calls)
    assert all(command[2] == str(work / "source/run_prometheus.py") for command in calls[1:])
    assert (work / "results.json").is_file()


def test_virtual_environment_cannot_be_reported_as_system_python(package_source, tmp_path, monkeypatch):
    monkeypatch.setattr(qa, "system_python", lambda: False)
    monkeypatch.setattr(qa.platform, "freedesktop_os_release", lambda: {"ID": "fixture"})
    monkeypatch.setattr(qa.platform, "platform", lambda: "fixture")
    monkeypatch.setattr(qa.platform, "machine", lambda: "fixture")
    work = tmp_path / "work"
    work.mkdir()
    result = qa.check(package_source, work)
    assert result["status"] == "failed" and result["error_category"] == "ValueError"
    assert "system Python" in result["error"]
    assert result["commands"] == [] and result["checkout_unchanged"]
    assert (work / "results.json").is_file()


@pytest.mark.parametrize("surface", ["checkout", "runtime-cwd"])
def test_mutations_override_otherwise_successful_commands(package_source, tmp_path, monkeypatch, surface):
    monkeypatch.setattr(qa.subprocess, "run", lambda *args, **kwargs: None)
    monkeypatch.setattr(qa, "system_python", lambda: True)
    monkeypatch.setattr(qa.platform, "freedesktop_os_release", lambda: {"ID": "fixture"})
    monkeypatch.setattr(qa.platform, "platform", lambda: "fixture")
    monkeypatch.setattr(qa.platform, "machine", lambda: "fixture")

    def mutate(command, work, guard, name):
        parent = package_source if surface == "checkout" else work / "run"
        (parent / "unexpected").write_text("fixture mutation")
        return {"passed": True}, (
            '"status": "ready" Usage: AGPL-3.0-only No saved engagements The core application remains operational '
            "Official MCP Python SDK: not installed"
        )

    monkeypatch.setattr(qa, "run_offline", mutate)
    work = tmp_path / "work"
    work.mkdir()
    result = qa.check(package_source, work)
    assert result["status"] == "failed"
    assert not result["checkout_unchanged"] if surface == "checkout" else not result["runtime_cwd_unchanged"]
