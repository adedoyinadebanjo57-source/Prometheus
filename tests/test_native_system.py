# SPDX-License-Identifier: AGPL-3.0-only
"""Host-installed tool discovery, installation guidance and fixed local execution."""

import hashlib
from pathlib import Path

import pytest
from typer.testing import CliRunner

from prometheus.cli import app
from prometheus.native.config import NativeToolSettings
from prometheus.native.tools import inspect_tool


def test_system_executable_precedes_optional_managed_copy(tmp_path, monkeypatch):
    managed = tmp_path / "tools/native/dnsx/dnsx"
    managed.parent.mkdir(parents=True)
    managed.write_bytes(b"managed")
    system = tmp_path / "system-dnsx"
    system.write_bytes(b"system")
    monkeypatch.setattr(
        "prometheus.native.tools.discover_executable",
        lambda command, **kwargs: str(system) if command == "dnsx" else command,
    )
    state = inspect_tool("dnsx", NativeToolSettings(), root=tmp_path)
    assert state.executable == str(system.resolve())


def test_kali_httpx_toolkit_alias_precedes_python_httpx(tmp_path, monkeypatch):
    executable = tmp_path / "httpx-toolkit"
    executable.write_bytes(b"reviewed toolkit")
    monkeypatch.setattr("prometheus.native.tools.os_family", lambda: "linux")
    seen = []

    def discover(command, **kwargs):
        seen.append(command)
        return str(executable) if command == "httpx-toolkit" else None

    monkeypatch.setattr("prometheus.native.tools.discover_executable", discover)
    state = inspect_tool("httpx", NativeToolSettings(), root=tmp_path)
    assert state.executable == str(executable.resolve())
    assert seen == ["httpx-toolkit"] and not state.identity_verified


@pytest.mark.parametrize(
    "tool,package",
    [
        ("subfinder", "subfinder"),
        ("dnsx", "dnsx"),
        ("httpx", "httpx-toolkit"),
        ("katana", "katana"),
        ("wafw00f", "wafw00f"),
    ],
)
def test_kali_installation_advice_uses_verified_package_names(tool, package):
    from prometheus.native.installation import installation_hint

    hint = installation_hint(tool, family="linux", distribution={"ID": "kali"})
    assert hint.command == ("sudo", "apt", "install", package)
    assert hint.tool == tool and "kali.org" in hint.source


def test_other_os_and_debian_do_not_assume_kali_repositories():
    from prometheus.native.installation import installation_hint

    assert installation_hint("katana", family="windows").command == ()
    assert installation_hint("katana", family="macos").command == ()
    hint = installation_hint("httpx", family="linux", distribution={"ID": "ubuntu"})
    assert "apt-cache show httpx-toolkit" in hint.message and "if" in hint.message.lower()
    assert installation_hint("dnsx", family="linux", distribution={"ID": "fedora"}).command == ()
    with pytest.raises(ValueError):
        installation_hint("--unsafe")


def test_install_prompt_never_runs_package_manager(monkeypatch):
    from prometheus.native.installation import installation_hint

    monkeypatch.setattr(
        "prometheus.native.cli.installation_hint",
        lambda tool: installation_hint(tool, family="linux", distribution={"ID": "kali"}),
    )
    monkeypatch.setattr("prometheus.native.tools.run_process", lambda *a, **k: pytest.fail("installer execution"))
    result = CliRunner().invoke(app, ["native", "install", "httpx"], input="n\n")
    assert result.exit_code == 0, result.output
    assert "sudo apt install httpx-toolkit" in result.output
    assert "installed" in result.output.lower() and "Docker" not in result.output


def _system_fixture(tmp_path, monkeypatch):
    from types import SimpleNamespace

    executable = tmp_path / "httpx"
    executable.write_bytes(b"reviewed local tool")
    settings = NativeToolSettings(
        enabled=True, executable=str(executable), sha256=hashlib.sha256(executable.read_bytes()).hexdigest()
    )
    state = SimpleNamespace(
        identity_verified=True,
        invocation_supported=True,
        platform_supported=True,
        executable=str(executable),
        version="1.9.0",
    )
    monkeypatch.setattr("prometheus.native.system.inspect_tool", lambda *a, **k: state)

    class Broker:
        calls = 0
        request_ids = []
        canonical_target = "http://127.0.0.1:9000/"
        snapshot = SimpleNamespace(program=SimpleNamespace(scope=SimpleNamespace(private_lab_hosts=("127.0.0.1",))))

        def handle(self, message):
            assert message == {"id": 1, "method": "GET", "url": self.canonical_target}
            self.calls += 1
            self.request_ids = ["owned-request"]
            return {"id": 1, "status": 200, "headers": {"content-type": "text/plain"}, "body": "b3duZWQ="}

    return settings, Broker()


def test_system_host_calls_existing_binary_via_reviewed_argv_and_broker(tmp_path, monkeypatch):
    import http.client
    from urllib.parse import urlsplit

    from prometheus.native.system import NativeSystemHost
    from prometheus.process_management import ProcessResult

    settings, broker = _system_fixture(tmp_path, monkeypatch)
    monkeypatch.setenv("SECRET_PROVIDER_KEY", "fixture-secret")

    def process(executable, arguments, **kwargs):
        assert executable == settings.executable
        assert arguments[arguments.index("-u") + 1] == broker.canonical_target
        assert "-duc" in arguments and "-follow-redirects" not in arguments
        assert "SECRET_PROVIDER_KEY" not in kwargs["environment"]
        assert kwargs["cwd"] != tmp_path
        proxy = urlsplit(arguments[arguments.index("-proxy") + 1])
        connection = http.client.HTTPConnection(proxy.hostname, proxy.port, timeout=2)
        connection.request("GET", broker.canonical_target)
        response = connection.getresponse()
        assert response.status == 200 and response.read() == b"owned"
        connection.close()
        return ProcessResult(0, '{"url":"http://127.0.0.1:9000/","status_code":200}\n', "")

    monkeypatch.setattr("prometheus.native.system.run_process", process)
    result = NativeSystemHost("httpx", settings).run("httpx", settings, target=broker.canonical_target, broker=broker)
    assert result.status == "completed" and result.request_count == 1 and result.image_id is None
    assert result.cleanup_confirmed and result.binary_sha256 == settings.sha256


@pytest.mark.parametrize(
    "target", ["http://example.test/", "http://192.0.2.1/", "https://127.0.0.1/", "http://localhost/"]
)
def test_system_host_does_not_turn_local_contract_into_unattended_public_execution(tmp_path, monkeypatch, target):
    from prometheus.native.system import NativeSystemHost

    settings, broker = _system_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr("prometheus.native.system.run_process", lambda *a, **k: pytest.fail("unreviewed target"))
    with pytest.raises(ValueError):
        NativeSystemHost("httpx", settings).run("httpx", settings, target=target, broker=broker)


@pytest.mark.parametrize(
    "flag,status",
    [
        ("timed_out", "timeout"),
        ("cancelled", "cancelled"),
        ("output_limit_exceeded", "output_limit"),
        ("output_incomplete", "failed"),
    ],
)
def test_system_process_failures_are_not_success(tmp_path, monkeypatch, flag, status):
    from prometheus.native.system import NativeSystemHost
    from prometheus.process_management import ProcessResult

    settings, broker = _system_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(
        "prometheus.native.system.run_process", lambda *a, **k: ProcessResult(0, "", "", **{flag: True})
    )
    result = NativeSystemHost("httpx", settings).run("httpx", settings, target=broker.canonical_target, broker=broker)
    assert result.status == status


def test_system_proxy_rejection_and_changed_binary_are_explicit_failures(tmp_path, monkeypatch):
    import http.client
    from urllib.parse import urlsplit

    from prometheus.native.system import NativeSystemHost
    from prometheus.process_management import ProcessResult

    settings, broker = _system_fixture(tmp_path, monkeypatch)

    def rejected(executable, arguments, **kwargs):
        proxy = urlsplit(arguments[arguments.index("-proxy") + 1])
        conn = http.client.HTTPConnection(proxy.hostname, proxy.port, timeout=2)
        conn.request("POST", broker.canonical_target, body="unauthorized")
        response = conn.getresponse()
        assert response.status == 403
        response.read()
        conn.close()
        return ProcessResult(0, "", "")

    monkeypatch.setattr("prometheus.native.system.run_process", rejected)
    result = NativeSystemHost("httpx", settings).run("httpx", settings, target=broker.canonical_target, broker=broker)
    assert result.status == "failed" and result.error_category == "native_broker_rejected"
    assert broker.calls == 0

    def changed(*a, **kwargs):
        Path(settings.executable).write_bytes(b"changed")
        return ProcessResult(0, "", "")

    monkeypatch.setattr("prometheus.native.system.run_process", changed)
    result = NativeSystemHost("httpx", settings).run("httpx", settings, target=broker.canonical_target, broker=broker)
    assert result.status == "failed" and result.error_category == "native_identity_changed"


def test_owned_native_fixture_declares_exact_activity_without_changing_base_profile():
    from prometheus.policy import PolicyEngine
    from prometheus.scope import create_run_snapshot
    from tools.qa.engagement_e2e import native_fixture_program
    from tools.qa.owned_app_e2e import _owned_program

    base = _owned_program(9000)
    original = base.model_dump_json()
    native = native_fixture_program(base)
    decision = PolicyEngine(create_run_snapshot(native)).evaluate(
        tool_name="httpx_metadata_v1",
        action_class="low_impact_validation",
        target_url="http://127.0.0.1:9000/",
        method="GET",
        request_budget_cost=1,
    )
    assert decision.allowed, decision.reason
    assert native.activity.permitted_classes == ("passive_collection", "low_impact_validation")
    assert native.execution_policy.native_tool_allowlist == ("httpx_metadata_v1",)
    assert not native.execution_policy.vulnerability_validation.xss_safe_poc
    assert base.model_dump_json() == original
