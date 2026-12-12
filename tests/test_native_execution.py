# SPDX-License-Identifier: AGPL-3.0-only
"""Strict native broker/policy contracts; no Docker service or target required."""

import json
from pathlib import Path

import httpx
import pytest

from prometheus.config import ExecutionPolicyConfig, load_program_config
from prometheus.database import Database
from prometheus.native.broker import NativeHTTPBroker
from prometheus.native.host import container_arguments
from prometheus.network import ScopeAwareClient
from prometheus.policy import PolicyEngine
from prometheus.scope import create_run_snapshot


def setup(tmp_path, *, permit=True, limit=3):
    data = load_program_config("config/programs/example-program.yaml").model_dump(mode="json")
    data["scope"]["permitted_schemes"] = ["http"]
    data["scope"]["permitted_ports"] = [80]
    data["activity"]["permitted_classes"] = ["passive_collection", "low_impact_validation"]
    data["execution_policy"]["native_tool_allowlist"] = ["httpx_metadata_v1"] if permit else []
    from prometheus.config import ProgramConfig

    snapshot = create_run_snapshot(ProgramConfig.model_validate(data))
    db = Database(tmp_path / "native.sqlite3")
    run = db.create_run(snapshot)
    db.activate_assessment(
        run,
        snapshot,
        operator_identity_label="owned-fixture",
        confirmed_scope_hash=snapshot.scope_hash,
        confirmed_policy_hash=snapshot.policy_hash,
    )
    seen = []
    client = ScopeAwareClient(
        snapshot,
        resolver=lambda host: ["93.184.216.34"],
        _test_transport=httpx.MockTransport(
            lambda r: (
                seen.append(r) or httpx.Response(200, headers={"content-type": "text/plain"}, text="owned fixture")
            )
        ),
        request_observer=db.request_observer(
            run,
            snapshot.scope_hash,
            maximum_requests=limit,
            policy_engine=PolicyEngine(snapshot),
            tool_name="httpx_metadata_v1",
            action_class="low_impact_validation",
        ),
    )
    return db, snapshot, run, client, seen


def test_old_policy_serialization_omits_empty_native_permission():
    old = ExecutionPolicyConfig()
    assert "native_tool_allowlist" not in old.model_dump(mode="json")
    restored = ExecutionPolicyConfig.model_validate(old.model_dump(mode="json"))
    assert restored.policy_hash == old.policy_hash
    assert restored.native_tool_allowlist == ()
    assert old.policy_hash == "c42a45858d666e93fc3485aa4bdccf1557d8f6e536496645a2372b98cb3aa164"


def test_explicit_permission_does_not_borrow_existing_switches():
    program = load_program_config("config/programs/example-program.yaml")
    snapshot = create_run_snapshot(program)
    d = PolicyEngine(snapshot).evaluate(
        tool_name="httpx_metadata_v1",
        action_class="passive_collection",
        target_url="https://app.example.test/",
        method="GET",
    )
    assert not d.allowed and "native" in d.reason.lower()
    with pytest.raises(ValueError):
        ExecutionPolicyConfig(native_tool_allowlist=("shell",))


@pytest.mark.parametrize(
    "message",
    [
        {"id": 1, "method": "POST", "url": "http://app.example.test/"},
        {"id": 1, "method": "GET", "url": "http://outside.invalid/"},
        {"id": 1, "method": "GET", "url": "https://app.example.test/"},
        {"id": 1, "method": "GET", "url": "http://app.example.test:8080/"},
        {"id": 1, "method": "GET", "url": "http://app.example.test/", "headers": {"Authorization": "private"}},
        {"id": 1, "method": "CONNECT", "url": "app.example.test:443"},
        {"id": 1, "method": "GET", "url": "http://app.example.test/", "body": "state change"},
    ],
)
def test_broker_denies_unreviewed_operations_before_transport(tmp_path, message):
    db, snapshot, run, client, seen = setup(tmp_path)
    try:
        broker = NativeHTTPBroker(
            db, snapshot, run, "httpx_metadata_v1", "http://app.example.test/", client=client, maximum_requests=2
        )
        with pytest.raises(ValueError):
            broker.handle(message)
        assert not seen
    finally:
        client.close()
        db.close()


def test_broker_records_real_transport_outcome_and_budget(tmp_path):
    db, snapshot, run, client, seen = setup(tmp_path)
    try:
        broker = NativeHTTPBroker(
            db, snapshot, run, "httpx_metadata_v1", "http://app.example.test/", client=client, maximum_requests=1
        )
        out = broker.handle({"id": 1, "method": "GET", "url": "http://app.example.test/"})
        assert out["status"] == 200 and out["id"] == 1 and len(seen) == 1
        with pytest.raises(ValueError):
            broker.handle({"id": 2, "method": "GET", "url": "http://app.example.test/next"})
        assert len(seen) == 1
        assert broker.request_ids
    finally:
        client.close()
        db.close()


def test_stopped_assessment_and_ungranted_policy_do_not_dispatch(tmp_path):
    db, snapshot, run, client, seen = setup(tmp_path, permit=False)
    try:
        broker = NativeHTTPBroker(db, snapshot, run, "httpx_metadata_v1", "http://app.example.test/", client=client)
        with pytest.raises(ValueError):
            broker.handle({"id": 1, "method": "GET", "url": "http://app.example.test/"})
        db.transition_assessment(run, snapshot, transition="stop", operator_identity_label="fixture", rationale="stop")
        with pytest.raises(ValueError):
            broker.handle({"id": 2, "method": "GET", "url": "http://app.example.test/"})
        assert not seen
    finally:
        client.close()
        db.close()


def test_container_has_no_network_host_data_or_implicit_pull():
    args = container_arguments("sha256:" + "a" * 64, "prometheus-native-" + "b" * 32, Path(__file__).resolve())
    assert args[args.index("--network") + 1] == "none"
    assert args[args.index("--pull") + 1] == "never"
    assert "--read-only" in args and "--cap-drop" in args
    assert not {"--privileged", "--publish", "-p", "--net=host", "--pid=host"}.intersection(args)
    assert not any("docker.sock" in item or "CyberAI-BugBounty,target=" in item for item in args)
    with pytest.raises(ValueError):
        container_arguments("latest", "bad", Path(__file__).resolve())


def test_shared_process_bounded_protocol_roundtrip(tmp_path):
    import sys

    from prometheus.process_management import run_process

    script = 'import sys,json; cfg=json.loads(sys.stdin.readline());print(json.dumps({"request":cfg}),flush=True); reply=json.loads(sys.stdin.readline()); print(json.dumps({"complete":reply}),flush=True)'
    frames = []

    def handle(line):
        frame = json.loads(line)
        frames.append(frame)
        return b'{"status":200}\n' if "request" in frame else None

    result = run_process(
        sys.executable, ["-c", script], cwd=tmp_path, input_data=b'{"fixture":true}\n', on_stdout_line=handle
    )
    assert result.exit_code == 0 and not result.handler_failed and len(frames) == 2
    assert frames[-1]["complete"]["status"] == 200


def test_handler_failure_and_unread_stdin_do_not_hang(tmp_path):
    import sys

    from prometheus.process_management import run_process

    def reject(line):
        raise ValueError("private payload must not appear")

    result = run_process(
        sys.executable,
        ["-c", 'import time;print("bad",flush=True);time.sleep(10)'],
        cwd=tmp_path,
        on_stdout_line=reject,
    )
    assert result.handler_failed and "private payload" not in result.stderr
    result = run_process(
        sys.executable, ["-c", "import time;time.sleep(10)"], cwd=tmp_path, input_data=b"x" * 60000, timeout_seconds=0.1
    )
    assert result.timed_out


def test_native_loop_feedback_evidence_and_restart(tmp_path, monkeypatch):
    import asyncio

    from prometheus.config import ProgramConfig, load_app_config
    from prometheus.engagement_ops.loop import EngagementLoop
    from prometheus.engagement_ops.state import EngagementStore
    from prometheus.native.config import NativeHostConfig, NativeToolsConfig, NativeToolSettings
    from prometheus.native.host import NativeHostResult
    from prometheus.native.inventory import NativeReconService
    from tests.test_engagement_loop import LocalPlanner

    data = load_program_config("config/programs/example-program.yaml").model_dump(mode="json")
    data["scope"].update(
        in_scope_hosts=["127.0.0.1"], private_lab_hosts=["127.0.0.1"], permitted_schemes=["http"], permitted_ports=[80]
    )
    data["activity"]["permitted_classes"] = ["passive_collection", "low_impact_validation"]
    data["execution_policy"]["native_tool_allowlist"] = ["httpx_metadata_v1"]
    snapshot = create_run_snapshot(ProgramConfig.model_validate(data))
    db = Database(tmp_path / "loop.sqlite3")
    run = db.create_run(snapshot)
    db.activate_assessment(
        run,
        snapshot,
        operator_identity_label="fixture",
        confirmed_scope_hash=snapshot.scope_hash,
        confirmed_policy_hash=snapshot.policy_hash,
    )
    store = EngagementStore(db, snapshot)
    asset, endpoint = store._endpoint(run, "http://127.0.0.1/", "GET", "owned-fixture")
    store._put(
        run,
        "observation",
        "owned-fixture",
        {"source": "owned-fixture", "asset_id": asset, "endpoint_id": endpoint, "evidence_ids": []},
    )
    cfg = NativeToolsConfig(
        host=NativeHostConfig(enabled=True, image_id="sha256:" + "a" * 64, docker_sha256="b" * 64),
        httpx=NativeToolSettings(enabled=True, container_sha256="c" * 64, maximum_requests=1),
    )
    target_calls = []

    def client_factory(snapshot, **kw):
        kw["resolver"] = lambda host: ["127.0.0.1"]
        kw["_test_transport"] = httpx.MockTransport(
            lambda request: (
                target_calls.append(request)
                or httpx.Response(200, headers={"content-type": "text/html"}, text="<title>Owned</title>")
            )
        )
        return ScopeAwareClient(snapshot, **kw)

    monkeypatch.setattr("prometheus.native.broker.ScopeAwareClient", client_factory)

    def host_run(self, tool, settings, *, target=None, broker=None, cancelled=None):
        if target is None:
            return NativeHostResult("inspected", b"", "c" * 64, "1.9.0", "sha256:" + "a" * 64, 1, True, 0)
        broker.handle({"id": 1, "method": "GET", "url": target})
        output = json.dumps({"input": target, "url": target, "status_code": 200, "title": "Owned"}).encode()
        return NativeHostResult("completed", output, "c" * 64, "1.9.0", "sha256:" + "a" * 64, 2, True, 1)

    monkeypatch.setattr("prometheus.native.host.NativeContainerHost.run", host_run)
    try:
        model = LocalPlanner()
        service = NativeReconService(db, snapshot, run, cfg, data_root=tmp_path / "evidence")
        result = asyncio.run(
            EngagementLoop(
                db, snapshot, model, load_app_config(), native_service=service, data_root=tmp_path / "evidence"
            ).run(run)
        )
        assert not result.failed and result.tool_calls == 1 and result.iterations == 2
        view = store.read(run)
        assert len(target_calls) == 1 and len(json.loads(view.cycles[0]["evidence_ids_json"])) == 2
        assert any(o.get("execution_status") == "completed" for o in view.observations)
        assert not view.findings
        restarted = asyncio.run(
            EngagementLoop(
                db,
                snapshot,
                LocalPlanner(),
                load_app_config(),
                native_service=NativeReconService(db, snapshot, run, cfg, data_root=tmp_path / "evidence"),
                data_root=tmp_path / "evidence",
            ).run(run)
        )
        assert not restarted.failed and restarted.tool_calls == 0 and len(target_calls) == 1
    finally:
        db.close()


def test_docker_transport_cannot_select_remote_daemon():
    from prometheus.native.host import local_docker_arguments

    with pytest.raises(ValueError):
        local_docker_arguments("tcp://outside.invalid:2375")


@pytest.mark.parametrize("cleanup_confirmed", [True, False])
def test_approved_host_inspection_uses_no_pull_and_checks_cleanup(tmp_path, monkeypatch, cleanup_confirmed):
    import hashlib
    import sys

    from prometheus.native.config import NativeHostConfig, NativeToolSettings
    from prometheus.native.host import NativeContainerHost
    from prometheus.process_management import ProcessResult

    pin = hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest()
    monkeypatch.setattr("prometheus.native.host.discover_executable", lambda command: sys.executable)
    seen = []

    def fake_process(command, arguments, **kw):
        seen.append(arguments)
        if "inspect" in arguments:
            return ProcessResult(0, "sha256:" + "a" * 64 + "\n", "")
        if "ls" in arguments and not cleanup_confirmed:
            return ProcessResult(0, "remaining-owned-container\n", "")
        if "run" in arguments:
            assert arguments[arguments.index("--network") + 1] == "none"
            assert "DOCKER_HOST" not in kw["environment"]
            kw["on_stdout_line"](
                json.dumps({"type": "identity", "tool": "httpx", "sha256": "c" * 64, "version": "1.9.0"}).encode()
            )
            kw["on_stdout_line"](b'{"type":"complete","status":"inspected"}')
        return ProcessResult(0, "", "")

    monkeypatch.setattr("prometheus.native.host.run_process", fake_process)
    host = NativeContainerHost(NativeHostConfig(enabled=True, image_id="sha256:" + "a" * 64, docker_sha256=pin))
    result = host.run("httpx", NativeToolSettings(container_sha256="c" * 64))
    assert result.status == ("inspected" if cleanup_confirmed else "failed")
    assert result.cleanup_confirmed == cleanup_confirmed
    assert any("rm" in argv for argv in seen) and not any("pull" in argv for argv in seen)


def test_native_policy_activity_cannot_be_downgraded(tmp_path):
    db, snapshot, run, client, _ = setup(tmp_path)
    try:
        engine = PolicyEngine(snapshot)
        for activity, target, cost in [
            ("passive_collection", "http://app.example.test/", 1),
            ("low_impact_validation", None, 1),
            ("low_impact_validation", "http://app.example.test/", 0),
        ]:
            assert not engine.evaluate(
                tool_name="httpx_metadata_v1",
                action_class=activity,
                target_url=target,
                method="GET",
                request_budget_cost=cost,
            ).allowed
    finally:
        client.close()
        db.close()


def test_local_image_preparation_validates_archive_and_never_downloads(tmp_path, monkeypatch):
    import hashlib
    import sys
    import zipfile

    from tools.qa import prepare_native_image as preparation

    archive = tmp_path / preparation.ARCHIVE_NAME
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("httpx", b"\x7fELFsynthetic non-executable fixture")
        z.writestr("LICENSE", b"Synthetic fixture license; no third-party executable.")
    checksums = tmp_path / "checksums.txt"
    checksums.write_text(hashlib.sha256(archive.read_bytes()).hexdigest() + "  " + archive.name + "\n")
    monkeypatch.setattr(preparation, "discover_executable", lambda name: sys.executable)
    monkeypatch.setattr(preparation, "run_process", lambda *a, **k: pytest.fail("prepare-only must not run Docker"))
    result = preparation.prepare(archive, checksums, "sha256:" + "a" * 64, tmp_path / "prepared")
    assert result["status"] == "prepared_not_built" and (tmp_path / "prepared/context/httpx").is_file()
    with pytest.raises(FileExistsError):
        preparation.prepare(archive, checksums, "sha256:" + "a" * 64, tmp_path / "prepared")
    checksums.write_text("0" * 64 + "  " + archive.name + "\n")
    with pytest.raises(ValueError):
        preparation.prepare(archive, checksums, "sha256:" + "a" * 64, tmp_path / "bad")
    assert not (tmp_path / "bad").exists()


def test_worker_cannot_be_configured_with_arbitrary_tool_or_fields():
    from prometheus.native.host_entry import run_job

    with pytest.raises(ValueError):
        run_job({"tool": "shell"})


def test_httpx_cannot_expand_to_another_in_scope_path(tmp_path):
    db, snapshot, run, client, seen = setup(tmp_path)
    try:
        broker = NativeHTTPBroker(db, snapshot, run, "httpx_metadata_v1", "http://app.example.test/", client=client)
        with pytest.raises(ValueError):
            broker.handle({"id": 1, "method": "GET", "url": "http://app.example.test/another-path"})
        assert not seen
    finally:
        client.close()
        db.close()
