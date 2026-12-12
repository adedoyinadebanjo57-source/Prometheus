# SPDX-License-Identifier: AGPL-3.0-only
"""Engagements are confirmed once, reused by scope, and fail closed on change."""

from datetime import UTC, datetime, timedelta

import pytest
import yaml

from prometheus.engagement import (
    EngagementError,
    active_name,
    build_lab_program,
    check_target,
    confirm_engagement,
    confirmation_status,
    create_engagement,
    edit_engagement,
    load_engagement,
    migrate_legacy_profiles,
    require_confirmed,
    resolve_engagement,
    set_active,
)
from prometheus.program_setup import build_url_scoped_program

TARGET = "https://app.example.test/"
NOTE = f"Written permission from the Example program page for {TARGET} permits bounded testing."


def _program(target: str = TARGET, checks: tuple[str, ...] = ()):
    return build_url_scoped_program(
        target=target,
        authorization_note=NOTE,
        rules_summary="Bounded passive and explicitly permitted active testing.",
        operator="tester",
        authorized_checks=checks,
    )


def _create(tmp_path, monkeypatch, *, name: str = "demo", confirm: bool = True, valid_days: int = 30):
    monkeypatch.setenv("PROMETHEUS_HOME", str(tmp_path / "home"))
    return create_engagement(_program(), name, operator="tester", valid_days=valid_days, confirm=confirm)


def test_confirmed_engagement_reuses_scope_across_paths(tmp_path, monkeypatch) -> None:
    engagement = _create(tmp_path, monkeypatch)
    reused = require_confirmed("demo")
    for target in (TARGET, f"{TARGET}api/users", f"{TARGET}login?next=/home"):
        assert check_target(reused, target).startswith(TARGET)
    assert reused.profile_sha256 == engagement.profile_sha256


def test_engagement_is_found_from_a_different_working_directory(tmp_path, monkeypatch) -> None:
    _create(tmp_path, monkeypatch)
    set_active("demo")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    assert require_confirmed("demo").program.program_id.startswith("url-")
    assert resolve_engagement(f"{TARGET}api/orders") is not None


def test_active_engagement_is_used_without_an_option(tmp_path, monkeypatch) -> None:
    _create(tmp_path, monkeypatch)
    set_active("demo")
    assert active_name() == "demo"
    assert resolve_engagement(f"{TARGET}api/orders") is not None


def test_target_outside_engagement_scope_is_refused(tmp_path, monkeypatch) -> None:
    _create(tmp_path, monkeypatch)
    with pytest.raises(EngagementError, match=r"outside engagement 'demo'.*engagement edit demo"):
        check_target(require_confirmed("demo"), "https://other.example.test/")


def test_changed_profile_bytes_fail_closed(tmp_path, monkeypatch) -> None:
    _create(tmp_path, monkeypatch)
    path = load_engagement("demo").profile_path
    path.write_bytes(path.read_bytes() + b"\n")
    with pytest.raises(EngagementError, match="not usable.*changed"):
        require_confirmed("demo")


def test_scope_or_policy_edit_requires_reconfirmation_and_keeps_history(tmp_path, monkeypatch) -> None:
    engagement = _create(tmp_path, monkeypatch)
    old_bytes = engagement.profile_path.read_bytes()
    old_sha = engagement.profile_sha256
    edited = edit_engagement("demo", operator="tester", maximum_requests=50)
    assert edited.snapshot.policy_hash != engagement.snapshot.policy_hash
    assert (edited.history_dir / f"{old_sha}.yaml").read_bytes() == old_bytes
    status = confirmation_status(edited)
    assert not status.confirmed and "no confirmation" in status.reason
    with pytest.raises(EngagementError, match="not usable"):
        require_confirmed("demo")
    confirm_engagement("demo", operator="tester")
    assert require_confirmed("demo").program.limits.maximum_requests == 50


def test_expired_confirmation_is_refused(tmp_path, monkeypatch) -> None:
    from prometheus import engagement as engagement_module

    _create(tmp_path, monkeypatch, valid_days=1)
    later = datetime.now(UTC) + timedelta(days=2)
    monkeypatch.setattr(engagement_module, "_now", lambda: later)
    with pytest.raises(EngagementError, match="expired"):
        require_confirmed("demo")


def test_lab_preset_uses_private_host_and_deep_budgets(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("PROMETHEUS_HOME", str(tmp_path / "home"))
    program = build_lab_program("http://127.0.0.1:3000/", operator="tester")
    assert program.scope.private_lab_hosts == ("127.0.0.1",)
    assert program.limits.maximum_requests == 2_000
    assert program.limits.maximum_crawl_depth == 5
    assert program.limits.requests_per_second == 2.0
    engagement = create_engagement(program, "lab", operator="tester", confirm=True)
    assert check_target(engagement, "http://127.0.0.1:3000/rest/user/login")


@pytest.mark.parametrize("target", ["https://8.8.8.8/", "https://app.example.test/", "http://192.0.2.10:8080/"])
def test_lab_preset_refuses_public_or_unproven_targets(target: str) -> None:
    with pytest.raises(EngagementError):
        build_lab_program(target, operator="tester")


def test_legacy_migration_preserves_exact_bytes_without_confirming(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("PROMETHEUS_HOME", str(tmp_path / "home"))
    legacy = tmp_path / "legacy"
    legacy.mkdir()
    original = b"# operator comment kept byte-for-byte\r\n" + yaml.safe_dump(
        _program().model_dump(mode="json"), sort_keys=False
    ).encode("utf-8")
    (legacy / "url-0123456789abcdef.yaml").write_bytes(original)
    records = migrate_legacy_profiles(legacy_root=legacy)
    assert len(records) == 1
    engagement = load_engagement(records[0]["engagement"])
    assert engagement.profile_path.read_bytes() == original
    archived = engagement.history_dir / f"legacy-{records[0]['sha256']}.yaml"
    assert archived.read_bytes() == original
    assert not engagement.confirmation_path.exists()
    assert not confirmation_status(engagement).confirmed


def _invoke_cli(arguments: list[str]):
    """CliRunner runs in-process, so restore the working directory the CLI main sets."""
    import os
    from pathlib import Path

    from typer.testing import CliRunner

    from prometheus.cli import app

    original = Path.cwd()
    try:
        return CliRunner().invoke(app, arguments)
    finally:
        os.chdir(original)


def test_recon_run_reuses_a_confirmed_engagement_without_setup(tmp_path, monkeypatch) -> None:
    _create(tmp_path, monkeypatch)
    result = _invoke_cli(["recon", "run", "--target", f"{TARGET}api/orders", "--plan-only", "--engagement", "demo"])
    assert result.exit_code == 0, result.output
    assert "Reusing confirmed engagement demo" in result.output
    assert "Plan is valid. No network request was made." in result.output


def test_recon_run_refuses_a_target_outside_the_engagement(tmp_path, monkeypatch) -> None:
    _create(tmp_path, monkeypatch)
    result = _invoke_cli(
        ["recon", "run", "--target", "https://other.example.test/", "--plan-only", "--engagement", "demo"]
    )
    assert result.exit_code == 2
    assert "outside engagement 'demo'" in result.output
