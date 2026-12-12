# SPDX-License-Identifier: AGPL-3.0-only
from pathlib import Path

import pytest

from prometheus.config import load_program_config
from prometheus.program_setup import build_passive_program, save_program_profile
from prometheus.scope import create_run_snapshot


def test_versioned_rules_source_is_frozen_and_tamper_blocks_snapshot(tmp_path: Path, monkeypatch) -> None:
    from prometheus.program_rules import attach_rules_source

    monkeypatch.chdir(tmp_path)
    source = tmp_path / "official-rules.md"
    source.write_text("# Program rules\napp.example.test permits passive GET only.\n", encoding="utf-8")
    base = build_passive_program(
        target="https://app.example.test/",
        rules_url="https://example.test/rules",
        rules_summary="Passive GET on the exact host only.",
        operator="researcher",
        all_paths=True,
    )
    attached = attach_rules_source(
        base,
        source,
        source_url="https://example.test/rules",
        version="2026-12-03",
    )
    assert attached.rules_source is not None
    assert attached.rules_source.version == "2026-12-03"
    snapshot = create_run_snapshot(attached)
    assert snapshot.scope_hash != create_run_snapshot(base).scope_hash
    frozen = tmp_path / "state" / "program_rules" / f"{attached.rules_source.sha256}.rules"
    assert frozen.read_bytes() == source.read_bytes()
    frozen.write_text("changed", encoding="utf-8")
    with pytest.raises(ValueError, match="rules source.*changed"):
        snapshot.check_url("https://app.example.test/")
    with pytest.raises(ValueError, match="rules source.*changed"):
        create_run_snapshot(attached)


def test_unattached_profile_serialization_preserves_old_scope_identity() -> None:
    import hashlib
    import json

    program = load_program_config("config/programs/example-program.yaml")
    payload = program.model_dump(mode="json")
    assert "rules_source" not in payload
    old_hash = hashlib.sha256(
        json.dumps(
            payload,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()
    assert create_run_snapshot(program).scope_hash == old_hash


def test_rules_attach_cli_shows_mapping_without_target_request(tmp_path: Path, monkeypatch) -> None:
    from typer.testing import CliRunner

    from prometheus.cli import app

    monkeypatch.chdir(tmp_path)
    source = tmp_path / "rules.txt"
    source.write_text("app.example.test allows passive collection only", encoding="utf-8")
    program = build_passive_program(
        target="https://app.example.test/",
        rules_url="https://example.test/rules",
        rules_summary="Passive collection only.",
        operator="researcher",
        all_paths=True,
    )
    profile = save_program_profile(program, tmp_path / "program.yaml")
    result = CliRunner().invoke(
        app,
        [
            "program",
            "attach-rules",
            "--program",
            str(profile),
            "--file",
            str(source),
            "--source-url",
            "https://example.test/rules",
            "--version",
            "2026-12-03",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "app.example.test" in result.output
    assert "passive_collection" in result.output
    assert "No network request" in result.output
    attached_profile = tmp_path / "state" / "programs" / "app-example-test-rules.yaml"
    assert attached_profile.is_file()
    review = CliRunner().invoke(app, ["program", "validate", "--file", str(attached_profile)])
    assert review.exit_code == 0, review.output
    assert "2026-12-03" in review.output
    assert "app.example.test" in review.output


def test_guided_profile_is_exact_host_and_passive_only(tmp_path: Path) -> None:
    program = build_passive_program(
        target="https://app.example.test/",
        rules_url="https://example.test/security/rules",
        rules_summary="Passive crawling is permitted on this exact host.",
        operator="researcher",
        all_paths=True,
    )
    path = save_program_profile(program, tmp_path / "app-example-test.yaml")
    loaded = load_program_config(path)
    snapshot = create_run_snapshot(loaded)

    assert loaded.scope.in_scope_hosts == ("app.example.test",)
    assert loaded.scope.permitted_schemes == ("https",)
    assert loaded.scope.permitted_ports == (443,)
    assert loaded.activity.permitted_classes == ("passive_collection",)
    assert loaded.execution_policy.tools.passive_recon is True
    assert loaded.execution_policy.tools.caido_mcp is False
    assert loaded.execution_policy.tools.hexstrike_mcp is False
    assert loaded.execution_policy.enabled_mcp_servers == ()
    assert loaded.execution_policy.mcp_tool_allowlist == ()
    assert snapshot.check_url("https://app.example.test/")
    with pytest.raises(ValueError):
        snapshot.check_url("https://other.example.test/")


def test_guided_profile_enables_only_explicitly_authorized_supported_checks() -> None:
    program = build_passive_program(
        target="https://app.example.test/",
        rules_url="https://example.test/security/rules",
        rules_summary="Written rules permit the selected checks on this exact host.",
        operator="researcher",
        all_paths=True,
        authorized_checks=("security_headers", "inert_marker_xss"),
    )

    assert program.activity.permitted_classes == (
        "passive_collection",
        "low_impact_validation",
        "active_validation",
    )
    assert program.execution_policy.tools.header_security_observation is True
    assert program.execution_policy.vulnerability_validation.xss_safe_poc is True
    assert program.execution_policy.tools.caido_mcp is False
    assert program.execution_policy.tools.hexstrike_mcp is False
    assert program.execution_policy.enabled_mcp_servers == ()
    assert program.execution_policy.mcp_tool_allowlist == ()


@pytest.mark.parametrize(
    "authorized_checks",
    [
        ("nuclei",),
        ("sql_injection",),
        ("security_headers", "security_headers"),
    ],
)
def test_guided_profile_rejects_unimplemented_or_duplicate_checks(authorized_checks) -> None:
    with pytest.raises(ValueError):
        build_passive_program(
            target="https://app.example.test/",
            rules_url="https://example.test/security/rules",
            rules_summary="Written rules permit the selected checks on this exact host.",
            operator="researcher",
            all_paths=True,
            authorized_checks=authorized_checks,
        )


@pytest.mark.parametrize(
    "target",
    [
        "https://app.example.test/?token=secret",
        "https://app.example.test/admin",
        "https://user:password@app.example.test/",
        "ftp://app.example.test/",
    ],
)
def test_guided_profile_rejects_ambiguous_target(target: str) -> None:
    with pytest.raises(ValueError):
        build_passive_program(
            target=target,
            rules_url="https://example.test/security/rules",
            rules_summary="Passive crawling is permitted.",
            operator="researcher",
            all_paths=True,
        )


def test_guided_profile_requires_rules_reference_and_never_overwrites(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        build_passive_program(
            target="https://app.example.test/",
            rules_url="http://example.test/security/rules",
            rules_summary="Passive crawling is permitted.",
            operator="researcher",
            all_paths=True,
        )
    program = build_passive_program(
        target="https://app.example.test/",
        rules_url="https://example.test/security/rules",
        rules_summary="Passive crawling is permitted.",
        operator="researcher",
        all_paths=True,
    )
    path = tmp_path / "app-example-test.yaml"
    save_program_profile(program, path)
    with pytest.raises(FileExistsError):
        save_program_profile(program, path)


def test_program_create_cli_writes_only_local_profile(tmp_path: Path, monkeypatch) -> None:
    from typer.testing import CliRunner

    from prometheus.cli import app

    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(
        app,
        [
            "program",
            "create",
            "--target",
            "https://app.example.test/",
            "--rules-url",
            "https://example.test/security/rules",
            "--rules-summary",
            "Passive crawling is permitted on this host.",
            "--operator",
            "researcher",
            "--all-paths",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "Scope hash:" in result.output
    assert "Execution policy hash:" in result.output
    assert "Next: prometheus program validate" in result.output
    assert ".venv" not in result.output
    assert "No network request" in result.output
    assert (tmp_path / "state" / "programs" / "app-example-test.yaml").exists()
    assert not (tmp_path / "state" / "prometheus.sqlite3").exists()


def test_program_create_guided_prompts_for_full_host_scope(tmp_path: Path, monkeypatch) -> None:
    from typer.testing import CliRunner

    from prometheus.cli import app

    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(
        app,
        ["program", "create"],
        input=(
            "https://app.example.test/\n"
            "https://example.test/security/rules\n"
            "Passive collection is allowed on this host.\n"
            "researcher\n"
            "y\n"
            "\n"
        ),
    )
    assert result.exit_code == 0, result.output
    assert "assessment start" in result.output
    assert "recon run" in result.output
    assert (tmp_path / "state" / "programs" / "app-example-test.yaml").exists()


def test_guided_profile_requires_explicit_path_choice_and_honors_exclusion() -> None:
    fields = {
        "target": "https://app.example.test/",
        "rules_url": "https://example.test/security/rules",
        "rules_summary": "Passive crawling is permitted only under /shop/.",
        "operator": "researcher",
    }
    with pytest.raises(ValueError, match="path"):
        build_passive_program(**fields)

    program = build_passive_program(
        **fields,
        allowed_paths=("/shop/*",),
        excluded_paths=("/shop/checkout*",),
    )
    snapshot = create_run_snapshot(program)
    assert snapshot.check_url("https://app.example.test/shop/catalog")
    with pytest.raises(ValueError):
        snapshot.check_url("https://app.example.test/admin")
    with pytest.raises(ValueError):
        snapshot.check_url("https://app.example.test/shop/checkout")


def test_path_limited_cli_prints_an_in_scope_start_url(tmp_path: Path, monkeypatch) -> None:
    from typer.testing import CliRunner

    from prometheus.cli import app

    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(
        app,
        [
            "program",
            "create",
            "--target",
            "https://app.example.test/",
            "--rules-url",
            "https://example.test/security/rules",
            "--rules-summary",
            "Only the shop path may be crawled.",
            "--operator",
            "researcher",
            "--allowed-paths",
            "/shop/*",
            "--start-url",
            "https://app.example.test/shop/",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "https://app.example.test/shop/" in result.output

    denied = CliRunner().invoke(
        app,
        [
            "program",
            "create",
            "--target",
            "https://other.example.test/",
            "--rules-url",
            "https://example.test/security/rules",
            "--rules-summary",
            "Only the shop path may be crawled.",
            "--operator",
            "researcher",
            "--allowed-paths",
            "/shop/*",
            "--start-url",
            "https://other.example.test/admin",
        ],
    )
    assert denied.exit_code == 2
    assert not (tmp_path / "state" / "programs" / "other-example-test.yaml").exists()
