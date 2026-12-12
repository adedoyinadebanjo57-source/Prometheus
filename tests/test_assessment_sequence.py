"""Selection and authorization checks for the operator-chosen methodology sequence."""

import pytest
from typer.testing import CliRunner

from prometheus.assessment_sequence import build_authorized_sequence_plan, build_sequence_plan
from prometheus.cli import app
from prometheus.config import load_program_config
from prometheus.database import Database
from prometheus.program_setup import build_url_scoped_program
from prometheus.scope import create_run_snapshot


def test_full_sequence_keeps_nist_order_and_never_expands_owasp_selection() -> None:
    plan = build_sequence_plan("full", "input_validation,authorization")
    assert plan.stages == ("planning", "discovery", "analysis", "validation", "reporting")
    assert plan.selected_areas == ("authorization", "input_validation")
    assert plan.executable_areas == ("input_validation",)
    assert plan.unsupported_areas == ("authorization",)


def test_configuration_deployment_maps_to_header_observation_only() -> None:
    plan = build_sequence_plan("validation", "configuration_deployment")
    assert plan.executable_areas == ("configuration_deployment",)
    assert plan.unsupported_areas == ()


def test_unsupported_area_cannot_enable_a_validator() -> None:
    plan = build_sequence_plan("validation", "authentication")
    assert plan.executable_areas == ()
    assert plan.unsupported_areas == ("authentication",)


def test_authorized_sequence_selects_only_checks_enabled_by_frozen_policy() -> None:
    program = build_url_scoped_program(
        target="https://app.example.test/",
        rules_url="https://example.test/security/rules",
        rules_summary="Written rules permit the selected checks on this exact host.",
        operator="researcher",
        authorized_checks=("security_headers",),
    )

    plan = build_authorized_sequence_plan(program)

    assert plan.name == "authorized"
    assert plan.stages == ("planning", "discovery", "analysis", "validation", "reporting")
    assert plan.selected_areas == ("configuration_deployment", "input_validation")
    assert plan.executable_areas == ("configuration_deployment",)
    assert plan.policy_blocked_areas == ("input_validation",)
    assert "authorization" in plan.unsupported_areas


def test_authorized_sequence_has_no_active_validation_when_policy_is_passive() -> None:
    program = load_program_config("config/programs/example-program.yaml")

    plan = build_authorized_sequence_plan(program)

    assert plan.executable_areas == ()
    assert plan.policy_blocked_areas == ("configuration_deployment", "input_validation")


@pytest.mark.parametrize(
    "sequence,areas", [("unknown", "input_validation"), ("validation", "made_up"), ("validation", "")]
)
def test_invalid_sequence_or_area_fails_closed(sequence: str, areas: str) -> None:
    with pytest.raises(ValueError):
        build_sequence_plan(sequence, areas)


def test_unsupported_wstg_area_never_dispatches_a_validator(tmp_path, monkeypatch) -> None:
    program = load_program_config("config/programs/example-program.yaml")
    snapshot = create_run_snapshot(program)
    profile = tmp_path / "program.json"
    profile.write_text(program.model_dump_json(), encoding="utf-8")
    path = tmp_path / "assessment.sqlite3"
    with Database(path) as database:
        run_id = database.create_run(snapshot)
        database.activate_assessment(
            run_id,
            snapshot,
            operator_identity_label="test-operator",
            confirmed_scope_hash=snapshot.scope_hash,
            confirmed_policy_hash=snapshot.policy_hash,
        )

    def forbidden(*_args, **_kwargs):
        pytest.fail("unsupported selection must not dispatch an assessment tool")

    monkeypatch.setattr("prometheus.cli.AutonomousRunner.run", forbidden)
    result = CliRunner().invoke(
        app,
        [
            "assessment",
            "sequence",
            "--program",
            str(profile),
            "--run",
            run_id,
            "--sequence",
            "validation",
            "--wstg",
            "authentication",
            "--database",
            str(path),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "unsupported" in result.output.lower()
    with Database(path) as database:
        with database.transaction() as connection:
            assert connection.execute("SELECT COUNT(*) FROM requests WHERE run_id=?", (run_id,)).fetchone()[0] == 0


def test_sequence_refuses_inactive_assessment_before_any_operation(tmp_path, monkeypatch) -> None:
    program = load_program_config("config/programs/example-program.yaml")
    snapshot = create_run_snapshot(program)
    profile = tmp_path / "program.json"
    profile.write_text(program.model_dump_json(), encoding="utf-8")
    path = tmp_path / "assessment.sqlite3"
    with Database(path) as database:
        run_id = database.create_run(snapshot)

    def forbidden(*_args, **_kwargs):
        pytest.fail("inactive assessment must not dispatch a crawl")

    monkeypatch.setattr("prometheus.cli.ReconCrawler.crawl", forbidden)
    result = CliRunner().invoke(
        app,
        [
            "assessment",
            "sequence",
            "--program",
            str(profile),
            "--run",
            run_id,
            "--target",
            "https://app.example.test/",
            "--sequence",
            "discovery",
            "--database",
            str(path),
        ],
    )
    assert result.exit_code == 2
    assert "active assessment" in result.output.lower()


def test_sequence_defaults_to_policy_selected_workflow_without_prompt(tmp_path) -> None:
    program = load_program_config("config/programs/example-program.yaml")
    profile = tmp_path / "program.json"
    profile.write_text(program.model_dump_json(), encoding="utf-8")

    result = CliRunner().invoke(
        app,
        [
            "assessment",
            "sequence",
            "--program",
            str(profile),
            "--target",
            "https://app.example.test/",
            "--plan-only",
            "--database",
            str(tmp_path / "assessment.sqlite3"),
        ],
    )

    assert result.exit_code == 0, result.output
    assert "Sequence: authorized" in result.output
    assert "Which assessment sequence" not in result.output
    assert "Plan only: no target request" in result.output


@pytest.mark.parametrize("xss,sqli,headers", tuple(__import__("itertools").product((False, True), repeat=3)))
@pytest.mark.parametrize(
    "classes",
    [
        ("passive_collection",),
        ("passive_collection", "active_validation"),
        ("passive_collection", "low_impact_validation"),
        ("passive_collection", "active_validation", "low_impact_validation"),
    ],
)
def test_public_sequence_dispatch_matches_all_frozen_policy_combinations(
    tmp_path, monkeypatch, xss, sqli, headers, classes
):
    from types import SimpleNamespace

    from prometheus.config import ProgramConfig

    program = build_url_scoped_program(
        target="https://app.example.test/",
        rules_url="https://example.test/rules",
        rules_summary="Owned synthetic fixture; selected checks explicitly permitted.",
        operator="fixture",
        authorized_checks=("security_headers", "inert_marker_xss", "sqli"),
    )
    data = program.model_dump()
    data["activity"]["permitted_classes"] = classes
    data["execution_policy"]["vulnerability_validation"]["xss_safe_poc"] = xss
    data["execution_policy"]["vulnerability_validation"]["sqli_non_destructive"] = sqli
    data["execution_policy"]["tools"]["header_security_observation"] = headers
    program = ProgramConfig.model_validate(data)
    snapshot = create_run_snapshot(program)
    profile = tmp_path / "program.json"
    profile.write_text(program.model_dump_json(), encoding="utf-8")
    path = tmp_path / "assessment.sqlite3"
    with Database(path) as database:
        run_id = database.create_run(snapshot)
        database.activate_assessment(
            run_id,
            snapshot,
            operator_identity_label="fixture",
            confirmed_scope_hash=snapshot.scope_hash,
            confirmed_policy_hash=snapshot.policy_hash,
        )
    calls = []

    def run(self, selected_run, **kwargs):
        assert self.snapshot.policy_hash == snapshot.policy_hash
        assert self.snapshot.scope_hash == snapshot.scope_hash
        calls.append(selected_run)
        return SimpleNamespace(considered=0, attempted=0, blocked=0, skipped=(), stop_reason=None)

    monkeypatch.setattr("prometheus.cli.AutonomousRunner.run", run)
    monkeypatch.setattr("prometheus.cli._planner_knowledge_retriever", lambda _db: (None, None))
    result = CliRunner().invoke(
        app,
        [
            "assessment",
            "sequence",
            "--program",
            str(profile),
            "--run",
            run_id,
            "--sequence",
            "validation",
            "--wstg",
            "input_validation,configuration_deployment",
            "--database",
            str(path),
        ],
    )
    assert result.exit_code == 0, result.output
    enabled = ((xss or sqli) and "active_validation" in classes) or (headers and "low_impact_validation" in classes)
    assert calls == ([run_id] if enabled else [])
    if sqli and "active_validation" in classes:
        assert "SQL syntax comparison" in result.output
    if not xss:
        assert "inert-marker XSS" not in result.output
    with Database(path) as database:
        with database.transaction() as connection:
            assert connection.execute("SELECT COUNT(*) FROM requests").fetchone()[0] == 0


def test_sqli_only_public_sequence_runs_existing_validator_on_owned_mock(tmp_path, monkeypatch):
    import json
    from urllib.parse import parse_qs

    import httpx

    from prometheus.storage import ArtifactStore
    from tests.test_workflow import _install_mock_client

    program = build_url_scoped_program(
        target="https://app.example.test/",
        rules_url="https://example.test/rules",
        rules_summary="Owned SQL syntax fixture only.",
        operator="fixture",
        authorized_checks=("sqli",),
    )
    assert not program.execution_policy.vulnerability_validation.xss_safe_poc
    snapshot = create_run_snapshot(program)
    path = tmp_path / "fixture.sqlite3"
    root = tmp_path / "evidence"
    profile = tmp_path / "program.json"
    profile.write_text(program.model_dump_json(), encoding="utf-8")
    with Database(path) as database:
        run = database.create_run(snapshot)
        database.activate_assessment(
            run,
            snapshot,
            operator_identity_label="fixture",
            confirmed_scope_hash=snapshot.scope_hash,
            confirmed_policy_hash=snapshot.policy_hash,
        )
        body = b'<form method="post" action="/profile"><input name="uid"></form>'
        relative, digest = ArtifactStore(root, program.program_id, run).save_raw(body, "text/html")
        database.save_artifact(
            run_id=run,
            scope_hash=snapshot.scope_hash,
            request_id=None,
            content_hash=digest,
            storage_path=relative,
            media_type="text/html",
            size_bytes=len(body),
            source_url="https://app.example.test/login",
            normalized_url="https://app.example.test/login",
            parent_artifact_id=None,
            discovery_method="fixture",
            depth=0,
        )
    seen = []

    def respond(request):
        seen.append(request)
        assert request.method == "POST" and request.url.path == "/profile"
        value = parse_qs(request.content.decode())["uid"][0]
        return httpx.Response(
            200,
            headers={"content-type": "text/plain"},
            text=("sqlite3.OperationalError: unrecognized token" if "'" in value else "No match"),
        )

    _install_mock_client(monkeypatch, respond)
    monkeypatch.setattr("prometheus.cli._planner_knowledge_retriever", lambda _db: (None, None))
    result = CliRunner().invoke(
        app,
        [
            "assessment",
            "sequence",
            "--program",
            str(profile),
            "--run",
            run,
            "--sequence",
            "validation",
            "--wstg",
            "input_validation",
            "--max-actions",
            "3",
            "--database",
            str(path),
            "--data-root",
            str(root),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "3 tests attempted" in result.output
    assert "SQL syntax comparison" in result.output and len(seen) == 3
    with Database(path) as database:
        with database.transaction() as connection:
            steps = connection.execute("SELECT plan_json, policy_hash FROM planner_steps").fetchall()
            assert steps and all(json.loads(row[0])["tool_name"] == "sql_syntax_probe_v1" for row in steps)
            assert all(row[1] == snapshot.policy_hash for row in steps)
            assert connection.execute("SELECT COUNT(*) FROM findings WHERE status='verified'").fetchone()[0] == 0
