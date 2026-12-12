# SPDX-License-Identifier: AGPL-3.0-only
import pytest
from typer.testing import CliRunner

from prometheus.cli import app
from prometheus.config import load_program_config
from prometheus.database import Database
from prometheus.scope import create_run_snapshot


def test_new_help_and_readable_state_use_existing_latest_assessment(tmp_path):
    for command in ("investigate", "state", "recover-planning"):
        result = CliRunner().invoke(app, ["assessment", command, "--help"])
        assert result.exit_code == 0, result.output
        assert "Example:" in result.output
    snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
    path = tmp_path / "fixture.sqlite3"
    with Database(path) as database:
        run = database.create_run(snapshot)
    result = CliRunner().invoke(app, ["assessment", "state", "--database", str(path)])
    assert result.exit_code == 0, result.output
    assert "Engagement:" in result.output and "created" in result.output
    assert run not in result.output


def test_investigation_cannot_activate_an_assessment_implicitly(tmp_path):
    path = tmp_path / "absent.sqlite3"
    result = CliRunner().invoke(
        app, ["assessment", "investigate", "--program", "config/programs/example-program.yaml", "--database", str(path)]
    )
    assert result.exit_code == 2
    assert "Activate" in result.output and not path.exists()


@pytest.mark.parametrize("command", ["run", "sequence"])
def test_existing_assessment_commands_delegate_only_when_ai_option_is_selected(tmp_path, monkeypatch, command):
    from prometheus import engagement_cli
    from prometheus.program_setup import build_url_scoped_program

    program = build_url_scoped_program(
        target="https://app.example.test/",
        rules_url="https://example.test/rules",
        rules_summary="Owned fixture permits the selected bounded checks.",
        operator="fixture",
        authorized_checks=("inert_marker_xss",),
    )
    snapshot = create_run_snapshot(program)
    path = tmp_path / "fixture.sqlite3"
    with Database(path) as database:
        run = database.create_run(snapshot)
        database.activate_assessment(
            run,
            snapshot,
            operator_identity_label="fixture",
            confirmed_scope_hash=snapshot.scope_hash,
            confirmed_policy_hash=snapshot.policy_hash,
        )
    profile = tmp_path / "program.json"
    profile.write_text(snapshot.program.model_dump_json(), encoding="utf-8")
    calls = []

    def execute(db, selected_snapshot, selected_run, **kwargs):
        db.require_active_assessment(selected_run, selected_snapshot)
        assert selected_snapshot.policy_hash == snapshot.policy_hash
        assert kwargs["data_root"] == tmp_path / "evidence"
        if command == "sequence":
            assert kwargs["allowed_capabilities"] == {"inert_marker_xss_v1", "sql_syntax_probe_v1"}
        calls.append(selected_run)

    monkeypatch.setattr(engagement_cli, "execute_planning", execute)
    args = [
        "assessment",
        command,
        "--program",
        str(profile),
        "--run",
        run,
        "--database",
        str(path),
        "--data-root",
        str(tmp_path / "evidence"),
        "--ai-planner",
    ]
    if command == "sequence":
        args.extend(["--sequence", "validation", "--wstg", "input_validation"])
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
    assert calls == [run]


def test_rag_helper_never_closes_caller_owned_reasoning_client(tmp_path, monkeypatch):
    import httpx

    from prometheus import cli
    from prometheus.config import load_app_config
    from prometheus.knowledge import KnowledgeError
    from prometheus.ollama import OllamaClient

    class NoIndex:
        def active_index(self):
            raise KnowledgeError("knowledge index is not built; run the knowledge index command")

    seen = []

    def service(_database, client, _config):
        seen.append(client)
        return NoIndex()

    monkeypatch.setattr(cli, "_knowledge_service", service)
    with Database(tmp_path / "owned.sqlite3") as database:
        with OllamaClient(
            load_app_config().ollama,
            _test_transport=httpx.MockTransport(lambda request: httpx.Response(200, json={"version": "fixture"})),
        ) as model:
            assert cli._planner_knowledge_retriever(database, ollama_client=model) == (None, None)
            assert seen == [model] and model.health().available
