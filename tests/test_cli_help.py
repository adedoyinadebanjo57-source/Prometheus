# SPDX-License-Identifier: AGPL-3.0-only
"""User-facing help must cover registered commands without running them."""

import shlex

import typer
from typer.testing import CliRunner

from prometheus.cli import app
from prometheus.cli_help import _is_group, _is_option, _walk_commands, example_for


def test_guided_help_explains_pdf_ingest_and_training_boundary() -> None:
    runner = CliRunner()
    overview = runner.invoke(app, ["help"])
    ingest = runner.invoke(app, ["help", "knowledge", "ingest"])
    training = runner.invoke(app, ["help", "training"])
    builtin = runner.invoke(app, ["knowledge", "ingest", "--help"])

    assert all(result.exit_code == 0 for result in (overview, ingest, training, builtin))
    assert "prometheus help knowledge ingest" in overview.output
    assert "--file *" in ingest.output
    assert "including its file extension" in ingest.output
    assert "--attribution" in ingest.output and "--license-note" in ingest.output
    assert "Convert DOCX first" in ingest.output
    assert "Saved HTML example" in ingest.output
    assert "--source-url https://docs.example.test/lesson" in " ".join(ingest.output.split())
    assert "--source-url" in builtin.output
    assert "prometheus knowledge index" in " ".join(ingest.output.split())
    assert "'prometheus train'" in training.output
    assert "do not change model weights" in " ".join(training.output.split())
    assert "Example: prometheus knowledge ingest" in builtin.output


def test_every_registered_command_has_an_option_complete_example() -> None:
    root = typer.main.get_command(app)
    commands = [(path, command) for path, command in _walk_commands(root) if not _is_group(command)]
    assert len(commands) >= 60

    for path, command in commands:
        example = example_for(path, command)
        parts = shlex.split(example)
        assert parts[: 1 + len(path)] == ["prometheus", *path]
        assert command.epilog and "Example:" in command.epilog
        flags = {flag for param in command.params if _is_option(param) for flag in param.opts}
        for part in parts[1 + len(path) :]:
            if part.startswith("--"):
                assert part in flags, (path, part)
        for param in command.params:
            if _is_option(param) and param.name != "help":
                assert param.help, (path, param.name)
                if param.required:
                    assert any(flag in parts for flag in param.opts), (path, param.name)


def test_unknown_help_topic_suggests_a_valid_group() -> None:
    result = CliRunner().invoke(app, ["help", "knowlege"])
    assert result.exit_code == 2
    assert "Did you mean: knowledge?" in result.output
