# SPDX-License-Identifier: AGPL-3.0-only
import tomllib
from pathlib import Path

from typer.testing import CliRunner

from prometheus.cli import app

ROOT = Path(__file__).resolve().parents[1]


def test_prometheus_is_the_primary_cli_entry_point() -> None:
    with (ROOT / "pyproject.toml").open("rb") as handle:
        project = tomllib.load(handle)
    scripts = project["project"]["scripts"]
    assert project["project"]["name"] == "prometheus"
    assert scripts == {"prometheus": "prometheus.cli:run"}
    assert (ROOT / "src" / "prometheus" / "__main__.py").is_file()

    help_result = CliRunner().invoke(app, ["--help"])
    assert help_result.exit_code == 0
    assert "Prometheus" in help_result.output
