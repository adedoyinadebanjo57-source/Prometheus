# SPDX-License-Identifier: AGPL-3.0-only
"""Run the same Typer CLI as the installed ``prometheus`` entry point."""

from prometheus.cli import run

if __name__ == "__main__":
    run()
