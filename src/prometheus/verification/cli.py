# SPDX-License-Identifier: AGPL-3.0-only
"""`prometheus verify` commands for native, policy-gated vulnerability checks."""

from __future__ import annotations

import json
from pathlib import Path

import typer

from prometheus.config import load_app_config, load_program_config
from prometheus.scope import create_run_snapshot
from prometheus.verification.contracts import CONTRACTS
from prometheus.verification.engine import (
    VerificationEngine,
    resolve_callback,
    resolve_identities,
)
from prometheus.verification.models import ProbeContext


def _read(path: Path | None) -> str | None:
    if path is None:
        return None
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise typer.BadParameter(f"could not read {path}: {exc}") from exc


def register_verification_commands(app: typer.Typer, console) -> None:
    verify = typer.Typer(help="Run deterministic, policy-gated verification for one skill class.")
    app.add_typer(verify, name="verify")

    @verify.command("list")
    def list_contracts(
        config: Path | None = typer.Option(None, "--config"),
        json_output: bool = typer.Option(False, "--json"),
    ):
        """List every skill contract, its validator, required inputs and enable state."""
        try:
            cfg = load_app_config(config) if config else load_app_config()
        except (OSError, ValueError) as exc:
            console.print(f"Configuration could not be loaded ({type(exc).__name__}).", markup=False)
            raise typer.Exit(1) from exc
        enabled = set(cfg.verification.enabled_skills)
        rows = [
            {
                "skill_id": contract.skill_id,
                "validator_id": contract.validator_id,
                "kind": contract.kind,
                "methods": list(contract.methods),
                "required": list(contract.required),
                "enabled": contract.skill_id in enabled,
            }
            for contract in sorted(CONTRACTS.values(), key=lambda item: item.skill_id)
        ]
        if json_output:
            console.print(json.dumps(rows, indent=2), markup=False, soft_wrap=True, highlight=False)
            return
        for row in rows:
            state = "enabled" if row["enabled"] else "disabled"
            console.print(
                f"{row['skill_id']:26} {row['validator_id']:32} {state:8} needs: {', '.join(row['required']) or '-'}",
                markup=False,
            )

    @verify.command("run")
    def run(
        skill: str = typer.Option(..., "--skill", help="Skill id from `verify list`."),
        url: str = typer.Option(..., "--url", help="Authorized target URL including any query."),
        program: Path = typer.Option(
            ..., "--program", exists=True, dir_okay=False, help="Reviewed program YAML that owns the target scope."
        ),
        config: Path | None = typer.Option(None, "--config", help="Application YAML with verification policy."),
        parameter: str | None = typer.Option(None, "--parameter"),
        method: str = typer.Option("GET", "--method"),
        identity_url: list[str] = typer.Option(
            [], "--identity-url", help="Object URL for each configured identity (repeatable)."
        ),
        source_file: Path | None = typer.Option(None, "--source-file", exists=True, dir_okay=False),
        fixture_marker: str = typer.Option("", "--fixture-marker"),
        expected_field: str | None = typer.Option(None, "--expected-field"),
        reset_url: str | None = typer.Option(None, "--reset-url"),
        logout_url: str | None = typer.Option(None, "--logout-url"),
        state_steps: str = typer.Option("", "--state-steps", help="Comma-separated step URLs."),
        audit_file: Path | None = typer.Option(None, "--audit-file", exists=True, dir_okay=False),
        documented_routes: Path | None = typer.Option(None, "--documented-routes", exists=True, dir_okay=False),
        observed_routes: Path | None = typer.Option(None, "--observed-routes", exists=True, dir_okay=False),
        token_field: str = typer.Option("token", "--token-field"),
        json_output: bool = typer.Option(False, "--json"),
    ):
        """Run one skill's bounded plan and print the presence/absence verdict."""
        if skill not in CONTRACTS:
            raise typer.BadParameter(f"unknown skill {skill!r}; run `prometheus verify list`")
        try:
            app_cfg = load_app_config(config) if config else load_app_config()
            program_cfg = load_program_config(program)
            snapshot = create_run_snapshot(program_cfg)
        except (OSError, ValueError) as exc:
            console.print(f"Configuration could not be loaded ({type(exc).__name__}: {exc}).", markup=False)
            raise typer.Exit(1) from exc
        context = ProbeContext(
            skill_id=skill,
            target_url=url,
            method=method.upper(),
            parameter=parameter,
            identities=resolve_identities(app_cfg.verification),
            identity_urls=tuple(identity_url),
            callback=resolve_callback(app_cfg.verification),
            source_text=_read(source_file),
            fixture_marker=fixture_marker,
            expected_field=expected_field,
            reset_url=reset_url,
            logout_url=logout_url,
            documented_routes=tuple(
                line.strip() for line in (_read(documented_routes) or "").splitlines() if line.strip()
            ),
            observed_routes=tuple(line.strip() for line in (_read(observed_routes) or "").splitlines() if line.strip()),
            token_field=token_field,
            extra={
                "state_steps": state_steps,
                "audit_events": _read(audit_file) or "",
            },
        )
        verdict = VerificationEngine(app_cfg.verification, snapshot).run(context)
        if json_output:
            console.print(json.dumps(verdict.as_dict(), indent=2), markup=False, soft_wrap=True, highlight=False)
        else:
            console.print(f"{verdict.skill_id}: {verdict.outcome} ({verdict.confidence})", markup=False)
            console.print(verdict.rationale, markup=False)
            if verdict.missing_inputs:
                console.print("Missing authorized input: " + ", ".join(verdict.missing_inputs), markup=False)
            for observation in verdict.observations:
                status = observation.status if observation.status is not None else "error"
                console.print(
                    f"  {observation.label}: status={status} bytes={len(observation.body)} ms={observation.elapsed_ms}",
                    markup=False,
                )
        if verdict.outcome == "blocked":
            raise typer.Exit(2)
