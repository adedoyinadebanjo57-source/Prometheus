# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import json
from types import SimpleNamespace

import httpx
import pytest
from typer.testing import CliRunner

from prometheus.cli import app
from prometheus.config import load_app_config, load_program_config
from prometheus.database import Database
from prometheus.intelligence.target import TargetIntelligenceBuilder
from prometheus.payload_synthesis import PayloadSynthesizer
from prometheus.scope import create_run_snapshot
from prometheus.validators import CustomOperatorProbeValidator
from prometheus.workflow import ApprovalError, ApprovalWorkflow
from tests.test_workflow import _install_mock_client


def _setup_tier2(tmp_path, *, custom_enabled: bool = True, individual_action_approval: bool = False):
    program = load_program_config("config/programs/example-program.yaml")
    program = program.model_copy(
        update={
            "activity": program.activity.model_copy(
                update={"permitted_classes": ("passive_collection", "low_impact_validation", "active_validation")}
            ),
            "execution_policy": program.execution_policy.model_copy(
                update={
                    "individual_action_approval": individual_action_approval,
                    "tools": program.execution_policy.tools.model_copy(
                        update={"custom_payload_validation": custom_enabled}
                    ),
                }
            ),
        }
    )
    snapshot = create_run_snapshot(program)
    db = Database(tmp_path / "tier2.sqlite3")
    run_id = db.create_run(snapshot)
    db.activate_assessment(
        run_id,
        snapshot,
        operator_identity_label="tier2-tester",
        confirmed_scope_hash=snapshot.scope_hash,
        confirmed_policy_hash=snapshot.policy_hash,
    )
    return db, snapshot, run_id


def test_payload_synthesizer_filters_unsafe_and_out_of_scope_proposals(tmp_path) -> None:
    db, snapshot, run_id = _setup_tier2(tmp_path, custom_enabled=True, individual_action_approval=False)
    try:
        db.save_endpoint(
            run_id=run_id,
            scope_hash=snapshot.scope_hash,
            source_artifact_id=None,
            source_url="https://app.example.test/",
            url="https://app.example.test/api/orders",
            path="/api/orders",
            method="POST",
            parameter_names=("account_id", "amount"),
            discovery_method="crawl",
            confidence="high",
        )
        dossier = TargetIntelligenceBuilder(db, data_root=tmp_path / "recon_data").build(run_id)

        class FakeOllama:
            def __init__(self) -> None:
                self.models_called: list[str] = []

            def chat(self, model, _messages, **_kwargs):
                self.models_called.append(model)
                payload = {
                    "proposals": [
                        {
                            "method": "POST",
                            "target_url": "https://app.example.test/api/orders",
                            "headers": [{"name": "X-Requested-With", "value": "XMLHttpRequest"}],
                            "body_text": '{"account_id": 99999, "amount": 1}',
                            "body_content_type": "application/json",
                            "vulnerability_type": "IDOR_BOLA",
                            "purpose": "Check whether another account_id returns order details.",
                            "expected_impact": "Detects cross-tenant object read without modifying production data.",
                            "risk": "One bounded POST probe on a scoped JSON API.",
                            "expected_signal": "HTTP 200 vs 403 structural difference.",
                        },
                        {
                            "method": "GET",
                            "target_url": "https://evil.example.org/steal",
                            "headers": [],
                            "body_text": None,
                            "body_content_type": None,
                            "vulnerability_type": "SSRF",
                            "purpose": "Out of scope host check.",
                            "expected_impact": "None",
                            "risk": "Out of scope",
                            "expected_signal": "None",
                        },
                        {
                            "method": "POST",
                            "target_url": "https://app.example.test/api/orders",
                            "headers": [],
                            "body_text": '{"query": "1; DROP TABLE users;--"}',
                            "body_content_type": "application/json",
                            "vulnerability_type": "SQLI",
                            "purpose": "Destructive SQL attempt.",
                            "expected_impact": "Destructive",
                            "risk": "High",
                            "expected_signal": "Error",
                        },
                    ],
                    "notes": "Mixed proposal set for preflight filtering.",
                }
                return SimpleNamespace(content=json.dumps(payload))

        cfg = load_app_config()
        cfg = cfg.model_copy(
            update={
                "models": cfg.models.model_copy(
                    update={"chat": cfg.models.chat.model_copy(update={"specialist": "whiterabbitneo:8b"})}
                )
            }
        )
        fake_ollama = FakeOllama()
        synth = PayloadSynthesizer(fake_ollama, cfg)
        plan = synth.synthesize(snapshot, dossier)

        assert fake_ollama.models_called == ["whiterabbitneo:8b"]
        assert len(plan.accepted) == 1
        assert len(plan.rejected_reasons) == 2
        assert plan.accepted[0].target_url == "https://app.example.test/api/orders"

        # Tier 2 custom probes MUST await explicit operator approval even when
        # individual_action_approval=False for routine Tier 1 probes.
        preview = synth.propose_to_workflow(db, snapshot, run_id, plan.accepted[0])
        assert preview.validator_id == "custom_operator_probe_v1"
        # A confirmed engagement confirms scope and policy only; it is never an
        # ActionPreview approval for a synthesized payload.
        from prometheus.engagement import create_engagement

        engagement = create_engagement(
            snapshot.program, "tier2-engagement", operator="tester", confirm=True, root=tmp_path / "engagements"
        )
        assert engagement.snapshot.policy_hash == snapshot.policy_hash
        with db.transaction() as conn:
            row = conn.execute(
                "SELECT status FROM workflow_actions WHERE action_id=?",
                (preview.action_id,),
            ).fetchone()
        assert row["status"] == "awaiting_approval"

        wf = ApprovalWorkflow(db, validator=CustomOperatorProbeValidator())
        with pytest.raises(ApprovalError):
            wf.execute(preview.action_id, snapshot=snapshot)
    finally:
        db.close()


def test_tier2_custom_probe_executes_only_after_explicit_approval(tmp_path, monkeypatch) -> None:
    db, snapshot, run_id = _setup_tier2(tmp_path, custom_enabled=True, individual_action_approval=False)
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, str(request.url), request.content.decode("utf-8")))
        return httpx.Response(
            200,
            headers={"content-type": "application/json"},
            content=b'{"order_id": 99999, "status": "ok"}',
        )

    _install_mock_client(monkeypatch, handler)
    try:
        synth = PayloadSynthesizer(None, load_app_config())
        from prometheus.payload_synthesis import PayloadProposal

        proposal = PayloadProposal(
            method="POST",
            target_url="https://app.example.test/api/orders",
            headers=(),
            body_text='{"account_id": 99999}',
            body_content_type="application/json",
            vulnerability_type="IDOR_BOLA",
            purpose="Test boundary with synthetic order payload.",
            expected_impact="Reads one synthetic record if authorization is missing.",
            risk="One operator-approved JSON POST.",
            expected_signal="200 JSON payload returned.",
        )
        preview = synth.propose_to_workflow(db, snapshot, run_id, proposal)
        wf = ApprovalWorkflow(db, validator=CustomOperatorProbeValidator())
        approval_id = wf.approve(
            preview.action_id,
            operator_identity_label="human-op",
            rationale="Reviewed JSON body and confirmed in-scope lab endpoint.",
        )
        result = wf.execute(preview.action_id, approval_id, snapshot=snapshot, operator_identity_label="human-op")
        assert result.status == "test_attempted", f"blocked: {result.stop_reason}"
        assert result.response_status == 200
        assert len(seen) == 1
        assert seen[0][0] == "POST"
        assert '"account_id": 99999' in seen[0][2]
    finally:
        db.close()


def test_tier2_blocked_when_custom_payload_switch_is_disabled(tmp_path) -> None:
    db, snapshot, run_id = _setup_tier2(tmp_path, custom_enabled=False)
    try:
        dossier = TargetIntelligenceBuilder(db, data_root=tmp_path / "recon_data").build(run_id)
        synth = PayloadSynthesizer(None, load_app_config())
        with pytest.raises(ValueError, match="custom_payload_validation"):
            synth.synthesize(snapshot, dossier)
    finally:
        db.close()


def test_tier2_cli_propose_without_execute_never_dispatches(tmp_path) -> None:
    db, snapshot, run_id = _setup_tier2(tmp_path, custom_enabled=True)
    db_path = tmp_path / "tier2.sqlite3"
    prog_path = tmp_path / "program.yaml"
    import yaml

    prog_path.write_text(
        yaml.safe_dump(snapshot.program.model_dump(mode="json"), sort_keys=False),
        encoding="utf-8",
    )
    db.close()

    class StubOllama:
        def __init__(self, *_a, **_kw) -> None:
            pass

        def chat(self, *_a, **_kw):
            return SimpleNamespace(
                content=json.dumps(
                    {
                        "proposals": [
                            {
                                "method": "GET",
                                "target_url": "https://app.example.test/api/profile?debug=1",
                                "headers": [],
                                "body_text": None,
                                "body_content_type": None,
                                "vulnerability_type": "authz_exposure",
                                "purpose": "Check debug flag on scoped endpoint.",
                                "expected_impact": "Observes whether debug fields are returned.",
                                "risk": "Single read-only GET.",
                                "expected_signal": "JSON response difference.",
                            }
                        ],
                        "notes": "Single read probe.",
                    }
                )
            )

        def close(self) -> None:
            pass

    from prometheus import cli as cli_module

    orig_client = cli_module.OllamaClient
    cli_module.OllamaClient = StubOllama  # type: ignore[assignment]
    try:
        res = CliRunner().invoke(
            app,
            [
                "action",
                "synthesize",
                "--run-id",
                run_id,
                "--program",
                str(prog_path),
                "--data-root",
                str(tmp_path / "recon_data"),
                "--database",
                str(db_path),
            ],
        )
        assert res.exit_code == 0, res.output
        assert "accepted=1" in res.output
        assert "awaiting_approval" not in res.output or "Proposal 1" in res.output
    finally:
        cli_module.OllamaClient = orig_client  # type: ignore[assignment]
