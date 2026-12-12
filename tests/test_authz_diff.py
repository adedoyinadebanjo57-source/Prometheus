# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import httpx
import pytest
from typer.testing import CliRunner

from prometheus.authz_diff import AuthzDiffRunner, check_identity_readiness, resolve_identities
from prometheus.cli import app
from prometheus.config import load_program_config
from prometheus.database import Database
from prometheus.scope import create_run_snapshot


def _setup_authz_run(tmp_path, *, enable_auth_accounts: bool = True, enable_idor: bool = True):
    program = load_program_config("config/programs/example-program.yaml")
    program = program.model_copy(
        update={
            "activity": program.activity.model_copy(
                update={"permitted_classes": ("passive_collection", "low_impact_validation", "active_validation")}
            ),
            "execution_policy": program.execution_policy.model_copy(
                update={
                    "tools": program.execution_policy.tools.model_copy(update={"low_impact_validation": True}),
                    "vulnerability_validation": program.execution_policy.vulnerability_validation.model_copy(
                        update={
                            "authentication_test_accounts": enable_auth_accounts,
                            "idor_bola": enable_idor,
                        }
                    ),
                }
            ),
        }
    )
    snapshot = create_run_snapshot(program)
    db = Database(tmp_path / "authz.sqlite3")
    run_id = db.create_run(snapshot)
    db.activate_assessment(
        run_id,
        snapshot,
        operator_identity_label="authz-operator",
        confirmed_scope_hash=snapshot.scope_hash,
        confirmed_policy_hash=snapshot.policy_hash,
    )
    return db, snapshot, run_id


def test_identity_readiness_never_discloses_secret_values(monkeypatch) -> None:
    secret_a = "Bearer super-secret-alpha-token-999"
    report = check_identity_readiness(
        auth_a_env="PROMETHEUS_AUTH_A",
        auth_b_env="PROMETHEUS_AUTH_B",
        environ={"PROMETHEUS_AUTH_A": secret_a},
    )
    assert report.ready_count == 1
    assert report.can_run_unauth_diff is True
    assert report.can_run_cross_user_diff is False
    assert secret_a not in report.model_dump_json()

    monkeypatch.setenv("PROMETHEUS_AUTH_A", secret_a)
    monkeypatch.delenv("PROMETHEUS_AUTH_B", raising=False)
    res = CliRunner().invoke(app, ["assessment", "auth-check"])
    assert res.exit_code == 0, res.output
    assert "user_a: env=PROMETHEUS_AUTH_A (configured)" in res.output
    assert secret_a not in res.output


def test_authz_diff_flags_parity_redacts_secrets_and_keeps_findings_unverified(tmp_path) -> None:
    db, snapshot, run_id = _setup_authz_run(tmp_path)
    secret_a = "Bearer token-user-a-secret"
    secret_b = "Bearer token-user-b-secret"
    identities = resolve_identities(
        auth_a_env="A_ENV",
        auth_b_env="B_ENV",
        include_unauth=True,
        environ={"A_ENV": secret_a, "B_ENV": secret_b},
    )

    def transport_handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        path = request.url.path
        if path == "/api/invoices/101":
            # Vulnerable to cross-user BOLA, blocked for unauth
            if auth in {secret_a, secret_b}:
                return httpx.Response(
                    200,
                    headers={"content-type": "application/json"},
                    content=b'{"invoice_id": 101, "owner": "user_a", "total": 420}',
                )
            return httpx.Response(401, headers={"content-type": "application/json"}, content=b'{"error": "unauth"}')
        if path == "/api/admin/export":
            # Broken auth: even unauthenticated returns 200 matching user_a
            return httpx.Response(
                200,
                headers={"content-type": "application/json"},
                content=b'{"export_ready": true, "rows": 5}',
            )
        # Properly protected /api/private-settings
        if auth == secret_a:
            return httpx.Response(
                200,
                headers={"content-type": "application/json"},
                content=b'{"theme": "dark"}',
            )
        return httpx.Response(403, headers={"content-type": "application/json"}, content=b'{"error": "forbidden"}')

    try:
        runner = AuthzDiffRunner(
            db,
            snapshot,
            data_root=str(tmp_path / "recon_data"),
            resolver=lambda _host: ["93.184.216.34"],
            _test_transport=httpx.MockTransport(transport_handler),
        )
        result = runner.run(
            run_id,
            identities,
            candidate_urls=(
                "https://app.example.test/api/invoices/101",
                "https://app.example.test/api/admin/export",
                "https://app.example.test/api/private-settings",
                "https://outofscope.example.org/api/invoices/101",
            ),
        )
        assert result.targets_tested == 3
        assert result.requests_sent == 9
        assert any("out-of-scope" in reason for reason in result.skipped_reasons)

        kinds = {(a.target_url, a.anomaly_kind, a.compared_identity) for a in result.anomalies}
        assert ("https://app.example.test/api/invoices/101", "cross_identity_access_parity", "user_b") in kinds
        assert (
            "https://app.example.test/api/admin/export",
            "unauthenticated_access_parity",
            "unauthenticated",
        ) in kinds
        assert not any("/api/private-settings" in a.target_url for a in result.anomalies)

        with db.transaction() as conn:
            findings = conn.execute("SELECT status, record_json FROM findings WHERE run_id=?", (run_id,)).fetchall()
            assert findings
            assert all(row["status"] == "candidate" for row in findings)
            assert all(secret_a not in row["record_json"] and secret_b not in row["record_json"] for row in findings)
    finally:
        db.close()


def test_authz_diff_blocked_when_policy_disables_auth_and_idor(tmp_path) -> None:
    db, snapshot, run_id = _setup_authz_run(tmp_path, enable_auth_accounts=False, enable_idor=False)
    try:
        identities = resolve_identities(
            auth_a_env="A_ENV",
            auth_b_env=None,
            include_unauth=True,
            environ={"A_ENV": "Bearer token-a"},
        )
        runner = AuthzDiffRunner(db, snapshot)
        with pytest.raises(ValueError, match="authentication_test_accounts"):
            runner.run(run_id, identities, candidate_urls=("https://app.example.test/api/orders",))
    finally:
        db.close()
