"""Owned-loopback end-to-end Prometheus acceptance fixture.

The fixture starts an in-process HTTP app, crawls it through ScopeAwareClient,
records a synthetic source-grounded candidate, runs the policy-selected
inert-marker validator, and creates a local report draft. It never leaves loopback.
"""

from __future__ import annotations

from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from prometheus.config import load_program_config
from prometheus.autonomous import AutonomousRunner
from prometheus.crawler import ReconCrawler
from prometheus.database import Database
from prometheus.findings import FindingRecord
from prometheus.reports import ReportInputs, ReportService
from prometheus.scope import create_run_snapshot
from prometheus.sqli import seed_input_candidates


class FixtureHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/robots.txt":
            body = b"User-agent: *\nAllow: /\n"
            content_type = "text/plain"
        elif self.path.startswith("/profile"):
            body = b"<html><body><p>SAFE_MARKER fixture text</p></body></html>"
            content_type = "text/html"
        elif self.path == "/":
            body = b'<html><body><a href="/profile?q=7">Profile</a></body></html>'
            content_type = "text/html"
        else:
            body = b"not found"
            content_type = "text/plain"
            self.send_response(404)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args: object) -> None:
        return


@dataclass(frozen=True, slots=True)
class FixtureSummary:
    run_status: str
    artifacts_saved: int
    attempted: int
    blocked: int
    report_ready: bool
    report_draft_status: str


def _owned_program(port: int):
    program = load_program_config("config/programs/example-program.yaml")
    scope = program.scope.model_copy(
        update={
            "in_scope_hosts": ("127.0.0.1",),
            "private_lab_hosts": ("127.0.0.1",),
            "permitted_schemes": ("http",),
            "permitted_ports": (port,),
        }
    )
    activity = program.activity.model_copy(
        update={"permitted_classes": ("passive_collection", "active_validation")}
    )
    policy = program.execution_policy.model_copy(
        update={
            "individual_action_approval": False,
            "limits": program.execution_policy.limits.model_copy(
                update={"max_requests_per_run": 20, "max_concurrency": 1}
            ),
            "vulnerability_validation": program.execution_policy.vulnerability_validation.model_copy(
                update={"xss_safe_poc": True}
            ),
        }
    )
    limits = program.limits.model_copy(
        update={"maximum_requests": 20, "concurrency": 1, "requests_per_second": 10.0}
    )
    return program.model_copy(
        update={
            "program_id": "owned-loopback-e2e",
            "program_name": "Owned loopback end-to-end fixture",
            "program_url": f"http://127.0.0.1:{port}/",
            "authorization_reference": "operator-owned loopback fixture",
            "reviewed_by": "synthetic-qa",
            "scope": scope,
            "activity": activity,
            "limits": limits,
            "execution_policy": policy,
        }
    )


def run_fixture(
    *,
    database_path: str | Path,
    data_root: str | Path,
    report_root: str | Path,
) -> FixtureSummary:
    server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
    server.daemon_threads = True
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()

    database = Database(database_path)
    try:
        program = _owned_program(server.server_port)
        snapshot = create_run_snapshot(program)
        run_id = database.create_run(snapshot)
        database.activate_assessment(
            run_id,
            snapshot,
            operator_identity_label="owned-loopback-fixture",
            confirmed_scope_hash=snapshot.scope_hash,
            confirmed_policy_hash=snapshot.policy_hash,
        )

        crawler = ReconCrawler(
            snapshot,
            database,
            data_root=data_root,
            resolver=lambda _host: ("127.0.0.1",),
            cache_ttl_seconds=0,
            maximum_queued_urls=20,
        )
        crawl = crawler.crawl(
            f"http://127.0.0.1:{server.server_port}/",
            run_id=run_id,
        )

        # Use the current deterministic discovery path. A second hand-created
        # finding for the same parameter would leave extra work after shutdown.
        seed_input_candidates(database, snapshot, run_id, data_root=data_root)
        with database.transaction() as connection:
            rows = connection.execute(
                "SELECT record_json FROM findings WHERE run_id=? AND scope_hash=? ORDER BY created_at",
                (run_id, snapshot.scope_hash),
            ).fetchall()
        discovered = [FindingRecord.model_validate_json(row[0]) for row in rows]
        candidates = [finding for finding in discovered if finding.vulnerability_type == "XSS"]
        if len(candidates) != 1:
            raise AssertionError("Owned fixture must discover exactly one XSS input candidate")
        finding = candidates[0]

        validation = AutonomousRunner(database, snapshot, data_root=data_root).run(run_id, maximum_actions=1)

        reports = ReportService(database, report_root=report_root)
        draft = reports.create_draft(
            finding.finding_id,
            inputs=ReportInputs(
                threat_model="Synthetic loopback-only review.",
                preconditions=("The owned fixture is the only target.",),
                roles=("Unauthenticated local fixture visitor",),
                test_account_labels=("Not applicable; no account was used.",),
                expected_outcomes=("The inert marker is returned as text.",),
                severity_recommendation="informational",
                severity_rationale="Synthetic fixture; no external severity claim.",
                remediation=("Use context-appropriate output encoding.",),
                limitations=("This fixture does not establish script execution.",),
            ),
        )
        status = database.transaction()

        with status as connection:
            run_status = connection.execute(
                "SELECT status FROM runs WHERE run_id=?", (run_id,)
            ).fetchone()[0]

        return FixtureSummary(
            run_status=str(run_status),
            artifacts_saved=crawl.artifacts_saved,
            attempted=validation.attempted,
            blocked=validation.blocked,
            report_ready=draft.document.readiness.ready_for_signoff,
            report_draft_status="draft",
        )
    finally:
        database.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


if __name__ == "__main__":
    from tempfile import TemporaryDirectory

    with TemporaryDirectory(prefix="prometheus-owned-e2e-") as root:
        base = Path(root)
        result = run_fixture(
            database_path=base / "owned-e2e.sqlite3",
            data_root=base / "recon_data",
            report_root=base / "reports",
        )
        print(
            "PASS: owned-loopback e2e "
            f"status={result.run_status}, artifacts={result.artifacts_saved}, "
            f"attempted={result.attempted}, blocked={result.blocked}"
        )
