# SPDX-License-Identifier: AGPL-3.0-only
"""Strict HTTP broker for a network-disabled optional native execution host.

The broker reuses the production Python scope/DNS/redirect/request controls.
It is not a public proxy and accepts no client-controlled headers or bodies.
"""

from __future__ import annotations

import base64
import threading

from prometheus.database import Database
from prometheus.native.tools import CONTRACTS
from prometheus.network import ScopeAwareClient
from prometheus.policy import PolicyEngine
from prometheus.scope import RunScopeSnapshot


class NativeHTTPBroker:
    def __init__(
        self,
        database: Database,
        snapshot: RunScopeSnapshot,
        run_id: str,
        capability: str,
        target: str,
        *,
        client=None,
        maximum_requests=5,
        cancelled=None,
        on_response=None,
    ):
        if type(maximum_requests) is not int or not 1 <= maximum_requests <= 20:
            raise ValueError("Invalid native request limit")
        self.database, self.snapshot, self.run_id = database, snapshot, run_id
        self.spec = next((s for s in CONTRACTS.values() if s.capability == capability), None)
        if self.spec is None or self.spec.tool != "httpx":
            raise ValueError("Capability has no reviewed HTTP broker mapping")
        normalized = snapshot.check_url(target)
        if normalized.scheme != "http":
            raise ValueError("Native broker currently supports HTTP only; CONNECT/HTTPS is unavailable")
        self.origin = (normalized.scheme, normalized.host, normalized.port)
        self.canonical_target = normalized.url
        self.maximum_requests, self.calls, self.last_id = maximum_requests, 0, 0
        self.cancelled = cancelled or (lambda: False)
        self.on_response = on_response
        self.request_ids = []
        self.lock = threading.Lock()
        self._owns_client = client is None
        self._injected = client is not None
        if client is None:
            p = snapshot.program
            logger = database.request_observer(
                run_id,
                snapshot.scope_hash,
                maximum_requests=min(p.limits.maximum_requests, p.execution_policy.limits.max_requests_per_run),
                minimum_interval_seconds=1
                / min(p.limits.requests_per_second, p.execution_policy.limits.requests_per_host_per_second),
                policy_engine=PolicyEngine(snapshot),
                tool_name=capability,
                action_class=self.spec.activity_class,
            )

            def observe(event):
                logger(event)
                if event.stage == "completed":
                    self.request_ids.append(event.request_id)

            client = ScopeAwareClient(
                snapshot,
                request_observer=observe,
                max_redirects=0,
                requests_per_second=min(
                    p.limits.requests_per_second, p.execution_policy.limits.requests_per_host_per_second
                ),
            )
        self.client = client

    def handle(self, message: dict) -> dict:
        """Authorize each frame before I/O. Rejected frames are never forwarded."""
        with self.lock:
            if not isinstance(message, dict) or set(message) != {"id", "method", "url"}:
                raise ValueError("Unsupported native HTTP frame fields")
            identity = message["id"]
            if type(identity) is not int or identity != self.last_id + 1:
                raise ValueError("Native HTTP frame is stale or out of sequence")
            if message["method"] not in {"GET", "HEAD"}:
                raise ValueError("Native HTTP broker permits GET/HEAD without bodies only")
            url = message["url"]
            if not isinstance(url, str) or len(url) > 4096:
                raise ValueError("Invalid native target URL")
            target = self.snapshot.check_url(url)
            if (target.scheme, target.host, target.port) != self.origin:
                raise ValueError("Native HTTP request changes the canonical origin")
            if target.url != self.canonical_target:
                raise ValueError("HTTPx request expands beyond its exact canonical target")
            self.database.require_active_assessment(self.run_id, self.snapshot)
            if self.cancelled() or self.calls >= self.maximum_requests:
                raise ValueError("Native request was cancelled or its budget is exhausted")
            decision = PolicyEngine(self.snapshot).evaluate(
                tool_name=self.spec.capability,
                action_class=self.spec.activity_class,
                target_url=target.url,
                method=message["method"],
                request_budget_cost=1,
            )
            if not decision.allowed or self.snapshot.program.execution_policy.individual_action_approval:
                raise ValueError("Native request lacks the required frozen authorization")
            self.last_id = identity
            self.calls += 1
            response = self.client.request(message["method"], target.url)
            if self._injected:
                # Test-injected clients own their observer. Production gets the
                # exact request ID from the callback above, never a latest-row guess.
                with self.database.transaction() as connection:
                    row = connection.execute(
                        "SELECT request_id FROM requests WHERE run_id=? AND scope_hash=? ORDER BY rowid DESC LIMIT 1",
                        (self.run_id, self.snapshot.scope_hash),
                    ).fetchone()
                if row:
                    self.request_ids.append(row[0])
            p = self.snapshot.program
            cap = min(p.limits.maximum_response_bytes, p.execution_policy.limits.max_response_bytes)
            if len(response.content) > cap:
                raise ValueError("Native HTTP response exceeds the frozen capture limit")
            # Never forward authentication/session material to the tool. A
            # narrow response projection may make a fingerprint inconclusive.
            headers = {
                name: value
                for name, value in response.headers.items()
                if name.lower()
                in {
                    "content-type",
                    "server",
                    "x-powered-by",
                    "location",
                    "content-security-policy",
                    "x-frame-options",
                    "via",
                }
            }
            if self.on_response:
                if not self.request_ids:
                    raise ValueError("Native response has no recorded request provenance")
                self.on_response(self.request_ids[-1], target.url, message["method"], response)
            return {
                "id": identity,
                "status": response.status_code,
                "headers": headers,
                "body": base64.b64encode(response.content).decode("ascii"),
            }

    def close(self) -> None:
        if self._owns_client:
            self.client.close()
