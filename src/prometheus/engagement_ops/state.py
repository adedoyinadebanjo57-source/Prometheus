# SPDX-License-Identifier: AGPL-3.0-only
"""Persistent, scope-bound inventory projected from the canonical assessment ledgers."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from prometheus.database import Database
from prometheus.findings import FindingRecord
from prometheus.redaction import redact_phone_numbers, redact_sensitive_text
from prometheus.scope import RunScopeSnapshot, validate_public_addresses


def digest(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()
    ).hexdigest()


def now() -> str:
    return datetime.now(UTC).isoformat()


def safe_text(value: object, maximum: int = 1000, pii_patterns: tuple[str, ...] = ()) -> str:
    text = redact_sensitive_text(str(value), pii_patterns=pii_patterns)
    text = re.sub(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", "[REDACTED_PII]", text, flags=re.I)
    return redact_phone_numbers(text)[:maximum]


@dataclass(frozen=True)
class EngagementView:
    run_id: str
    program_name: str
    status: str
    policy_hash: str
    assets: tuple[dict, ...]
    endpoints: tuple[dict, ...]
    observations: tuple[dict, ...]
    gaps: tuple[dict, ...]
    findings: tuple[FindingRecord, ...]
    actions: tuple[dict, ...]
    cycles: tuple[dict, ...]
    state_hash: str


class EngagementStore:
    """No new source of truth for findings, execution permission or run lifecycle."""

    MAX_ROWS = 2000

    def __init__(self, database: Database, snapshot: RunScopeSnapshot, *, pii_patterns: tuple[str, ...] = ()):
        self.database, self.snapshot = database, snapshot
        self.pii_patterns = pii_patterns

    def _run(self, run_id: str):
        with self.database.transaction() as connection:
            row = connection.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if row is None or row["scope_hash"] != self.snapshot.scope_hash:
            raise ValueError("engagement does not match the frozen snapshot")
        stored = json.loads(row["snapshot_json"])
        if stored.get("scope_hash") != self.snapshot.scope_hash or stored.get(
            "program"
        ) != self.snapshot.program.model_dump(mode="json"):
            raise ValueError("engagement program differs from the frozen snapshot")
        return row

    def rows(self, table: str, run_id: str) -> list[dict]:
        # All table names are application constants, never model/user arguments.
        allowed = {
            "endpoints",
            "requests",
            "artifact_provenance",
            "evidence",
            "findings",
            "planner_steps",
            "caido_entries",
            "mcp_tool_executions",
            "ai_planning_cycles",
            "analysis_results",
            "llm_calls",
        }
        if table not in allowed:
            raise ValueError("unsupported engagement source")
        with self.database.transaction() as connection:
            return [
                dict(row)
                for row in connection.execute(
                    f"SELECT * FROM {table} WHERE run_id=? AND scope_hash=? ORDER BY rowid LIMIT ?",
                    (run_id, self.snapshot.scope_hash, self.MAX_ROWS + 1),
                )
            ]

    def _put(self, run_id: str, kind: str, identity: object, record: dict) -> str:
        item_id = digest((run_id, self.snapshot.scope_hash, kind, identity))
        data = {**record, "id": item_id}
        with self.database.transaction() as connection:
            connection.execute(
                "INSERT OR IGNORE INTO engagement_inventory VALUES (?,?,?,?,?,?)",
                (item_id, run_id, self.snapshot.scope_hash, kind, json.dumps(data, sort_keys=True), now()),
            )
        return item_id

    def gap(self, run_id: str, source: str, reason: str) -> None:
        self._put(
            run_id,
            "gap",
            (source, reason),
            {"source": source, "reason": safe_text(reason, pii_patterns=self.pii_patterns)},
        )

    def admit_native_observation(self, run_id: str, observation: dict, evidence_id: str, source: str) -> bool:
        """Admit unverified imported discovery only with same-assessment evidence.

        No DNS answer, discovered host or observed method grants permission.
        Excluded discoveries remain metadata and cannot seed executable endpoints.
        """
        self.database.require_active_assessment(run_id, self.snapshot)
        with self.database.transaction() as connection:
            evidence = connection.execute(
                "SELECT 1 FROM evidence WHERE evidence_id=? AND run_id=? AND scope_hash=?",
                (evidence_id, run_id, self.snapshot.scope_hash),
            ).fetchone()
        if evidence is None:
            raise ValueError("Native observation requires evidence from the same assessment")
        target = observation.get("url")
        if not target:
            scheme = self.snapshot.program.scope.permitted_schemes[0]
            target = f"{scheme}://{observation['host']}/"
        try:
            self.snapshot.check_url(target)
            admitted = True
        except ValueError:
            admitted = False
        # Keep exact identities only as hashes; query values and arbitrary raw
        # headers never enter the model-visible engagement projection.
        payload = dict(observation)
        if observation.get("records"):
            records = []
            for record in observation["records"]:
                record = dict(record)
                try:
                    if record["type"] in {"A", "AAAA"}:
                        validate_public_addresses(
                            observation["host"],
                            [record["value"]],
                            self.snapshot.program.scope.excluded_ip_ranges,
                            private_lab=observation["host"] in self.snapshot.program.scope.private_lab_hosts,
                        )
                        classification = "address_check_passed_not_authorized"
                    else:
                        scheme = self.snapshot.program.scope.permitted_schemes[0]
                        self.snapshot.check_url(f"{scheme}://{record['value']}/")
                        classification = "hostname_check_passed_not_authorized"
                except ValueError:
                    classification = "excluded_or_unverified_destination"
                records.append({**record, "destination_classification": classification})
            payload["records"] = records
        for key in ("url", "source_url", "original_input", "redirect_location"):
            value = payload.get(key)
            if isinstance(value, str):
                payload[key] = (
                    self._display_url(value)
                    if value.startswith(("http://", "https://"))
                    else safe_text(value, 500, self.pii_patterns)
                )

        def scrub(value):
            if isinstance(value, dict):
                return {key: scrub(item) for key, item in value.items()}
            if isinstance(value, list):
                return [scrub(item) for item in value]
            return safe_text(value, 6000, self.pii_patterns) if isinstance(value, str) else value

        payload = scrub(payload)
        payload.update(
            source=source,
            evidence_ids=[evidence_id],
            scope_classification="in_scope_observation" if admitted else "excluded",
            authorization="not_granted_by_discovery",
            observed_at=now(),
        )
        links = None
        if admitted and observation.get("url"):
            links = self._endpoint(
                run_id, observation["url"], observation.get("method"), source, observation.get("parameters", ())
            )
        elif admitted:
            # DNS observations describe a host, not an invented HTTP service.
            asset = self._put(
                run_id,
                "asset",
                ("native_host", observation["host"]),
                {
                    "host": observation["host"],
                    "origin": None,
                    "scheme": None,
                    "port": None,
                    "service": "not_observed",
                    "observed_ips": [],
                    "ip_information": "see_dns_observations",
                    "technologies": [],
                },
            )
            payload["asset_id"] = asset
        if links:
            payload.update(asset_id=links[0], endpoint_id=links[1])
        if observation.get("technologies") or observation.get("server"):
            payload["technology_observations"] = {
                "candidates": observation.get("technologies", []),
                "server": observation.get("server"),
            }
        # Timestamp changes on re-import do not manufacture a new observation.
        identity = (source, digest(observation))
        self._put(run_id, "observation", identity, payload)
        return admitted

    def _display_url(self, value: str) -> str:
        parts = urlsplit(value)
        query = urlencode([(name, "[REDACTED]") for name, _ in parse_qsl(parts.query, keep_blank_values=True)])
        path = safe_text(parts.path, 6000, self.pii_patterns)
        return urlunsplit((parts.scheme, parts.netloc, path, query, ""))

    def _endpoint(
        self, run_id: str, url: str, method: str | None, source: str, parameters=(), body_format="not_recorded"
    ) -> tuple[str, str] | None:
        try:
            normalized = self.snapshot.check_url(url)
        except ValueError:
            self.gap(run_id, source, "Observed URL is invalid or outside the frozen scope")
            return None
        parts = urlsplit(normalized.url)
        origin = f"{parts.scheme}://{parts.netloc}"
        try:
            ips = [str(ipaddress.ip_address(parts.hostname))]
        except ValueError:
            ips = []
        asset_id = self._put(
            run_id,
            "asset",
            origin,
            {
                "host": parts.hostname,
                "origin": origin,
                "scheme": parts.scheme,
                "port": parts.port or (443 if parts.scheme == "https" else 80),
                "observed_ips": ips,
                "ip_information": "literal_address" if ips else "not_recorded",
                "service": parts.scheme,
                "technologies": [],
            },
        )
        # Hash exact values rather than storing them. Unknown authentication is
        # source-specific: never merge two contexts merely because credentials
        # were deliberately omitted by the evidence/privacy layer.
        context = f"not_recorded:{source}"
        method = method or "UNKNOWN"
        names = list(dict.fromkeys((*parameters, *(key for key, _ in parse_qsl(parts.query)))))
        endpoint_id = self._put(
            run_id,
            "endpoint",
            (normalized.url, method, context, body_format),
            {
                "asset_id": asset_id,
                "url": self._display_url(normalized.url),
                "url_hash": digest(normalized.url),
                "method": method,
                "parameters": names,
                "input_location": "body" if body_format != "not_recorded" else "query_or_unspecified",
                "body_format": body_format,
                "authentication_context": context,
                "source": source,
            },
        )
        return asset_id, endpoint_id

    def refresh(self, run_id: str) -> EngagementView:
        self._run(run_id)
        self._put(
            run_id,
            "observation",
            ("assessment", self.snapshot.policy_hash),
            {
                "source": f"runs:{run_id}",
                "policy_hash": self.snapshot.policy_hash,
                "scope_hash": self.snapshot.scope_hash,
                "evidence_ids": [],
            },
        )
        evidence = self.rows("evidence", run_id)
        by_artifact: dict[str, list[str]] = {}
        by_request: dict[str, list[str]] = {}
        if len(evidence) > self.MAX_ROWS:
            self.gap(run_id, "evidence", "Inventory limit reached; additional records require a narrower view")
        for item in evidence[: self.MAX_ROWS]:
            from prometheus.evidence import EvidenceRecord

            record = EvidenceRecord.model_validate_json(item["record_json"])
            if record.run_id != run_id or record.scope_hash != self.snapshot.scope_hash:
                raise ValueError("evidence belongs to another engagement")
            self._put(
                run_id,
                "observation",
                ("evidence", record.evidence_id),
                {
                    "source": f"evidence:{record.evidence_id}",
                    "kind": record.kind,
                    "epistemic_state": record.epistemic_state,
                    "excerpt": safe_text(record.excerpt or "", 1000, self.pii_patterns),
                    "evidence_ids": [record.evidence_id],
                    "content_hash": record.content_hash,
                },
            )
            # EvidenceRecord uses source_artifact_id; the SQL projection calls
            # that column artifact_id. Read the validated canonical record.
            if record.source_artifact_id:
                by_artifact.setdefault(record.source_artifact_id, []).append(record.evidence_id)
            if record.request_id:
                by_request.setdefault(record.request_id, []).append(record.evidence_id)
        provenance = self.rows("artifact_provenance", run_id)
        # A request has no artifact column. Retrieval provenance joins captured
        # bytes to the exact scoped request, including content-deduplicated bodies.
        for item in provenance[: self.MAX_ROWS]:
            if item.get("request_id"):
                by_request.setdefault(item["request_id"], []).extend(by_artifact.get(item["artifact_id"], ()))
        sources = (
            ("endpoints", "endpoint_id", "url", "method"),
            ("requests", "request_id", "normalized_url", "method"),
            ("artifact_provenance", "provenance_id", "normalized_url", None),
            ("caido_entries", "entry_id", "url", "method"),
        )
        for table, key, url_key, method_key in sources:
            rows = provenance if table == "artifact_provenance" else self.rows(table, run_id)
            if len(rows) > self.MAX_ROWS:
                self.gap(run_id, table, "Inventory limit reached; additional records require a narrower view")
            for row in rows[: self.MAX_ROWS]:
                reference = f"{table}:{row[key]}"
                try:
                    names = json.loads(row.get("parameter_names_json") or "[]")
                    if not isinstance(names, list):
                        raise ValueError("invalid parameter names")
                    if len(names) > 100 or any(not isinstance(name, str) or not 0 < len(name) <= 200 for name in names):
                        raise ValueError("parameter metadata exceeds the supported normalization contract")
                    links = self._endpoint(
                        run_id, row[url_key], row.get(method_key) if method_key else "GET", reference, names
                    )
                    if links is None:
                        continue
                    payload = {
                        "source": reference,
                        "asset_id": links[0],
                        "endpoint_id": links[1],
                        "observed_at": row.get("started_at", row.get("created_at", row.get("retrieved_at"))),
                        "status_code": row.get("status_code", row.get("response_status")),
                        "discovery_method": row.get("discovery_method", table),
                        "scope_decision": row.get("scope_decision", "recorded"),
                        "evidence_ids": sorted(set(by_request.get(row["request_id"], ())))[:30]
                        if table == "requests"
                        else sorted(set(by_artifact.get(row.get("artifact_id") or row.get("source_artifact_id"), ())))[
                            :30
                        ],
                    }
                    if table == "requests":
                        headers = json.loads(row.get("response_headers_json") or "{}")
                        payload["content_type"] = next(
                            (
                                safe_text(value, 200, self.pii_patterns)
                                for name, value in headers.items()
                                if name.lower() == "content-type"
                            ),
                            None,
                        )
                        payload["technology_observations"] = {
                            name.lower(): safe_text(value, 100, self.pii_patterns)
                            for name, value in headers.items()
                            if name.lower() in {"server", "x-powered-by"}
                        }
                        if row.get("status_code") is not None:
                            # Presence is a recorded observation, never a security
                            # verdict. Cookies and authentication headers stay out.
                            payload["security_headers"] = {
                                "observed": True,
                                "present": {
                                    name.lower(): safe_text(value, 200, self.pii_patterns)
                                    for name, value in headers.items()
                                    if name.lower()
                                    in {
                                        "content-security-policy",
                                        "strict-transport-security",
                                        "x-content-type-options",
                                        "x-frame-options",
                                        "referrer-policy",
                                        "permissions-policy",
                                    }
                                },
                            }
                    self._put(run_id, "observation", (reference, digest(payload)), payload)
                except (ValueError, TypeError, KeyError, AttributeError):
                    self.gap(
                        run_id, reference, "Unsupported or malformed result metadata; original evidence is retained"
                    )
        # Project advisory analysis and failures without copying prompts, raw
        # responses or error strings into planning context. A negative source
        # analysis is not a verified negative security test.
        for table, key in (("analysis_results", "analysis_id"), ("llm_calls", "call_id")):
            rows = self.rows(table, run_id)
            if len(rows) > self.MAX_ROWS:
                self.gap(run_id, table, "Inventory limit reached; additional records require a narrower view")
            for row in rows[: self.MAX_ROWS]:
                reference = f"{table}:{row[key]}"
                payload = {
                    "source": reference,
                    "status": row["status"],
                    "observed_at": row["created_at"],
                    "epistemic_state": "unverified",
                    "model_role": row["model_role"],
                    "model_name": safe_text(row["model_name"] or "not_recorded", 200, self.pii_patterns),
                    "evidence_ids": by_artifact.get(row["source_artifact_id"], [])[:30],
                }
                try:
                    if table == "analysis_results" and row["status"] != "skipped":
                        from prometheus.models import AnalysisRecord

                        record = AnalysisRecord.model_validate_json(row["result_json"])
                        if (
                            record.run_id != run_id
                            or record.scope_hash != self.snapshot.scope_hash
                            or record.analysis_id != row[key]
                            or record.status != row["status"]
                            or record.source_artifact_id != row["source_artifact_id"]
                        ):
                            raise ValueError("analysis provenance differs from the engagement")
                        payload.update(
                            outcome=record.output.outcome,
                            skill_id=record.skill_id,
                            source_chunk_ids=list(record.source_chunk_ids)[:30],
                        )
                    self._put(run_id, "observation", reference, payload)
                except (ValueError, TypeError, KeyError):
                    self.gap(
                        run_id, reference, "Unsupported or malformed analysis metadata; original record is retained"
                    )
        for row in self.rows("mcp_tool_executions", run_id)[: self.MAX_ROWS]:
            self._put(
                run_id,
                "observation",
                ("mcp", row["execution_id"], row["status"]),
                {
                    "source": f"mcp_tool_executions:{row['execution_id']}",
                    "capability": f"{row['server_name']}/{row['tool_name']}",
                    "status": row["status"],
                    "evidence_ids": [row["evidence_id"]] if row["evidence_id"] else [],
                    "output_hash": row["output_hash"],
                },
            )
            self.gap(
                run_id,
                f"mcp:{row['execution_id']}",
                "Tool metadata retained; tool-specific asset/result normalization is not available",
            )
        for row in self.rows("findings", run_id)[: self.MAX_ROWS]:
            try:
                finding = FindingRecord.model_validate_json(row["record_json"])
                from prometheus.autonomous_planner import AssessmentPlanner

                target = AssessmentPlanner(self.snapshot)._target_url(finding, marker=False)
                if target:
                    method = "POST" if finding.vulnerability_type.casefold() == "sqli_post" else finding.asset.method
                    self._endpoint(
                        run_id,
                        target,
                        method,
                        f"findings:{finding.finding_id}",
                        finding.asset.parameters,
                        "application/x-www-form-urlencoded" if method == "POST" else "not_recorded",
                    )
            except ValueError:
                self.gap(run_id, "findings", "Invalid finding record retained for operator review")
        return self.read(run_id)

    def read(self, run_id: str) -> EngagementView:
        run = self._run(run_id)
        with self.database.transaction() as connection:
            items = [
                dict(row)
                for row in connection.execute(
                    "SELECT kind,record_json,created_at FROM engagement_inventory WHERE run_id=? AND scope_hash=? ORDER BY created_at,item_id",
                    (run_id, self.snapshot.scope_hash),
                )
            ]
        grouped = {
            kind: tuple(
                {**json.loads(row["record_json"]), "first_recorded_at": row["created_at"]}
                for row in items
                if row["kind"] == kind
            )
            for kind in ("asset", "endpoint", "observation", "gap")
        }
        grouped["endpoint"] = tuple(
            {**endpoint, "url": self._display_url(endpoint["url"])} for endpoint in grouped["endpoint"]
        )
        grouped["asset"] = tuple(
            {
                **asset,
                "technologies": [
                    {"source": item["source"], "headers": item["technology_observations"]}
                    for item in grouped["observation"]
                    if item.get("asset_id") == asset["id"] and item.get("technology_observations")
                ],
            }
            for asset in grouped["asset"]
        )
        findings = tuple(
            FindingRecord.model_validate_json(row["record_json"])
            for row in self.rows("findings", run_id)[: self.MAX_ROWS]
        )
        if any(
            f.run_id != run_id
            or f.scope_hash != self.snapshot.scope_hash
            or f.program_id != self.snapshot.program.program_id
            for f in findings
        ):
            raise ValueError("finding provenance differs from the engagement")
        actions = tuple(self.rows("planner_steps", run_id)[: self.MAX_ROWS])
        cycles = tuple(self.rows("ai_planning_cycles", run_id)[: self.MAX_ROWS])
        state_hash = digest(
            {
                "status": run["status"],
                "inventory": grouped,
                "findings": [f.model_dump(mode="json") for f in findings],
                "actions": actions,
            }
        )
        return EngagementView(
            run_id,
            self.snapshot.program.program_name,
            run["status"],
            self.snapshot.policy_hash,
            grouped["asset"],
            grouped["endpoint"],
            grouped["observation"],
            grouped["gap"],
            findings,
            actions,
            cycles,
            state_hash,
        )
