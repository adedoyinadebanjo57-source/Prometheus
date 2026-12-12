# SPDX-License-Identifier: AGPL-3.0-only
"""Native readiness and offline evidence import through existing assessment ledgers."""

from __future__ import annotations

from dataclasses import dataclass

from prometheus.database import Database
from prometheus.engagement_ops.state import EngagementStore, digest, now
from prometheus.evidence import EvidenceLedger, EvidenceRecord
from prometheus.native.config import NativeToolsConfig
from prometheus.native.parsers import parse_output
from prometheus.native.tools import CONTRACTS, canonical_target, execution_blockers, inspect_tool
from prometheus.scope import RunScopeSnapshot
from prometheus.storage import ArtifactStore


@dataclass(frozen=True)
class NativeImportResult:
    evidence_id: str
    accepted: int
    excluded: int
    errors: int
    duplicates: int
    status: str


def _check_input(snapshot: RunScopeSnapshot, tool: str, target: str) -> str:
    target = canonical_target(tool, target)
    url = (
        target
        if CONTRACTS[tool].target_type == "http_url"
        else (snapshot.program.scope.permitted_schemes[0] + "://" + target + "/")
    )
    snapshot.check_url(url)
    return url


def _persist_output(
    database: Database,
    snapshot: RunScopeSnapshot,
    run_id: str,
    tool: str,
    content: bytes,
    *,
    target: str,
    data_root,
    pii_patterns: tuple[str, ...] = (),
    execution_metadata=None,
    related_evidence_ids=(),
) -> NativeImportResult:
    """Persist offline output or trusted execution metadata through one ledger path.

    Original potentially sensitive bytes use the existing immutable evidence
    store. The evidence record labels them restricted/unredacted; only selected,
    redacted fields reach the inventory. Same bytes/input/parser are idempotent.
    A partial failed import can be re-imported; it cannot trigger native replay.
    """
    if execution_metadata is None:
        database.require_active_assessment(run_id, snapshot)
    else:
        # Capturing an already-executed result after pause/stop grants no new
        # dispatch authority. Keep its evidence even when projection is deferred.
        EngagementStore(database, snapshot)._run(run_id)
    url = _check_input(snapshot, tool, target)
    parsed = parse_output(tool, content)
    spec = CONTRACTS[tool]
    store = EngagementStore(database, snapshot, pii_patterns=pii_patterns)
    with database.transaction() as connection:
        item_count = connection.execute(
            "SELECT COUNT(*) FROM engagement_inventory WHERE run_id=? AND scope_hash=?", (run_id, snapshot.scope_hash)
        ).fetchone()[0]
    if item_count + len(parsed.observations) * 3 + 1 > store.MAX_ROWS:
        store.gap(run_id, "native_import", "Native import would exceed the bounded inventory; narrow the input")
        raise ValueError("Native import exceeds inventory limit")
    content_hash = ArtifactStore.content_hash(content)
    # Case/trailing-dot differences in an equivalent input must not duplicate
    # evidence or inventory after restart. Hash the already canonical input.
    identity = digest((run_id, snapshot.scope_hash, tool, url, content_hash, spec.parser_version))
    if execution_metadata is not None:
        identity = digest((identity, execution_metadata))
    evidence_id = "native-import-" + identity
    source = f"{'native_execution' if execution_metadata is not None else 'native_import'}:{evidence_id}"
    evidence = EvidenceRecord(
        evidence_id=evidence_id,
        run_id=run_id,
        scope_hash=snapshot.scope_hash,
        kind="tool_output",
        epistemic_state="observed",
        source_reference=source,
        tool_name=tool,
        tool_version=execution_metadata.get("version") if execution_metadata else None,
        capture_method=(
            "system_native_scoped_http"
            if execution_metadata and execution_metadata.get("execution_host") == "system"
            else "network_disabled_native_host"
            if execution_metadata is not None
            else "operator_supplied_offline_output_unverified_execution"
        ),
        content_hash=content_hash,
        redaction_status="restricted_unredacted",
        related_evidence_ids=tuple(related_evidence_ids),
        excerpt="Native observation only; no finding verified"
        if execution_metadata is not None
        else "Operator-supplied output; tool execution, version and outbound scope are not verified",
    )
    artifacts = ArtifactStore(data_root, snapshot.program.program_id, run_id)
    path, _ = artifacts.save_raw(content, "application/json")
    display_url = store._display_url(url)
    artifact_id, _ = database.save_artifact(
        run_id=run_id,
        scope_hash=snapshot.scope_hash,
        request_id=None,
        content_hash=content_hash,
        storage_path=path,
        media_type="application/json",
        size_bytes=len(content),
        source_url=display_url,
        normalized_url=display_url,
        parent_artifact_id=None,
        discovery_method="native_execution" if execution_metadata is not None else "native_offline_import",
        depth=0,
    )
    evidence = evidence.model_copy(update={"source_artifact_id": artifact_id, "artifact_hash": content_hash})
    with database.transaction() as connection:
        existing = connection.execute(
            "SELECT record_json FROM evidence WHERE evidence_id=? AND run_id=? AND scope_hash=?",
            (evidence_id, run_id, snapshot.scope_hash),
        ).fetchone()
        if existing is None:
            EvidenceLedger(database).add(evidence, source_bytes=content, _connection=connection)
        else:
            prior = EvidenceRecord.model_validate_json(existing[0])
            if prior.content_hash != content_hash or prior.source_artifact_id != artifact_id:
                raise ValueError("Existing native import evidence has inconsistent provenance")
    accepted = excluded = 0
    projection_active = store._run(run_id)["status"] == "active"
    if execution_metadata is not None and not projection_active:
        store.gap(run_id, source, "Native result captured after pause/stop; inventory projection requires review")
    for observation in parsed.observations if projection_active else ():
        if execution_metadata is not None:
            observation = {**observation, "execution_status": execution_metadata["status"]}
        if store.admit_native_observation(run_id, observation, evidence_id, source):
            accepted += 1
        else:
            excluded += 1
    for error in parsed.errors:
        store.gap(run_id, source, error)
    status = "parsing_error" if parsed.errors else "empty_result" if not parsed.observations else "imported_unverified"
    store._put(
        run_id,
        "observation",
        (source, "receipt"),
        {
            "source": source,
            "tool": tool,
            "parser_version": spec.parser_version,
            "evidence_ids": [evidence_id],
            "content_hash": content_hash,
            "input_hash": digest(url),
            "status": status,
            "accepted": accepted,
            "excluded": excluded,
            "parse_errors": len(parsed.errors),
            "duplicates": parsed.duplicates,
            "policy_hash": snapshot.policy_hash,
            "observed_at": now(),
            "execution_status": execution_metadata["status"]
            if execution_metadata is not None
            else "not_executed_by_prometheus",
            "execution_metadata": execution_metadata,
            "epistemic_state": "unverified",
        },
    )
    return NativeImportResult(evidence_id, accepted, excluded, len(parsed.errors), parsed.duplicates, status)


def import_native_output(
    database: Database,
    snapshot: RunScopeSnapshot,
    run_id: str,
    tool: str,
    content: bytes,
    *,
    target: str,
    data_root,
    pii_patterns: tuple[str, ...] = (),
) -> NativeImportResult:
    """Explicit offline import; cannot supply or forge native execution metadata."""
    return _persist_output(
        database, snapshot, run_id, tool, content, target=target, data_root=data_root, pii_patterns=pii_patterns
    )


@dataclass(frozen=True)
class NativeExecutionResult:
    status: str
    reason: str
    evidence_ids: tuple[str, ...]
    request_count: int


class NativeReconService:
    """Contribute exact optional native choices to the existing planner/journal.

    A disabled/missing/unreviewed mapping emits gaps only. HTTPx uses a pinned
    system executable on owned loopback fixtures, or an explicitly configured
    optional container, with exact frozen permission and the existing transport.
    """

    def __init__(
        self,
        database: Database,
        snapshot: RunScopeSnapshot,
        run_id: str,
        config: NativeToolsConfig,
        *,
        data_root="recon_data",
        cancelled=None,
    ):
        self.database, self.snapshot, self.run_id, self.config = database, snapshot, run_id, config
        self.data_root, self.cancelled = data_root, cancelled or (lambda: False)
        self._identities = {}

    def readiness_gaps(self) -> list[str]:
        """No executable probing during reasoning; unavailable tools stay hidden."""
        self.database.require_active_assessment(self.run_id, self.snapshot)
        return [
            f"{spec.capability}: unavailable; Phase 16 native egress and exact policy contract pending"
            for spec in CONTRACTS.values()
        ]

    def _host(self, tool, settings):
        """Use the installed system executable unless an optional container is enabled."""
        if self.config.host.enabled:
            from prometheus.native.host import NativeContainerHost

            return NativeContainerHost(self.config.host), settings.container_sha256
        from prometheus.native.system import NativeSystemHost

        return NativeSystemHost(tool, settings), settings.sha256

    def available_choices(self, view, *, start=1, maximum=8):
        """Offer only an exact permitted HTTPx/image/binary/origin contract."""
        import ipaddress
        from urllib.parse import urlsplit

        from prometheus.engagement_ops.planner import CapabilityChoice
        from prometheus.policy import PolicyEngine

        self.database.require_active_assessment(self.run_id, self.snapshot)
        choices, gaps = [], []
        prior = {r["action_fingerprint"] for r in view.cycles if r["action_fingerprint"]}
        for tool, spec in CONTRACTS.items():
            settings = getattr(self.config, tool)
            if not settings.enabled:
                continue
            pin = settings.container_sha256 if self.config.host.enabled else settings.sha256
            if tool != "httpx" or not pin:
                gaps.append(f"{spec.capability}: reviewed native execution host/mapping is unavailable")
                continue
            host, pin = self._host(tool, settings)
            for endpoint in view.endpoints:
                target = endpoint["url"]
                parts = urlsplit(target)
                if parts.scheme != "http" or parts.query:
                    continue
                if "REDACTED" in target:
                    gaps.append(
                        f"{spec.capability}: privacy-redacted endpoint cannot supply an exact executable target"
                    )
                    continue
                # The first reviewed host contract uses literal addresses; the
                # tool has no independent DNS path inside network-none.
                try:
                    address = ipaddress.ip_address(parts.hostname)
                except ValueError:
                    continue
                if not self.config.host.enabled and (
                    not address.is_loopback or parts.hostname not in self.snapshot.program.scope.private_lab_hosts
                ):
                    gaps.append(f"{spec.capability}: system execution for this network context remains unreviewed")
                    continue
                decision = PolicyEngine(self.snapshot).evaluate(
                    tool_name=spec.capability,
                    action_class=spec.activity_class,
                    target_url=target,
                    method="GET",
                    request_budget_cost=settings.maximum_requests,
                )
                if not decision.allowed or self.snapshot.program.execution_policy.individual_action_approval:
                    gaps.append(f"{spec.capability}: not permitted by the exact frozen native policy")
                    break
                try:
                    if tool not in self._identities:
                        inspected = host.run(tool, settings, cancelled=self.cancelled)
                        if inspected.status != "inspected" or not inspected.cleanup_confirmed:
                            raise ValueError("Native installed-version inspection did not complete")
                        self._identities[tool] = inspected
                    context = digest((host.context_hash(pin), self.snapshot.scope_hash))
                    refs = tuple(
                        "observation:" + o["id"] for o in view.observations if o.get("endpoint_id") == endpoint["id"]
                    )[:1]
                    if not refs:
                        continue
                    choice = CapabilityChoice(
                        start + len(choices),
                        spec.capability,
                        None,
                        refs,
                        {"target": target, "execution_context": context},
                        settings.maximum_requests,
                        native_tool=tool,
                        activity_class=spec.activity_class,
                        schema_hash=context,
                    )
                    if choice.fingerprint(self.snapshot) not in prior:
                        choices.append(choice)
                    if len(choices) >= maximum:
                        return choices, gaps
                except (OSError, ValueError):
                    gaps.append(
                        f"{spec.capability}: configured system executable or optional host contract is unavailable"
                    )
                    break
        return choices, gaps

    def execute(self, tool: str, arguments: dict, *, cycle_id=None, cancelled=None) -> NativeExecutionResult:
        """Reject pending native execution and persist the actual policy decision."""
        self.database.require_active_assessment(self.run_id, self.snapshot)
        original_cancelled = cancelled or self.cancelled

        def operation_cancelled():
            if original_cancelled():
                return True
            try:
                self.database.require_active_assessment(self.run_id, self.snapshot)
            except ValueError:
                return True
            return False

        if operation_cancelled():
            raise ValueError("Native operation was cancelled before dispatch")
        if tool not in CONTRACTS or set(arguments) not in ({"target"}, {"target", "execution_context"}):
            raise ValueError("Unsupported native capability or arguments")
        settings = getattr(self.config, tool)
        state = inspect_tool(tool, settings)
        decision, gaps = execution_blockers(tool, settings, self.snapshot, arguments["target"], state)
        self.database.record_policy_decision(
            self.run_id, self.snapshot.scope_hash, decision, tool_version=state.version
        )
        pin = settings.container_sha256 if self.config.host.enabled else settings.sha256
        if (
            tool == "httpx"
            and decision.allowed
            and settings.enabled
            and pin
            and not self.snapshot.program.execution_policy.individual_action_approval
        ):
            from prometheus.engagement_ops.planner import operation_fingerprint
            from prometheus.native.broker import NativeHTTPBroker

            host, pin = self._host(tool, settings)
            context = digest((host.context_hash(pin), self.snapshot.scope_hash))
            if arguments.get("execution_context") != context or cycle_id is None:
                raise ValueError("Native executable context is stale or has no reserved planning cycle")
            with self.database.transaction() as connection:
                cycle = connection.execute(
                    "SELECT status,action_fingerprint FROM ai_planning_cycles WHERE cycle_id=? AND run_id=? AND scope_hash=?",
                    (cycle_id, self.run_id, self.snapshot.scope_hash),
                ).fetchone()
            if (
                cycle is None
                or cycle["status"] != "executing"
                or cycle["action_fingerprint"]
                != operation_fingerprint(self.snapshot, CONTRACTS[tool].capability, arguments)
            ):
                raise ValueError("Native dispatch does not match its claimed canonical action")
            evidence_ids = []

            def response_evidence(request_id, url, method, response):
                store = ArtifactStore(self.data_root, self.snapshot.program.program_id, self.run_id)
                path, hash_value = store.save_raw(response.content, response.headers.get("content-type"))
                display = EngagementStore(self.database, self.snapshot)._display_url(url)
                artifact, _ = self.database.save_artifact(
                    run_id=self.run_id,
                    scope_hash=self.snapshot.scope_hash,
                    request_id=request_id,
                    content_hash=hash_value,
                    storage_path=path,
                    media_type=response.headers.get("content-type"),
                    size_bytes=len(response.content),
                    source_url=display,
                    normalized_url=display,
                    parent_artifact_id=None,
                    discovery_method="native_http_broker",
                    depth=0,
                )
                ev = EvidenceRecord(
                    run_id=self.run_id,
                    scope_hash=self.snapshot.scope_hash,
                    kind="http_response",
                    epistemic_state="observed",
                    request_id=request_id,
                    source_reference="native-http-broker:" + request_id,
                    source_artifact_id=artifact,
                    artifact_hash=hash_value,
                    content_hash=hash_value,
                    capture_method="native_scoped_http_broker",
                    tool_name=CONTRACTS[tool].capability,
                    redaction_status="restricted_unredacted",
                )
                EvidenceLedger(self.database).add(ev, source_bytes=response.content)
                evidence_ids.append(ev.evidence_id)

            broker = NativeHTTPBroker(
                self.database,
                self.snapshot,
                self.run_id,
                CONTRACTS[tool].capability,
                arguments["target"],
                maximum_requests=settings.maximum_requests,
                cancelled=self.cancelled,
                on_response=response_evidence,
            )
            broker.cancelled = operation_cancelled
            try:
                result = host.run(
                    tool, settings, target=arguments["target"], broker=broker, cancelled=operation_cancelled
                )
            finally:
                broker.close()
            if result.stderr:
                artifacts = ArtifactStore(self.data_root, self.snapshot.program.program_id, self.run_id)
                error_path, error_hash = artifacts.save_raw(result.stderr, "application/octet-stream")
                display = EngagementStore(self.database, self.snapshot)._display_url(arguments["target"])
                error_artifact, _ = self.database.save_artifact(
                    run_id=self.run_id,
                    scope_hash=self.snapshot.scope_hash,
                    request_id=None,
                    content_hash=error_hash,
                    storage_path=error_path,
                    media_type="application/octet-stream",
                    size_bytes=len(result.stderr),
                    source_url=display,
                    normalized_url=display,
                    parent_artifact_id=None,
                    discovery_method="native_stderr",
                    depth=0,
                )
                error_evidence = EvidenceRecord(
                    run_id=self.run_id,
                    scope_hash=self.snapshot.scope_hash,
                    kind="tool_output",
                    epistemic_state="observed",
                    source_reference="native-stderr:" + cycle_id,
                    source_artifact_id=error_artifact,
                    artifact_hash=error_hash,
                    content_hash=error_hash,
                    capture_method="native_stderr_bounded",
                    tool_name=tool,
                    tool_version=result.version,
                    redaction_status="restricted_unredacted",
                )
                EvidenceLedger(self.database).add(error_evidence, source_bytes=result.stderr)
                evidence_ids.append(error_evidence.evidence_id)
            metadata = {
                "cycle_id": cycle_id,
                "status": result.status,
                "image_id": result.image_id,
                "execution_host": "container" if self.config.host.enabled else "system",
                "binary_sha256": result.binary_sha256,
                "version": result.version,
                "duration_ms": result.duration_ms,
                "cleanup_confirmed": result.cleanup_confirmed,
                "request_count": result.request_count,
                "execution_context": context,
                "error_category": result.error_category,
                "exit_code": result.exit_code,
            }
            imported = _persist_output(
                self.database,
                self.snapshot,
                self.run_id,
                tool,
                result.output,
                target=arguments["target"],
                data_root=self.data_root,
                execution_metadata=metadata,
                related_evidence_ids=evidence_ids,
            )
            evidence_ids.append(imported.evidence_id)
            status = (
                "completed"
                if result.status == "completed" and not imported.errors and not operation_cancelled()
                else "needs_review"
            )
            return NativeExecutionResult(
                status,
                "Native observation and scoped HTTP evidence recorded"
                if status == "completed"
                else "Native execution failed, was interrupted or produced unsupported output; review required",
                tuple(evidence_ids),
                result.request_count,
            )
        EngagementStore(self.database, self.snapshot).gap(self.run_id, CONTRACTS[tool].capability, "; ".join(gaps))
        raise ValueError("Native tool unavailable: execution contract is pending; core application remains operational")
