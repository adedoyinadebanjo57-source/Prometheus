# SPDX-License-Identifier: AGPL-3.0-only
"""Reconnaissance, artifact, provider, cache, and LLM persistence mixin."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta

from prometheus.redaction import redact_sensitive_text


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


class ReconStorageMixin:
    """Artifact, endpoint, cache, provider, and LLM/analysis persistence."""

    def _reserve_request_rate_slot(self, run_id: str, scope_hash: str, hostname: str, interval_seconds: float) -> float:
        """Reserve one per-run host slot and return the required wait before dispatch."""
        now = datetime.now(UTC)
        with self.transaction() as connection:
            row = connection.execute(
                """SELECT next_allowed_at FROM request_rate_limits
                   WHERE run_id=? AND scope_hash=? AND hostname=?""",
                (run_id, scope_hash, hostname),
            ).fetchone()
            if row is not None:
                next_allowed = datetime.fromisoformat(row["next_allowed_at"])
            else:
                previous = connection.execute(
                    """SELECT started_at FROM requests WHERE run_id=? AND scope_hash=?
                       AND hostname=? AND scope_decision='allowed'
                       ORDER BY started_at DESC LIMIT 1""",
                    (run_id, scope_hash, hostname),
                ).fetchone()
                next_allowed = (
                    datetime.fromisoformat(previous["started_at"]) + timedelta(seconds=interval_seconds)
                    if previous is not None
                    else now
                )
            scheduled = max(now, next_allowed)
            next_slot = datetime.fromtimestamp(scheduled.timestamp() + interval_seconds, UTC).isoformat()
            connection.execute(
                """INSERT INTO request_rate_limits(run_id, scope_hash, hostname, next_allowed_at)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(run_id, scope_hash, hostname)
                   DO UPDATE SET next_allowed_at=excluded.next_allowed_at""",
                (run_id, scope_hash, hostname, next_slot),
            )
        return max(0.0, (scheduled - now).total_seconds())

    def record_crawl_event(
        self,
        run_id: str,
        scope_hash: str,
        status: str,
        url: str,
        *,
        normalized_url: str | None = None,
        parent_url: str | None = None,
        depth: int = 0,
        discovery_method: str | None = None,
        reason: str | None = None,
    ) -> str:
        event_id = str(uuid.uuid4())
        with self.transaction() as connection:
            connection.execute(
                """INSERT INTO crawl_events(
                     event_id, run_id, scope_hash, status, url, normalized_url, parent_url,
                     depth, discovery_method, reason, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    event_id,
                    run_id,
                    scope_hash,
                    status,
                    url,
                    normalized_url,
                    parent_url,
                    depth,
                    discovery_method,
                    reason,
                    _utc_now(),
                ),
            )
        return event_id

    def save_artifact(
        self,
        *,
        run_id: str,
        scope_hash: str,
        request_id: str | None,
        content_hash: str,
        storage_path: str,
        media_type: str | None,
        size_bytes: int,
        source_url: str,
        normalized_url: str,
        parent_artifact_id: str | None,
        discovery_method: str,
        depth: int,
        retrieved_at: str | None = None,
    ) -> tuple[str, bool]:
        """Deduplicate bytes per run while preserving each retrieval as provenance."""
        artifact_id = str(uuid.uuid4())
        provenance_id = str(uuid.uuid4())
        now = retrieved_at or _utc_now()
        created = False
        with self.transaction() as connection:
            row = connection.execute(
                "SELECT artifact_id FROM artifacts WHERE run_id=? AND content_hash=?",
                (run_id, content_hash),
            ).fetchone()
            if row is None:
                connection.execute(
                    """INSERT INTO artifacts(
                         artifact_id, run_id, scope_hash, request_id, content_hash, storage_path,
                         media_type, size_bytes, retrieved_at, parent_artifact_id
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        artifact_id,
                        run_id,
                        scope_hash,
                        request_id,
                        content_hash,
                        storage_path,
                        media_type,
                        size_bytes,
                        now,
                        parent_artifact_id,
                    ),
                )
                selected_id = artifact_id
                created = True
            else:
                selected_id = row["artifact_id"]
            connection.execute(
                """INSERT OR IGNORE INTO artifact_provenance(
                     provenance_id, artifact_id, run_id, scope_hash, request_id, source_url,
                     normalized_url, parent_artifact_id, discovery_method, depth, retrieved_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    provenance_id,
                    selected_id,
                    run_id,
                    scope_hash,
                    request_id,
                    source_url,
                    normalized_url,
                    parent_artifact_id,
                    discovery_method,
                    depth,
                    now,
                ),
            )
        return selected_id, created

    def save_caido_import(
        self,
        *,
        import_id: str,
        run_id: str,
        scope_hash: str,
        project_id: str | None,
        project_name: str | None,
        har_version: str,
        source_file_name: str,
        file_hash: str,
        artifact_id: str,
        entries: tuple[dict, ...],
    ) -> None:
        """Persist sanitized HAR provenance and scope decisions without replaying traffic."""
        with self.transaction() as connection:
            connection.execute(
                """INSERT INTO caido_imports(
                     import_id, run_id, scope_hash, project_id, project_name, har_version,
                     source_file_name, file_hash, artifact_id, entry_count, imported_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    import_id,
                    run_id,
                    scope_hash,
                    project_id,
                    project_name,
                    har_version,
                    source_file_name,
                    file_hash,
                    artifact_id,
                    len(entries),
                    _utc_now(),
                ),
            )
            for entry in entries:
                connection.execute(
                    """INSERT INTO caido_entries(
                         entry_id, import_id, run_id, scope_hash, ordinal, request_id,
                         response_id, source_reference, method, url, response_status,
                         scope_decision, scope_reason, replay_eligible, replay_block_reason,
                         replay_headers_json
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        entry["entry_id"],
                        import_id,
                        run_id,
                        scope_hash,
                        entry["ordinal"],
                        entry["request_id"],
                        entry["response_id"],
                        entry["source_reference"],
                        entry["method"],
                        entry["url"],
                        entry["response_status"],
                        entry["scope_decision"],
                        entry["scope_reason"],
                        entry["replay_eligible"],
                        entry["replay_block_reason"],
                        entry["replay_headers_json"],
                    ),
                )

    def save_artifact_variant(
        self,
        *,
        artifact_id: str,
        run_id: str,
        scope_hash: str,
        variant_kind: str,
        content_hash: str,
        storage_path: str,
        size_bytes: int,
    ) -> None:
        with self.transaction() as connection:
            connection.execute(
                """INSERT OR IGNORE INTO artifact_variants(
                     variant_id, artifact_id, run_id, scope_hash, variant_kind, content_hash,
                     storage_path, size_bytes, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    str(uuid.uuid4()),
                    artifact_id,
                    run_id,
                    scope_hash,
                    variant_kind,
                    content_hash,
                    storage_path,
                    size_bytes,
                    _utc_now(),
                ),
            )

    def save_endpoint(
        self,
        *,
        run_id: str,
        scope_hash: str,
        source_artifact_id: str | None,
        source_url: str,
        url: str,
        path: str,
        method: str | None,
        parameter_names: tuple[str, ...],
        discovery_method: str,
        confidence: str,
        source_line: int | None = None,
        source_byte: int | None = None,
    ) -> None:
        with self.transaction() as connection:
            connection.execute(
                """INSERT OR IGNORE INTO endpoints(
                     endpoint_id, run_id, scope_hash, source_artifact_id, source_url, url, path,
                     method, parameter_names_json, discovery_method, confidence, source_line,
                     source_byte, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    str(uuid.uuid4()),
                    run_id,
                    scope_hash,
                    source_artifact_id,
                    source_url,
                    url,
                    path,
                    method,
                    json.dumps(parameter_names),
                    discovery_method,
                    confidence,
                    source_line,
                    source_byte,
                    _utc_now(),
                ),
            )

    def cache_get(self, scope_hash: str, normalized_url: str) -> dict | None:
        url_hash = hashlib.sha256(normalized_url.encode("utf-8")).hexdigest()
        with self._lock:
            row = self._connection.execute(
                "SELECT * FROM http_cache WHERE scope_hash=? AND normalized_url_hash=?",
                (scope_hash, url_hash),
            ).fetchone()
            if row is None or row["expires_at"] <= _utc_now():
                return None
            result = dict(row)
            result["artifact"] = dict(
                self._connection.execute(
                    "SELECT * FROM artifacts WHERE artifact_id=? AND run_id=? AND scope_hash=?",
                    (row["artifact_id"], row["artifact_run_id"], scope_hash),
                ).fetchone()
            )
            return result

    def cache_put(
        self,
        *,
        scope_hash: str,
        normalized_url: str,
        artifact_id: str,
        artifact_run_id: str,
        status_code: int,
        final_url: str,
        response_headers: dict[str, str],
        ttl_seconds: int,
    ) -> None:
        now = datetime.now(UTC)
        expiry = now + timedelta(seconds=ttl_seconds)
        url_hash = hashlib.sha256(normalized_url.encode("utf-8")).hexdigest()
        with self.transaction() as connection:
            connection.execute(
                """INSERT INTO http_cache(
                     scope_hash, normalized_url_hash, artifact_id, artifact_run_id, status_code,
                     final_url, response_headers_json, cached_at, expires_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(scope_hash, normalized_url_hash) DO UPDATE SET
                     artifact_id=excluded.artifact_id, artifact_run_id=excluded.artifact_run_id,
                     status_code=excluded.status_code, final_url=excluded.final_url,
                     response_headers_json=excluded.response_headers_json,
                     cached_at=excluded.cached_at, expires_at=excluded.expires_at""",
                (
                    scope_hash,
                    url_hash,
                    artifact_id,
                    artifact_run_id,
                    status_code,
                    final_url,
                    json.dumps(response_headers, sort_keys=True),
                    now.isoformat(),
                    expiry.isoformat(),
                ),
            )

    def begin_provider_query(self, run_id: str, scope_hash: str, provider: str, query: str) -> str:
        query_id = str(uuid.uuid4())
        with self.transaction() as connection:
            connection.execute(
                """INSERT INTO provider_queries(
                     query_id, run_id, scope_hash, provider, query, started_at, status
                   ) VALUES (?, ?, ?, ?, ?, ?, 'started')""",
                (query_id, run_id, scope_hash, provider, query, _utc_now()),
            )
        return query_id

    def finish_provider_query(
        self,
        query_id: str,
        *,
        status: str,
        result_count: int = 0,
        raw_response_json: str | None = None,
        response_headers: dict[str, str] | None = None,
        error: str | None = None,
    ) -> None:
        with self.transaction() as connection:
            connection.execute(
                """UPDATE provider_queries SET completed_at=?, status=?, result_count=?,
                     raw_response_json=?, response_headers_json=?, error=? WHERE query_id=?""",
                (
                    _utc_now(),
                    status,
                    result_count,
                    raw_response_json,
                    json.dumps(response_headers or {}, sort_keys=True),
                    error,
                    query_id,
                ),
            )

    def save_provider_results(self, query_id: str, run_id: str, scope_hash: str, rows: list[dict]) -> None:
        with self.transaction() as connection:
            for rank, item in enumerate(rows, 1):
                connection.execute(
                    """INSERT INTO provider_results(
                         result_id, query_id, run_id, scope_hash, rank, title, url, snippet,
                         repository_full_name, path, commit_sha, scope_decision, scope_reason,
                         provenance_json
                       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        str(uuid.uuid4()),
                        query_id,
                        run_id,
                        scope_hash,
                        rank,
                        item.get("title", ""),
                        item.get("url"),
                        item.get("snippet"),
                        item.get("repository_full_name"),
                        item.get("path"),
                        item.get("commit_sha"),
                        item["scope_decision"],
                        item.get("scope_reason"),
                        json.dumps(item.get("provenance", {}), sort_keys=True),
                    ),
                )

    def finish_run(self, run_id: str, status: str, reason: str | None = None) -> None:
        with self.transaction() as connection:
            connection.execute(
                "UPDATE runs SET status=?, stop_reason=?, finished_at=? WHERE run_id=?",
                (status, reason, _utc_now(), run_id),
            )

    def finish_active_assessment(self, run_id: str, *, status: str, reason: str | None = None) -> bool:
        """Finish a URL-first assessment without overwriting a concurrent stop or pause."""
        if status not in {"completed", "failed"}:
            raise ValueError("assessment terminal status must be completed or failed")
        safe_reason = " ".join(redact_sensitive_text(reason or "").split())[:1000] or None
        with self.transaction() as connection:
            changed = connection.execute(
                """UPDATE runs SET status=?, stop_reason=?, finished_at=?
                   WHERE run_id=? AND status='active'""",
                (status, safe_reason, _utc_now(), run_id),
            ).rowcount
        return changed == 1

    def record_llm_call(
        self,
        *,
        run_id: str,
        scope_hash: str,
        source_artifact_id: str | None,
        source_chunk_id: str,
        model_role: str,
        model_name: str,
        ollama_version: str | None,
        prompt_version: str,
        prompt_hash: str,
        prompt_text: str,
        request_options: dict,
        response_hash: str | None,
        response_text: str | None,
        status: str,
        attempt: int,
        prompt_tokens: int | None = None,
        completion_tokens: int | None = None,
        elapsed_ms: int | None = None,
        total_duration_ms: int | None = None,
        error: str | None = None,
    ) -> str:
        call_id = str(uuid.uuid4())
        with self.transaction() as connection:
            connection.execute(
                """INSERT INTO llm_calls(
                     call_id, run_id, scope_hash, source_artifact_id, source_chunk_id, model_role,
                     model_name, ollama_version, prompt_version, prompt_hash, prompt_text,
                     request_options_json, response_hash, response_text, status, attempt,
                     prompt_tokens, completion_tokens, elapsed_ms, total_duration_ms, error, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    call_id,
                    run_id,
                    scope_hash,
                    source_artifact_id,
                    source_chunk_id,
                    model_role,
                    model_name,
                    ollama_version,
                    prompt_version,
                    prompt_hash,
                    prompt_text,
                    json.dumps(request_options, sort_keys=True),
                    response_hash,
                    response_text,
                    status,
                    attempt,
                    prompt_tokens,
                    completion_tokens,
                    elapsed_ms,
                    total_duration_ms,
                    error,
                    _utc_now(),
                ),
            )
        return call_id

    def save_analysis_result(
        self,
        *,
        analysis_id: str,
        run_id: str,
        scope_hash: str,
        source_artifact_id: str | None,
        model_role: str | None,
        model_name: str | None,
        prompt_version: str,
        prompt_hash: str | None,
        status: str,
        result_json: str | None,
        source_chunk_ids: tuple[str, ...],
        indicator_signals: list[dict],
        skill_id: str | None = None,
        skill_version: str | None = None,
        skill_hash: str | None = None,
    ) -> None:
        with self.transaction() as connection:
            connection.execute(
                """INSERT INTO analysis_results(
                     analysis_id, run_id, scope_hash, source_artifact_id, model_role, model_name,
                     skill_id, skill_version, skill_hash, prompt_version, prompt_hash, status,
                     result_json, source_chunk_ids_json, indicator_signals_json, created_at
                   ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    analysis_id,
                    run_id,
                    scope_hash,
                    source_artifact_id,
                    model_role,
                    model_name,
                    skill_id,
                    skill_version,
                    skill_hash,
                    prompt_version,
                    prompt_hash,
                    status,
                    result_json,
                    json.dumps(source_chunk_ids),
                    json.dumps(indicator_signals, sort_keys=True),
                    _utc_now(),
                ),
            )
