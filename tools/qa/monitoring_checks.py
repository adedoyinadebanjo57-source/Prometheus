# SPDX-License-Identifier: AGPL-3.0-only
"""Checks shared by the live monitor and the offline evidence audit."""
import hashlib
import json


MONITORS = (
    "server_health", "get_cache_stats", "get_telemetry",
    "display_system_metrics", "error_handling_statistics", "get_live_dashboard",
    "get_process_dashboard",
    "list_active_processes",
)
MONITOR_ROUTES = frozenset({
    "/health", "/api/cache/stats", "/api/telemetry",
    "/api/error-handling/statistics", "/api/processes/dashboard", "/api/processes/list",
})


def monitoring_only(app):
    def restricted(environ, start_response):
        if (environ.get("REQUEST_METHOD") == "GET"
                and environ.get("PATH_INFO") in MONITOR_ROUTES
                and environ.get("HTTP_HOST") in {"127.0.0.1:8888", "localhost:8888"}
                and not environ.get("QUERY_STRING")):
            return app(environ, start_response)
        start_response("403 Forbidden", [("Content-Type", "text/plain")])
        return [b"Monitoring endpoint only."]
    return restricted


def valid_result(name, envelope):
    if not isinstance(envelope, dict) or envelope.get("is_error") or envelope.get("truncated"):
        return False
    payload = envelope.get("result")
    if not isinstance(payload, dict) or payload.get("error"):
        return False
    payload = payload.get("result", payload)
    if not isinstance(payload, dict) or payload.get("error"):
        return False
    if name == "server_health":
        return payload.get("status") == "healthy"
    if name == "get_cache_stats":
        return all(type(payload.get(key)) is int and payload[key] >= 0
                   for key in ("hits", "misses"))
    if name == "get_telemetry":
        return type(payload.get("commands_executed")) is int and payload["commands_executed"] >= 0
    if name == "display_system_metrics":
        return payload.get("success") is True and isinstance(payload.get("metrics"), dict)
    if name == "error_handling_statistics":
        return payload.get("success") is True and isinstance(payload.get("statistics"), dict)
    if name in {"get_live_dashboard", "get_process_dashboard"}:
        return (type(payload.get("total_processes")) is int
                and payload["total_processes"] >= 0
                and isinstance(payload.get("processes"), list))
    if name == "list_active_processes":
        return (type(payload.get("total_count")) is int
                and payload["total_count"] >= 0
                and isinstance(payload.get("processes"), list))
    return False


def verified_monitors(db, run_id, evidence_root):
    """Return (name, fingerprint) pairs proven in the selected discovery run."""
    rows = db.execute(
        f"""SELECT x.tool_name, x.tool_schema_hash, x.output_hash, a.storage_path
           FROM mcp_tool_executions x
           JOIN mcp_tool_discoveries d USING (run_id, scope_hash, server_name, server_version, tool_name, tool_schema_hash)
           JOIN policy_decisions p USING (run_id, scope_hash, execution_id, decision_id)
           JOIN evidence e ON e.evidence_id=x.evidence_id AND e.run_id=x.run_id AND e.artifact_id=x.artifact_id
           JOIN artifacts a ON a.artifact_id=e.artifact_id AND a.run_id=x.run_id
           WHERE x.run_id=? AND x.server_name='hexstrike_mcp'
             AND x.tool_name IN ({','.join('?' for _ in MONITORS)})
             AND d.locally_enabled=1 AND d.schema_pinned=1 AND p.allowed=1 AND x.status='completed'
             AND e.kind='tool_output' AND x.output_hash=e.artifact_hash AND x.output_hash=a.content_hash""",
        (run_id, *MONITORS),
    )
    verified = set()
    root = evidence_root.resolve()
    for name, fingerprint, digest, relative in rows:
        try:
            path = (root / relative).resolve()
            if not path.is_relative_to(root):
                continue
            with path.open("rb") as stream:
                data = stream.read(1_000_001)
            if len(data) > 1_000_000 or hashlib.sha256(data).hexdigest() != digest:
                continue
            if valid_result(name, json.loads(data)):
                verified.add((name, fingerprint))
        except (OSError, ValueError, RecursionError):
            continue
    return verified
