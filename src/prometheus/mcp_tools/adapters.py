# SPDX-License-Identifier: AGPL-3.0-only
"""Server-specific Caido and HexStrike MCP target/evidence/projection adapters."""

from __future__ import annotations

import hashlib
import json
import re
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from prometheus.database import Database
from prometheus.evidence import EvidenceLedger, EvidenceRecord
from prometheus.mcp_tools.models import DiscoveredTool, MCPToolPolicy
from prometheus.scope import RunScopeSnapshot, ScopeViolation
from prometheus.storage import ArtifactStore

_CAIDO_SECRET_HEADER_NAMES = frozenset(
    {
        "authorization",
        "cookie",
        "proxy-authorization",
        "set-cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-csrf-token",
        "x-xsrf-token",
    }
)
_CAIDO_SECRET_QUERY_KEY = re.compile(
    r"(?i)(?:access|refresh)?token|authorization|password|passwd|secret|"
    r"api[-_]?key|session|credential|signature|jwt"
)


def _get_path(value: dict[str, object], path: str | None) -> object | None:
    current: object = value
    if path is None:
        return None
    for component in path.split("."):
        if not isinstance(current, dict) or component not in current:
            return None
        current = current[component]
    return current


def _is_caido_secret_query_key(key: str) -> bool:
    return bool(_CAIDO_SECRET_QUERY_KEY.search(key) or re.search(r"(?i)(?:^|[-_.])auth(?:$|[-_.])", key))


def _extract_policy_target_method(
    server_name: str,
    tool_name: str,
    rule: MCPToolPolicy,
    arguments: dict[str, object],
) -> tuple[str | None, str | None]:
    if rule.target_method_extractor == "caido_raw_http_request":
        if server_name != "caido_mcp" or tool_name != "caido_send_request":
            raise ValueError("Caido raw-request extraction is only valid for caido_send_request")
        if rule.target_argument != "raw":
            raise ValueError("Caido Replay must map its raw request argument")
        return _parse_caido_raw_http_request(arguments)
    target_value = _get_path(arguments, rule.target_argument) if rule.target_argument else None
    method_value = _get_path(arguments, rule.method_argument) if rule.method_argument else None
    if target_value is not None and not isinstance(target_value, str):
        raise ValueError("configured target argument must be a string")
    if method_value is not None and not isinstance(method_value, str):
        raise ValueError("configured method argument must be a string")
    return target_value, method_value


def _parse_caido_raw_http_request(arguments: dict[str, object]) -> tuple[str, str]:
    """Extract a bounded, credential-free GET/HEAD target from Caido Replay input."""
    raw = arguments.get("raw")
    if not isinstance(raw, str) or not raw or len(raw.encode("utf-8")) > 1_000_000:
        raise ValueError("Caido Replay requires a non-empty raw request within the 1 MB cap")
    if not isinstance(arguments.get("curl"), (str, type(None))) or arguments.get("curl"):
        raise ValueError("Caido Replay cURL input is disabled; provide a raw HTTP request")
    if arguments.get("useCookieJar") is not False:
        raise ValueError("Caido Replay requires useCookieJar=false")
    if any(arguments.get(name) for name in ("sessionId", "collectionId", "name")):
        raise ValueError("Caido Replay does not allow a caller-selected session, collection, or name")
    if "\x00" in raw or "\r" in raw.replace("\r\n", "") or "\n" in raw.replace("\r\n", ""):
        raise ValueError("Caido Replay request must use unambiguous CRLF line endings")

    headers_end = raw.find("\r\n\r\n")
    if headers_end < 0:
        raise ValueError("Caido Replay request must contain a CRLF header terminator")
    header_text = raw[:headers_end]
    body = raw[headers_end + 4 :]
    if body:
        raise ValueError("Caido Replay body content is not enabled")
    lines = header_text.split("\r\n")
    request_line = re.fullmatch(r"([A-Za-z]+) ([^ ]+) HTTP/1\.[01]", lines[0])
    if request_line is None:
        raise ValueError("Caido Replay request line must be an HTTP/1.0 or HTTP/1.1 origin-form request")
    method, request_target = request_line.groups()
    method = method.upper()
    if method not in {"GET", "HEAD"}:
        raise ValueError("Caido Replay supports GET and HEAD requests only")
    if (
        not request_target.startswith("/")
        or request_target.startswith("//")
        or "\\" in request_target
        or any(ord(char) < 32 or ord(char) == 127 for char in request_target)
    ):
        raise ValueError("Caido Replay requires an origin-form request target")
    parsed_target = urlsplit(request_target)
    if parsed_target.scheme or parsed_target.netloc or parsed_target.fragment:
        raise ValueError("Caido Replay request target cannot override its origin")
    if any(
        _is_caido_secret_query_key(key)
        for key, _value in parse_qsl(
            parsed_target.query,
            keep_blank_values=True,
        )
    ):
        raise ValueError("Caido Replay credential-bearing query parameters are disabled")

    host_values: list[str] = []
    content_lengths: list[str] = []
    for line in lines[1:]:
        if line[:1] in {" ", "\t"} or ":" not in line:
            raise ValueError("Caido Replay contains an invalid or folded header")
        header_name, header_value = line.split(":", 1)
        if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", header_name):
            raise ValueError("Caido Replay contains an invalid header name")
        normalized_name = header_name.casefold()
        value = header_value.strip()
        if normalized_name in _CAIDO_SECRET_HEADER_NAMES:
            raise ValueError("Caido Replay credential-bearing headers are disabled")
        if normalized_name == "host":
            host_values.append(value)
        elif normalized_name == "content-length":
            content_lengths.append(value)
        elif normalized_name == "transfer-encoding":
            raise ValueError("Caido Replay transfer-encoded requests are disabled")
    if len(host_values) != 1:
        raise ValueError("Caido Replay requires exactly one Host header")
    if len(content_lengths) > 1:
        raise ValueError("Caido Replay rejects duplicate Content-Length headers")
    if content_lengths and content_lengths[0] != "0":
        raise ValueError("Caido Replay requests with a body are disabled")

    raw_host = host_values[0]
    try:
        parsed_raw_host = urlsplit("//" + raw_host)
        raw_hostname = parsed_raw_host.hostname
        raw_port = parsed_raw_host.port
    except ValueError as exc:
        raise ValueError("Caido Replay raw Host header is invalid") from exc
    if (
        not raw_hostname
        or parsed_raw_host.path
        or parsed_raw_host.query
        or parsed_raw_host.fragment
        or parsed_raw_host.username is not None
        or parsed_raw_host.password is not None
    ):
        raise ValueError("Caido Replay raw Host header is invalid")
    override_host = arguments.get("host")
    selected_host = override_host if isinstance(override_host, str) and override_host else raw_host
    if not isinstance(selected_host, str) or any(char.isspace() for char in selected_host):
        raise ValueError("Caido Replay Host value is invalid")
    try:
        parsed_host = urlsplit("//" + selected_host)
        hostname = parsed_host.hostname
        host_port = parsed_host.port
    except ValueError as exc:
        raise ValueError("Caido Replay Host value is invalid") from exc
    if (
        not hostname
        or parsed_host.path
        or parsed_host.query
        or parsed_host.fragment
        or parsed_host.username is not None
        or parsed_host.password is not None
    ):
        raise ValueError("Caido Replay Host value is invalid")
    if override_host and hostname.casefold() != raw_hostname.casefold():
        raise ValueError("Caido Replay host override must match the raw Host header")

    tls = arguments.get("tls", True)
    if not isinstance(tls, bool):
        raise ValueError("Caido Replay tls flag must be a boolean")
    port_value = arguments.get("port", 0)
    if isinstance(port_value, bool) or not isinstance(port_value, int) or not 0 <= port_value <= 65535:
        raise ValueError("Caido Replay port must be an integer between 1 and 65535, or zero for default")
    port = port_value or host_port or (443 if tls else 80)
    if host_port is not None and port != host_port:
        raise ValueError("Caido Replay port must match the Host header port")
    if raw_port is not None and port != raw_port:
        raise ValueError("Caido Replay port must match the raw Host header port")
    scheme = "https" if tls else "http"
    display_host = f"[{hostname}]" if ":" in hostname and not hostname.startswith("[") else hostname
    authority = display_host if port == (443 if tls else 80) else f"{display_host}:{port}"
    return urlunsplit((scheme, authority, parsed_target.path or "/", parsed_target.query, "")), method


def _store_caido_component_evidence(
    *,
    component_name: str,
    component: dict[str, object],
    redacted: bool,
    database: Database,
    store: ArtifactStore,
    run_id: str,
    scope_hash: str,
    program_id: str,
    discovered: DiscoveredTool,
    execution_id: str,
    input_evidence: EvidenceRecord | None,
) -> EvidenceRecord:
    """Persist the pinned Caido server's parsed request or response separately."""
    if component_name not in {"request", "response"}:
        raise ValueError("unsupported Caido evidence component")
    component_bytes = json.dumps(
        component,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    content_hash = hashlib.sha256(component_bytes).hexdigest()
    path, artifact_hash = store.save_raw(component_bytes, "application/json")
    source_url = f"https://mcp.invalid/{discovered.server_name}/{discovered.name}/{component_name}"
    artifact_id, _created = database.save_artifact(
        run_id=run_id,
        scope_hash=scope_hash,
        request_id=None,
        content_hash=artifact_hash,
        storage_path=path,
        media_type="application/json",
        size_bytes=len(component_bytes),
        source_url=source_url,
        normalized_url=source_url,
        parent_artifact_id=None,
        discovery_method=f"caido_mcp_{component_name}",
        depth=0,
    )
    kind = "tool_request" if component_name == "request" else "tool_response"
    record = EvidenceRecord(
        run_id=run_id,
        scope_hash=scope_hash,
        kind=kind,
        epistemic_state="observed",
        source_reference=(
            f"Caido MCP {component_name} parsed message; execution {execution_id}; schema {discovered.schema_hash}."
        ),
        source_artifact_id=artifact_id,
        artifact_hash=artifact_hash,
        tool_name=discovered.qualified_name,
        tool_version=discovered.server_version,
        capture_method="caido_v4_4_0_structured_result",
        content_hash=content_hash,
        redaction_status="redacted" if redacted else "not_required",
        redaction_rules_applied=(("configured_secret_and_pii_redaction",) if redacted else ()),
        excerpt=component_bytes.decode("utf-8")[:1000],
        parent_evidence_ids=((input_evidence.evidence_id,) if input_evidence is not None else ()),
    )
    EvidenceLedger(database).add(record, source_bytes=component_bytes)
    return record


def _caido_response_stop_reason(
    qualified_name: str,
    normalized_target: str | None,
    safe_output: str,
    snapshot: RunScopeSnapshot,
) -> str | None:
    """Stop the assessment on Caido Replay throttling, instability, or scope escape."""
    if qualified_name != "caido_mcp/caido_send_request" or normalized_target is None:
        return None
    try:
        envelope = json.loads(safe_output)
    except (TypeError, json.JSONDecodeError):
        return "Caido Replay response could not be parsed; assessment stopped"
    if not isinstance(envelope, dict):
        return "Caido Replay response has an unknown shape; assessment stopped"
    if envelope.get("is_error") is True:
        return "Caido Replay returned an MCP error; assessment stopped"
    if envelope.get("truncated") is True:
        return "Caido Replay response was truncated before policy checks; assessment stopped"
    payload = envelope.get("result")
    if not isinstance(payload, dict):
        return "Caido Replay response has an unknown shape; assessment stopped"
    error = payload.get("error")
    if isinstance(error, str) and error.strip():
        return "Caido Replay returned a server error; assessment stopped"
    response = payload.get("response", payload)
    if not isinstance(response, dict):
        return "Caido Replay response has an unknown shape; assessment stopped"

    status: int | None = None
    for key, source in (
        ("statusCode", payload),
        ("statusCode", response),
        ("status_code", response),
        ("httpStatus", response),
        ("http_status", response),
        ("status", response),
    ):
        value = source.get(key)
        if isinstance(value, int) and not isinstance(value, bool) and 100 <= value <= 599:
            status = value
            break
        if isinstance(value, str) and re.fullmatch(r"[1-5][0-9]{2}", value):
            status = int(value)
            break
    if status is None:
        return "Caido Replay response has no validated HTTP status; assessment stopped"
    if status == 429:
        return "Caido Replay received HTTP 429 rate limiting; assessment stopped"
    if status is not None and 500 <= status <= 599:
        return f"Caido Replay received HTTP {status} server error; assessment stopped"
    request = payload.get("request")
    if not isinstance(request, dict) or not isinstance(payload.get("response"), dict):
        return "Caido Replay omitted the parsed request or response; assessment stopped"
    if status is None or not 300 <= status <= 399:
        return None

    headers = response.get("headers", response.get("responseHeaders", response.get("response_headers")))
    location: str | None = None
    if isinstance(headers, dict):
        location_value = next(
            (value for key, value in headers.items() if str(key).casefold() == "location"),
            None,
        )
        if isinstance(location_value, str):
            location = location_value
        elif isinstance(location_value, (list, tuple)) and location_value:
            if isinstance(location_value[0], str):
                location = location_value[0]
    elif isinstance(headers, (list, tuple)):
        for header in headers:
            if not isinstance(header, dict):
                continue
            name = header.get("name", header.get("key"))
            value = header.get("value")
            if isinstance(name, str) and name.casefold() == "location" and isinstance(value, str):
                location = value
                break
    if not location:
        return None
    try:
        snapshot.check_url(urljoin(normalized_target, location))
    except (ScopeViolation, ValueError):
        return "Caido Replay redirect points outside or cannot be validated in frozen scope; assessment stopped"
    return None


def _hexstrike_monitor_stop_reason(tool_name: str, safe_output: str) -> str | None:
    """Treat a failed or truncated local HexStrike monitor response as instability."""
    try:
        envelope = json.loads(safe_output)
    except (TypeError, json.JSONDecodeError):
        return "HexStrike monitoring response could not be parsed; assessment stopped"
    if not isinstance(envelope, dict) or envelope.get("truncated") is True:
        return "HexStrike monitoring response was invalid or truncated; assessment stopped"
    if envelope.get("is_error") is True:
        return "HexStrike monitoring returned an MCP error; assessment stopped"
    payload = envelope.get("result")
    if not isinstance(payload, dict):
        return "HexStrike monitoring returned an invalid result; assessment stopped"
    nested = payload.get("result")
    if isinstance(nested, dict):
        payload = nested
    if payload.get("error") or payload.get("success") is False:
        return "HexStrike monitoring returned a server error; assessment stopped"
    valid = {
        "server_health": lambda value: value.get("status") == "healthy",
        "get_cache_stats": lambda value: all(
            type(value.get(key)) is int and value[key] >= 0 for key in ("hits", "misses")
        ),
        "get_telemetry": lambda value: type(value.get("commands_executed")) is int and value["commands_executed"] >= 0,
        "display_system_metrics": lambda value: value.get("success") is True and isinstance(value.get("metrics"), dict),
        "error_handling_statistics": lambda value: (
            value.get("success") is True and isinstance(value.get("statistics"), dict)
        ),
        "get_live_dashboard": lambda value: (
            type(value.get("total_processes")) is int
            and value["total_processes"] >= 0
            and isinstance(value.get("processes"), list)
        ),
        "get_process_dashboard": lambda value: (
            type(value.get("total_processes")) is int
            and value["total_processes"] >= 0
            and isinstance(value.get("processes"), list)
        ),
        "list_active_processes": lambda value: (
            type(value.get("total_count")) is int
            and value["total_count"] >= 0
            and isinstance(value.get("processes"), list)
        ),
    }
    validator = valid.get(tool_name)
    if validator is None or not validator(payload):
        return "HexStrike monitoring returned an invalid or unhealthy result; assessment stopped"
    return None


def _project_hexstrike_dashboard(safe_output: str) -> tuple[bytes, str]:
    """Retain process counts/status, never command lines or recent tool output."""
    try:
        envelope = json.loads(safe_output)
    except (TypeError, json.JSONDecodeError):
        envelope = None
    if not isinstance(envelope, dict):
        projected: dict[str, object] = {"is_error": True, "result": {"error": "invalid dashboard"}}
    elif envelope.get("is_error") or envelope.get("truncated"):
        projected = {"is_error": True, "result": {"error": "dashboard request failed"}}
    else:
        outer = envelope.get("result")
        nested = isinstance(outer, dict) and isinstance(outer.get("result"), dict)
        payload = outer.get("result") if nested else outer
        if (
            not isinstance(payload, dict)
            or payload.get("error")
            or payload.get("success") is False
            or type(payload.get("total_processes")) is not int
            or payload["total_processes"] < 0
            or not isinstance(payload.get("processes"), list)
        ):
            projected = {"is_error": True, "result": {"error": "invalid dashboard"}}
        else:
            processes: list[dict[str, object]] = []
            for item in payload["processes"][:50]:
                if not isinstance(item, dict):
                    continue
                pid = item.get("pid")
                status = item.get("status")
                progress = item.get("progress_percent")
                if type(pid) is not int or pid < 0:
                    continue
                record: dict[str, object] = {
                    "pid": pid,
                    "status": (
                        status
                        if isinstance(status, str) and status in {"running", "completed", "failed", "paused", "stopped"}
                        else "unknown"
                    ),
                }
                if isinstance(progress, str) and re.fullmatch(r"\d{1,3}(?:\.\d{1,2})?%", progress):
                    record["progress_percent"] = progress
                processes.append(record)
            data = {"total_processes": payload["total_processes"], "processes": processes}
            projected = {"is_error": False, "result": {"result": data} if nested else data}
    safe = json.dumps(projected, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return safe.encode("utf-8"), safe


def _project_hexstrike_process_list(safe_output: str) -> tuple[bytes, str]:
    """Keep only numeric process IDs and status from the local HexStrike list."""
    try:
        envelope = json.loads(safe_output)
    except (TypeError, json.JSONDecodeError):
        envelope = None
    if not isinstance(envelope, dict) or envelope.get("is_error") or envelope.get("truncated"):
        projected: dict[str, object] = {"is_error": True, "result": {"error": "process list failed"}}
    else:
        outer = envelope.get("result")
        nested = isinstance(outer, dict) and isinstance(outer.get("result"), dict)
        payload = outer.get("result") if nested else outer
        if (
            not isinstance(payload, dict)
            or payload.get("success") is not True
            or type(payload.get("total_count")) is not int
            or payload["total_count"] < 0
            or not isinstance(payload.get("active_processes"), dict)
        ):
            projected = {"is_error": True, "result": {"error": "invalid process list"}}
        else:
            processes: list[dict[str, object]] = []
            for key, value in list(payload["active_processes"].items())[:50]:
                if not isinstance(key, str) or not re.fullmatch(r"[0-9]{1,10}", key) or not isinstance(value, dict):
                    continue
                status = value.get("status")
                processes.append(
                    {
                        "pid": int(key),
                        "status": status
                        if isinstance(status, str) and status in {"running", "completed", "failed", "paused", "stopped"}
                        else "unknown",
                    }
                )
            data = {"total_count": payload["total_count"], "processes": processes}
            projected = {"is_error": False, "result": {"result": data} if nested else data}
    safe = json.dumps(projected, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return safe.encode("utf-8"), safe
