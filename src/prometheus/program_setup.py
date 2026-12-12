# SPDX-License-Identifier: AGPL-3.0-only
"""Local setup for an operator-reviewed program profile."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import yaml

from prometheus.config import ProgramConfig, load_program_config
from prometheus.scope import normalize_url

_PROHIBITED_BY_DEFAULT = (
    "credential_attacks",
    "brute_force",
    "password_spraying",
    "account_takeover",
    "destructive_testing",
    "denial_of_service",
    "persistence",
    "stealth_evasion",
    "data_exfiltration",
    "internal_network_ssrf_probing",
    "out_of_scope_testing",
)
_WRITTEN_SOURCE_PREFIX = "Written permission source: "
_SUPPORTED_URL_CHECKS = ("security_headers", "inert_marker_xss", "sqli")


def parse_authorized_checks(value: str) -> tuple[str, ...]:
    """Parse only the bounded checks currently supported by the URL-first flow."""
    if value.strip().casefold() in {"active", "all"}:
        return _SUPPORTED_URL_CHECKS
    if value.strip().casefold() == "passive":
        return ()
    checks = tuple(item.strip().casefold().replace("-", "_") for item in value.split(",") if item.strip())
    unsupported = tuple(item for item in checks if item not in _SUPPORTED_URL_CHECKS)
    if unsupported:
        raise ValueError(
            "unsupported URL-first check(s): "
            + ", ".join(unsupported)
            + "; choose active for all supported checks, passive, or explicit supported checks"
        )
    if len(set(checks)) != len(checks):
        raise ValueError("URL-first checks must not be repeated")
    return tuple(item for item in _SUPPORTED_URL_CHECKS if item in checks)


def validate_written_source_note(target_host: str, note: str) -> str:
    """Require a substantive citation naming this exact public target host."""
    source = note.strip()
    if len(source) < 30 or len(source) > 500 or any(ord(char) < 32 or ord(char) == 127 for char in source):
        raise ValueError("Describe the written permission source in 30-500 characters on one line")
    host_pattern = rf"(?<![a-z0-9.-]){re.escape(target_host)}(?![a-z0-9.-])"
    if not re.search(host_pattern, source, flags=re.IGNORECASE):
        raise ValueError(f"The written permission source must name the exact target host: {target_host}")
    return source


def validate_written_rules_url(value: str) -> str:
    """Accept a canonical HTTPS rules URL, never an HTTP target URL as authority."""
    guidance = (
        "Use an HTTPS page containing written testing rules, not the target URL. "
        "If no HTTPS rules page exists, use --authorization-note to cite the publisher, "
        "document or page, exact target host, and permitted activity."
    )
    try:
        normalized = normalize_url(value)
        parts = urlsplit(value)
    except ValueError as exc:
        raise ValueError(guidance) from exc
    if (
        normalized.scheme != "https"
        or not parts.hostname
        or parts.username is not None
        or parts.password is not None
        or parts.query
        or parts.fragment
    ):
        raise ValueError(guidance)
    return normalized.url


def build_passive_program(
    *,
    target: str,
    rules_url: str | None = None,
    rules_summary: str,
    operator: str,
    authorization_note: str | None = None,
    program_id: str | None = None,
    all_paths: bool = False,
    allowed_paths: tuple[str, ...] = (),
    excluded_paths: tuple[str, ...] = (),
    authorized_checks: tuple[str, ...] = (),
) -> ProgramConfig:
    """Create an exact-host profile with only explicitly selected checks enabled."""
    normalized_checks = parse_authorized_checks(",".join(authorized_checks))
    normalized = normalize_url(target)
    target_parts = urlsplit(target)
    if normalized.path != "/" or target_parts.query or target_parts.fragment:
        raise ValueError("Enter the target origin only, such as https://app.example.test/")
    if normalized.host == "localhost":
        raise ValueError("Private labs need a separately reviewed private-lab profile")
    try:
        address = ipaddress.ip_address(normalized.host)
    except ValueError:
        pass
    else:
        if not address.is_global:
            raise ValueError("Private labs need a separately reviewed private-lab profile")

    supplied_url = (rules_url or "").strip()
    supplied_note = (authorization_note or "").strip()
    if bool(supplied_url) == bool(supplied_note):
        raise ValueError("Provide either a written rules HTTPS link or a written permission source note")
    if supplied_url:
        program_url = validate_written_rules_url(supplied_url)
        reference = program_url
    else:
        supplied_note = validate_written_source_note(normalized.host, supplied_note)
        program_url = normalized.url
        reference = _WRITTEN_SOURCE_PREFIX + supplied_note
    summary = rules_summary.strip()
    reviewer = operator.strip()
    if not summary or not reviewer:
        raise ValueError("The rules summary and operator label cannot be empty")
    if all_paths == bool(allowed_paths):
        raise ValueError("Choose either all paths or explicit allowed path patterns")

    identifier = program_id or re.sub(r"[^a-z0-9]+", "-", normalized.host.lower()).strip("-")
    request_limit = 25
    response_limit = 1_000_000
    crawl_depth = 1
    permitted_classes = ["passive_collection"]
    if "security_headers" in normalized_checks:
        permitted_classes.append("low_impact_validation")
    if "inert_marker_xss" in normalized_checks or "sqli" in normalized_checks:
        permitted_classes.append("active_validation")
    profile = {
        "program_id": identifier,
        "program_name": normalized.host,
        "program_url": program_url,
        "authorization_reference": reference,
        "reviewed_at": date.today().isoformat(),
        "reviewed_by": reviewer,
        "scope": {
            "in_scope_hosts": [normalized.host],
            "private_lab_hosts": [],
            "permitted_schemes": [normalized.scheme],
            "permitted_ports": [normalized.port],
            "path_allowlist": list(allowed_paths),
            "path_exclusions": [],
            "excluded_hosts": [],
            "excluded_paths": list(excluded_paths),
            "excluded_ip_ranges": [],
            "excluded_asset_types": [],
        },
        "activity": {
            "permitted_classes": permitted_classes,
            "rules_of_engagement": summary,
            "prohibited_categories": list(_PROHIBITED_BY_DEFAULT),
        },
        "limits": {
            "requests_per_second": 1.0,
            "concurrency": 1,
            "maximum_requests": request_limit,
            "maximum_response_bytes": response_limit,
            "maximum_crawl_depth": crawl_depth,
            "request_timeout_seconds": 15.0,
        },
        "execution_policy": {
            "mode": "autonomous_authorized_assessment",
            "require_initial_scope_confirmation": True,
            "individual_action_approval": False,
            "pause_on_policy_mismatch": True,
            "tools": {
                "passive_recon": True,
                "header_security_observation": "security_headers" in normalized_checks,
            },
            "enabled_mcp_servers": [],
            "mcp_tool_allowlist": [],
            "vulnerability_validation": {
                "xss_safe_poc": "inert_marker_xss" in normalized_checks,
                "sqli_non_destructive": "sqli" in normalized_checks,
            },
            "limits": {
                "requests_per_host_per_second": 1.0,
                "max_concurrency": 1,
                "max_requests_per_run": request_limit,
                "max_response_bytes": response_limit,
                "max_crawl_depth": crawl_depth,
            },
            "stop_conditions": {},
        },
        "approved_test_resources": [],
    }
    return ProgramConfig.model_validate(profile)


def save_program_profile(program: ProgramConfig, path: Path) -> Path:
    """Write a new profile once; never replace an existing profile."""
    payload = yaml.safe_dump(program.model_dump(mode="json"), sort_keys=False, allow_unicode=True)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8", newline="\n") as handle:
        handle.write(payload)
    return path


def _url_scope_parts(target: str) -> tuple[str, str, tuple[str, ...]]:
    """Map one pasted URL to an origin and optional exact/subtree path boundary."""
    normalized = normalize_url(target)
    parts = urlsplit(target)
    if parts.query or parts.fragment:
        raise ValueError("URL-only scope does not accept a query or fragment")
    if any(char in normalized.path for char in "*?["):
        raise ValueError("URL-only scope does not accept wildcard path characters")
    origin_parts = urlsplit(normalized.url)
    origin = urlunsplit((normalized.scheme, origin_parts.netloc, "/", "", ""))
    if normalized.path == "/":
        paths: tuple[str, ...] = ()
    elif normalized.path.endswith("/"):
        paths = (f"{normalized.path}*",)
    else:
        paths = (normalized.path,)
    return normalized.url, origin, paths


def auto_profile_path(target: str, root: Path = Path("state/programs/auto")) -> Path:
    canonical, _, _ = _url_scope_parts(target)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return root / f"url-{digest}.yaml"


def save_url_profile(program: ProgramConfig, path: Path) -> Path:
    """Save the generated profile and a local integrity fingerprint."""
    save_program_profile(program, path)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    fingerprint = path.with_suffix(".sha256")
    try:
        with fingerprint.open("x", encoding="ascii") as handle:
            handle.write(digest + "\n")
    except OSError:
        path.unlink(missing_ok=True)
        raise
    return path


def build_url_scoped_program(
    *,
    target: str,
    rules_url: str | None = None,
    rules_summary: str,
    operator: str,
    authorization_note: str | None = None,
    excluded_paths: tuple[str, ...] = (),
    authorized_checks: tuple[str, ...] = (),
) -> ProgramConfig:
    canonical, origin, paths = _url_scope_parts(target)
    identifier = auto_profile_path(canonical).stem
    return build_passive_program(
        target=origin,
        rules_url=rules_url,
        authorization_note=authorization_note,
        rules_summary=rules_summary,
        operator=operator,
        program_id=identifier,
        all_paths=not paths,
        allowed_paths=paths,
        excluded_paths=excluded_paths,
        authorized_checks=authorized_checks,
    )


def load_saved_url_profile(
    target: str,
    root: Path = Path("state/programs/auto"),
) -> ProgramConfig:
    """Reuse only an unchanged profile generated by the bounded URL workflow."""
    path = auto_profile_path(target, root)
    fingerprint = path.with_suffix(".sha256")
    try:
        expected_digest = fingerprint.read_text(encoding="ascii").strip()
    except OSError as exc:
        raise ValueError("Saved URL-scope profile changed or lacks its fingerprint") from exc
    if hashlib.sha256(path.read_bytes()).hexdigest() != expected_digest:
        raise ValueError("Saved URL-scope profile changed; use an explicitly reviewed profile")
    actual = load_program_config(path)
    reference = actual.authorization_reference
    note = reference.removeprefix(_WRITTEN_SOURCE_PREFIX) if reference.startswith(_WRITTEN_SOURCE_PREFIX) else None
    authorized_checks: list[str] = []
    if actual.execution_policy.tools.header_security_observation:
        authorized_checks.append("security_headers")
    if actual.execution_policy.vulnerability_validation.xss_safe_poc:
        authorized_checks.append("inert_marker_xss")
    if actual.execution_policy.vulnerability_validation.sqli_non_destructive:
        authorized_checks.append("sqli")
    expected = build_url_scoped_program(
        target=target,
        rules_url=None if note is not None else reference,
        authorization_note=note,
        rules_summary=actual.activity.rules_of_engagement,
        operator=actual.reviewed_by,
        excluded_paths=actual.scope.excluded_paths,
        authorized_checks=tuple(authorized_checks),
    ).model_copy(update={"reviewed_at": actual.reviewed_at})
    if actual.model_dump(mode="json") != expected.model_dump(mode="json"):
        raise ValueError("Saved URL-scope profile changed; use an explicitly reviewed profile")
    return actual


def replace_url_profile(program: ProgramConfig, path: Path) -> None:
    """Preserve the prior bytes and switch only the future-run profile; runs stay frozen."""
    import os
    import uuid

    old = path.read_bytes()
    digest = hashlib.sha256(old).hexdigest()
    if path.with_suffix(".sha256").read_text(encoding="ascii").strip() != digest:
        raise ValueError("Saved URL-scope profile changed; review it explicitly before replacement")
    history = path.parent / "history" / f"{path.stem}-{digest}.yaml"
    if not history.exists():
        history.parent.mkdir(parents=True, exist_ok=True)
        with history.open("xb") as handle:
            handle.write(old)
    elif history.read_bytes() != old:
        raise ValueError("prior profile history does not match its content hash")
    temporary = path.with_name(f"{path.stem}-{uuid.uuid4().hex}.yaml")
    save_url_profile(program, temporary)
    os.replace(temporary, path)
    os.replace(temporary.with_suffix(".sha256"), path.with_suffix(".sha256"))
