# SPDX-License-Identifier: AGPL-3.0-only
"""Saved, fingerprinted target engagements confirmed once and reused across runs.

An engagement is keyed by program/origin rather than by full URL. Its program
profile is the existing :class:`ProgramConfig` contract, so scope, policy and
budget checks are unchanged. A signed confirmation record binds the exact
profile bytes to the scope/policy hashes, the operator and an optional expiry.
Any byte change, hash change, bad signature or expiry requires a fresh
confirmation; the engagement never expands the frozen scope.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from prometheus.config import ProgramConfig, load_program_config
from prometheus.platform_runtime import default_data_root
from prometheus.program_setup import parse_authorized_checks
from prometheus.scope import RunScopeSnapshot, ScopeViolation, create_run_snapshot, normalize_url

_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_CONFIRMATION_SCHEMA = "1.0"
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
_SUPPORTED_CHECKS = ("security_headers", "inert_marker_xss", "sqli")


class EngagementError(ValueError):
    """A saved engagement is missing, changed, expired or outside its scope."""


@dataclass(frozen=True)
class Engagement:
    name: str
    directory: Path
    program: ProgramConfig
    profile_sha256: str
    snapshot: RunScopeSnapshot

    @property
    def profile_path(self) -> Path:
        return self.directory / "program.yaml"

    @property
    def confirmation_path(self) -> Path:
        return self.directory / "confirmation.json"

    @property
    def history_dir(self) -> Path:
        return self.directory / "history"


@dataclass(frozen=True)
class ConfirmationStatus:
    confirmed: bool
    reason: str
    operator: str | None = None
    expires_at: str | None = None


@dataclass(frozen=True)
class EngagementSummary:
    name: str
    program_id: str
    hosts: tuple[str, ...]
    confirmed: bool
    operator: str | None
    expires_at: str | None
    profile_sha256: str


def _now() -> datetime:
    return datetime.now(UTC)


def engagements_root() -> Path:
    return default_data_root() / "engagements"


def _root(root: Path | str | None) -> Path:
    return (Path(root) if root is not None else engagements_root()).expanduser().resolve()


def validate_name(name: str) -> str:
    value = name.strip().lower()
    if not _NAME.fullmatch(value):
        raise EngagementError("Engagement names use lowercase letters, digits, dot, dash or underscore (max 64)")
    return value


def _directory(name: str, root: Path) -> Path:
    return root / validate_name(name)


def _write_atomic(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}-{uuid.uuid4().hex}.tmp")
    with temporary.open("wb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)


def _program_bytes(program: ProgramConfig) -> bytes:
    payload = yaml.safe_dump(program.model_dump(mode="json"), sort_keys=False, allow_unicode=True)
    return payload.encode("utf-8")


def _load_program_bytes(raw: bytes, path: Path) -> ProgramConfig:
    try:
        data = yaml.safe_load(raw)
        return ProgramConfig.model_validate(data)
    except (OSError, ValueError, yaml.YAMLError) as exc:
        raise EngagementError(f"Engagement profile {path.name} is invalid: {exc}") from exc


def load_engagement(name: str, *, root: Path | str | None = None) -> Engagement:
    directory = _directory(name, _root(root))
    path = directory / "program.yaml"
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise EngagementError(f"Engagement {name!r} does not exist") from exc
    program = _load_program_bytes(raw, path)
    return Engagement(name, directory, program, hashlib.sha256(raw).hexdigest(), create_run_snapshot(program))


def _signing_key(root: Path) -> bytes:
    path = root / ".confirmation-key"
    if path.exists():
        try:
            key = bytes.fromhex(path.read_text(encoding="ascii").strip())
        except (OSError, ValueError) as exc:
            raise EngagementError("Engagement confirmation key is unreadable") from exc
        if len(key) != 32:
            raise EngagementError("Engagement confirmation key is invalid")
        return key
    root.mkdir(parents=True, exist_ok=True)
    key = secrets.token_bytes(32)
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return _signing_key(root)
    with os.fdopen(descriptor, "w", encoding="ascii") as handle:
        handle.write(key.hex() + "\n")
    return key


def _signature(fields: Mapping[str, Any], key: bytes) -> str:
    payload = json.dumps(dict(fields), sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def _record_fields(engagement: Engagement, *, operator: str, valid_days: int) -> dict[str, Any]:
    confirmed = _now()
    expires = None if valid_days == 0 else (confirmed + timedelta(days=valid_days)).isoformat()
    return {
        "schema": _CONFIRMATION_SCHEMA,
        "engagement": engagement.name,
        "profile_sha256": engagement.profile_sha256,
        "scope_hash": engagement.snapshot.scope_hash,
        "policy_hash": engagement.snapshot.policy_hash,
        "operator": operator,
        "confirmed_at": confirmed.isoformat(),
        "expires_at": expires,
        "valid_days": valid_days,
    }


def confirm_engagement(
    name: str,
    *,
    operator: str,
    valid_days: int = 30,
    root: Path | str | None = None,
) -> Engagement:
    """Write the signed record for the current profile bytes and hashes."""
    if not operator.strip():
        raise EngagementError("An operator label is required to confirm an engagement")
    if valid_days < 0 or valid_days > 3650:
        raise EngagementError("valid-days must be between 0 (no expiry) and 3650")
    base = _root(root)
    engagement = load_engagement(name, root=base)
    fields = _record_fields(engagement, operator=operator.strip(), valid_days=valid_days)
    record = {**fields, "signature": _signature(fields, _signing_key(base))}
    _write_atomic(
        engagement.confirmation_path,
        (json.dumps(record, sort_keys=True, indent=2) + "\n").encode("utf-8"),
    )
    return engagement


def confirmation_status(
    engagement: Engagement,
    *,
    root: Path | str | None = None,
    now: datetime | None = None,
) -> ConfirmationStatus:
    base = _root(root)
    path = engagement.confirmation_path
    if not path.is_file():
        return ConfirmationStatus(False, "no confirmation record; run `prometheus engagement edit NAME`")
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ConfirmationStatus(False, "confirmation record is unreadable; re-confirm the engagement")
    if not isinstance(record, dict):
        return ConfirmationStatus(False, "confirmation record is malformed; re-confirm the engagement")
    signature = record.get("signature")
    fields = {key: value for key, value in record.items() if key != "signature"}
    try:
        key = _signing_key(base)
    except EngagementError as exc:
        return ConfirmationStatus(False, str(exc))
    if not isinstance(signature, str) or not hmac.compare_digest(signature, _signature(fields, key)):
        return ConfirmationStatus(False, "confirmation signature is invalid; re-confirm the engagement")
    if record.get("engagement") != engagement.name:
        return ConfirmationStatus(False, "confirmation belongs to a different engagement")
    if record.get("profile_sha256") != engagement.profile_sha256:
        return ConfirmationStatus(False, "engagement profile bytes changed since confirmation")
    if record.get("scope_hash") != engagement.snapshot.scope_hash:
        return ConfirmationStatus(False, "engagement scope hash changed since confirmation")
    if record.get("policy_hash") != engagement.snapshot.policy_hash:
        return ConfirmationStatus(False, "engagement policy hash changed since confirmation")
    operator = record.get("operator") if isinstance(record.get("operator"), str) else None
    expires_at = record.get("expires_at") if isinstance(record.get("expires_at"), str) else None
    if expires_at is not None:
        try:
            expiry = datetime.fromisoformat(expires_at)
        except ValueError:
            return ConfirmationStatus(False, "confirmation expiry is malformed; re-confirm the engagement")
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=UTC)
        if expiry <= (now or _now()):
            return ConfirmationStatus(False, "engagement confirmation expired; re-confirm it", operator, expires_at)
    return ConfirmationStatus(True, "confirmed", operator, expires_at)


def require_confirmed(name: str, *, root: Path | str | None = None) -> Engagement:
    """Load an engagement or fail closed; never prompts and never bypasses a change."""
    engagement = load_engagement(name, root=root)
    status = confirmation_status(engagement, root=root)
    if not status.confirmed:
        raise EngagementError(f"Engagement {name!r} is not usable: {status.reason}")
    return engagement


def create_engagement(
    program: ProgramConfig,
    name: str,
    *,
    operator: str,
    valid_days: int = 30,
    confirm: bool = False,
    activate: bool = False,
    root: Path | str | None = None,
) -> Engagement:
    base = _root(root)
    directory = _directory(name, base)
    if (directory / "program.yaml").exists():
        raise EngagementError(f"Engagement {name!r} already exists; edit it instead")
    _write_atomic(directory / "program.yaml", _program_bytes(program))
    if confirm:
        confirm_engagement(name, operator=operator, valid_days=valid_days, root=base)
    if activate:
        set_active(name, root=base)
    return load_engagement(name, root=base)


def _set_path(data: dict[str, Any], dotted: str, value: Any) -> None:
    parts = dotted.split(".")
    current = data
    for part in parts[:-1]:
        nested = current.get(part)
        if not isinstance(nested, dict):
            raise EngagementError(f"Unknown engagement policy field: {dotted}")
        current = nested
    if parts[-1] not in current:
        raise EngagementError(f"Unknown engagement policy field: {dotted}")
    current[parts[-1]] = value


def _check_updates(checks: tuple[str, ...], data: dict[str, Any]) -> None:
    normalized = parse_authorized_checks(",".join(checks))
    policy = data["execution_policy"]
    policy["tools"]["header_security_observation"] = "security_headers" in normalized
    policy["vulnerability_validation"]["xss_safe_poc"] = "inert_marker_xss" in normalized
    policy["vulnerability_validation"]["sqli_non_destructive"] = "sqli" in normalized
    permitted = ["passive_collection"]
    if "security_headers" in normalized:
        permitted.append("low_impact_validation")
    if "inert_marker_xss" in normalized or "sqli" in normalized:
        permitted.append("active_validation")
    data["activity"]["permitted_classes"] = permitted


def edit_engagement(
    name: str,
    *,
    operator: str,
    valid_days: int = 30,
    confirm: bool = False,
    maximum_requests: int | None = None,
    maximum_crawl_depth: int | None = None,
    requests_per_second: float | None = None,
    excluded_paths: tuple[str, ...] | None = None,
    authorized_checks: tuple[str, ...] | None = None,
    root: Path | str | None = None,
) -> Engagement:
    """Apply policy/scope updates, archive the old bytes and require re-confirmation."""
    base = _root(root)
    current = load_engagement(name, root=base)
    old_raw = current.profile_path.read_bytes()
    data = current.program.model_dump(mode="json")
    if maximum_requests is not None:
        for field in ("limits.maximum_requests", "execution_policy.limits.max_requests_per_run"):
            _set_path(data, field, maximum_requests)
    if maximum_crawl_depth is not None:
        for field in ("limits.maximum_crawl_depth", "execution_policy.limits.max_crawl_depth"):
            _set_path(data, field, maximum_crawl_depth)
    if requests_per_second is not None:
        for field in ("limits.requests_per_second", "execution_policy.limits.requests_per_host_per_second"):
            _set_path(data, field, requests_per_second)
    if excluded_paths is not None:
        _set_path(data, "scope.excluded_paths", list(excluded_paths))
    if authorized_checks is not None:
        _check_updates(authorized_checks, data)
    try:
        updated = ProgramConfig.model_validate(data)
    except ValueError as exc:
        raise EngagementError(f"Engagement update is invalid: {exc}") from exc
    new_raw = _program_bytes(updated)
    if new_raw == old_raw:
        raise EngagementError("Engagement edit made no change")
    old_sha = hashlib.sha256(old_raw).hexdigest()
    history = current.history_dir
    history.mkdir(parents=True, exist_ok=True)
    archived = history / f"{old_sha}.yaml"
    if archived.exists():
        if archived.read_bytes() != old_raw:
            raise EngagementError("Engagement history does not match the prior profile")
    else:
        _write_atomic(archived, old_raw)
        _write_atomic(
            history / f"{old_sha}.json",
            (
                json.dumps(
                    {
                        "engagement": name,
                        "previous_profile_sha256": old_sha,
                        "previous_scope_hash": current.snapshot.scope_hash,
                        "previous_policy_hash": current.snapshot.policy_hash,
                        "replaced_at": _now().isoformat(),
                        "replaced_by": operator,
                    },
                    sort_keys=True,
                    indent=2,
                )
                + "\n"
            ).encode("utf-8"),
        )
    current.confirmation_path.unlink(missing_ok=True)
    _write_atomic(current.profile_path, new_raw)
    if confirm:
        confirm_engagement(name, operator=operator, valid_days=valid_days, root=base)
    return load_engagement(name, root=base)


def check_target(engagement: Engagement, target: str) -> str:
    """Return the normalized target or refuse with the engagement that must be edited."""
    try:
        return engagement.snapshot.check_url(target).url
    except ScopeViolation as exc:
        raise EngagementError(
            f"Target is outside engagement {engagement.name!r}: {exc}. "
            f"Inspect it with `prometheus engagement show {engagement.name}` and widen it with "
            f"`prometheus engagement edit {engagement.name}` if the written rules allow."
        ) from exc


def resolve_engagement(
    target: str,
    name: str | None = None,
    *,
    root: Path | str | None = None,
) -> Engagement | None:
    """Use an explicit engagement or the active one; return None when none is configured."""
    selected = name or active_name(root=root)
    if selected is None:
        return None
    engagement = require_confirmed(selected, root=root)
    check_target(engagement, target)
    return engagement


def set_active(name: str, *, root: Path | str | None = None) -> str:
    base = _root(root)
    validate_name(name)
    if not (base / name / "program.yaml").is_file():
        raise EngagementError(f"Engagement {name!r} does not exist")
    _write_atomic(base / "active.json", (json.dumps({"name": name}, indent=2) + "\n").encode("utf-8"))
    return name


def active_name(*, root: Path | str | None = None) -> str | None:
    path = _root(root) / "active.json"
    if not path.is_file():
        return None
    try:
        value = json.loads(path.read_text(encoding="utf-8")).get("name")
    except (OSError, ValueError, AttributeError) as exc:
        raise EngagementError("Active engagement record is unreadable; run `prometheus engagement use NAME`") from exc
    if not isinstance(value, str):
        raise EngagementError("Active engagement record is invalid; run `prometheus engagement use NAME`")
    return value


def clear_active(*, root: Path | str | None = None) -> None:
    (_root(root) / "active.json").unlink(missing_ok=True)


def list_engagements(*, root: Path | str | None = None) -> tuple[EngagementSummary, ...]:
    base = _root(root)
    if not base.is_dir():
        return ()
    summaries = []
    for directory in sorted(base.iterdir()):
        if not directory.is_dir() or not _NAME.fullmatch(directory.name):
            continue
        if not (directory / "program.yaml").is_file():
            continue
        try:
            engagement = load_engagement(directory.name, root=base)
        except EngagementError:
            continue
        status = confirmation_status(engagement, root=base)
        summaries.append(
            EngagementSummary(
                engagement.name,
                engagement.program.program_id,
                engagement.program.scope.in_scope_hosts,
                status.confirmed,
                status.operator,
                status.expires_at,
                engagement.profile_sha256,
            )
        )
    return tuple(summaries)


def migrate_legacy_profiles(
    *,
    root: Path | str | None = None,
    legacy_root: Path | str | None = None,
) -> tuple[dict[str, Any], ...]:
    """Copy legacy URL profiles under the engagement home without changing their bytes."""
    base = _root(root)
    if legacy_root is not None:
        candidates = [Path(legacy_root)]
    else:
        candidates = [Path.cwd() / "state" / "programs" / "auto"]
        application = Path.cwd()
        if base.parent != application:
            candidates.append(base.parent / "state" / "programs" / "auto")
    records: list[dict[str, Any]] = []
    for legacy in candidates:
        if not legacy.is_dir():
            continue
        for path in sorted(legacy.glob("*.yaml")):
            raw = path.read_bytes()
            sha = hashlib.sha256(raw).hexdigest()
            try:
                program = load_program_config(path)
            except (OSError, ValueError) as exc:
                raise EngagementError(f"Legacy profile {path} is invalid: {exc}") from exc
            name = re.sub(r"[^a-z0-9]+", "-", program.program_id.lower()).strip("-") or f"legacy-{sha[:12]}"
            directory = base / validate_name(name)
            history = directory / "history"
            history.mkdir(parents=True, exist_ok=True)
            archived = history / f"legacy-{sha}.yaml"
            if archived.exists():
                if archived.read_bytes() != raw:
                    raise EngagementError(f"Legacy history for {path} does not match its content hash")
            else:
                _write_atomic(archived, raw)
            current = directory / "program.yaml"
            copied = not current.exists()
            if copied:
                _write_atomic(current, raw)
            record = {
                "source": str(path.resolve()),
                "sha256": sha,
                "engagement": name,
                "migrated_at": _now().isoformat(),
                "current_profile_written": copied,
            }
            manifest = directory / "migration.json"
            existing = json.loads(manifest.read_text(encoding="utf-8")) if manifest.is_file() else []
            if record not in existing:
                existing.append(record)
                _write_atomic(
                    manifest,
                    (json.dumps(existing, sort_keys=True, indent=2) + "\n").encode("utf-8"),
                )
            records.append(record)
    return tuple(records)


def _private_lab_host(target: str) -> str:
    normalized = normalize_url(target)
    parts = urlsplit(target)
    if normalized.path != "/" or parts.query or parts.fragment:
        raise EngagementError("--lab accepts the target origin only, such as http://127.0.0.1:3000/")
    if normalized.host == "localhost":
        return normalized.host
    try:
        address = ipaddress.ip_address(normalized.host)
    except ValueError as exc:
        raise EngagementError(
            "--lab requires a literal loopback/private IP address or localhost; DNS names are not presumed private"
        ) from exc
    lab_networks = (
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("fc00::/7"),
        ipaddress.ip_network("fe80::/10"),
    )
    if not (address.is_loopback or any(address in network for network in lab_networks)):
        raise EngagementError(f"--lab refuses the public address {address}; use a reviewed public program profile")
    return normalized.host


def build_lab_program(
    target: str,
    *,
    operator: str,
    authorized_checks: tuple[str, ...] = (),
    maximum_requests: int = 2_000,
    maximum_crawl_depth: int = 5,
    requests_per_second: float = 2.0,
) -> ProgramConfig:
    """Owned loopback/private lab profile with deep-test budgets and one confirmation."""
    host = _private_lab_host(target)
    normalized = normalize_url(target)
    checks = parse_authorized_checks(",".join(authorized_checks))
    reviewer = operator.strip()
    if not reviewer:
        raise EngagementError("An operator label is required")
    permitted = ["passive_collection"]
    if "security_headers" in checks:
        permitted.append("low_impact_validation")
    if "inert_marker_xss" in checks or "sqli" in checks:
        permitted.append("active_validation")
    profile = {
        "program_id": ("lab-" + re.sub(r"[^a-z0-9]+", "-", normalized.host).strip("-"))[:64],
        "program_name": f"Owned lab {normalized.host}",
        "program_url": normalized.url,
        "authorization_reference": "Operator-owned local lab; no external written permission source is required.",
        "reviewed_at": date.today().isoformat(),
        "reviewed_by": reviewer,
        "scope": {
            "in_scope_hosts": [host],
            "private_lab_hosts": [host],
            "permitted_schemes": [normalized.scheme],
            "permitted_ports": [normalized.port],
            "path_allowlist": [],
            "path_exclusions": [],
            "excluded_hosts": [],
            "excluded_paths": [],
            "excluded_ip_ranges": [],
            "excluded_asset_types": [],
        },
        "activity": {
            "permitted_classes": permitted,
            "rules_of_engagement": "Operator-owned loopback/private lab. Only the local fixture is contacted.",
            "prohibited_categories": list(_PROHIBITED_BY_DEFAULT),
        },
        "limits": {
            "requests_per_second": requests_per_second,
            "concurrency": 1,
            "maximum_requests": maximum_requests,
            "maximum_response_bytes": 1_000_000,
            "maximum_crawl_depth": maximum_crawl_depth,
            "request_timeout_seconds": 15.0,
        },
        "execution_policy": {
            "mode": "autonomous_authorized_assessment",
            "require_initial_scope_confirmation": True,
            "individual_action_approval": False,
            "pause_on_policy_mismatch": True,
            "tools": {
                "passive_recon": True,
                "header_security_observation": "security_headers" in checks,
            },
            "enabled_mcp_servers": [],
            "mcp_tool_allowlist": [],
            "vulnerability_validation": {
                "xss_safe_poc": "inert_marker_xss" in checks,
                "sqli_non_destructive": "sqli" in checks,
            },
            "limits": {
                "requests_per_host_per_second": requests_per_second,
                "max_concurrency": 1,
                "max_requests_per_run": maximum_requests,
                "max_response_bytes": 1_000_000,
                "max_crawl_depth": maximum_crawl_depth,
            },
            "stop_conditions": {},
        },
        "approved_test_resources": [],
    }
    try:
        return ProgramConfig.model_validate(profile)
    except ValueError as exc:
        raise EngagementError(f"Lab engagement profile is invalid: {exc}") from exc
