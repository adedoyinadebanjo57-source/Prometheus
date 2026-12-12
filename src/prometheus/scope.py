# SPDX-License-Identifier: AGPL-3.0-only
"""URL canonicalization, exact scope decisions, and DNS address policy."""

from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import json
import re
import socket
import unicodedata
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import parse_qsl, quote, unquote, urlencode, urljoin, urlsplit, urlunsplit

from prometheus.config import ProgramConfig, _canonical_host
from prometheus.program_rules import verify_rules_source


class ScopeViolation(ValueError):
    """Raised when a candidate URL or resolved address violates policy."""


_SENSITIVE_QUERY_KEYS = {
    "token",
    "access_token",
    "refresh_token",
    "secret",
    "client_secret",
    "key",
    "api_key",
    "apikey",
    "password",
    "passwd",
    "auth",
    "authorization",
    "cookie",
    "session",
    "sessionid",
    "credential",
    "signature",
    "sig",
    "jwt",
}


def redact_url_for_log(value: str) -> str:
    """Keep useful URL structure while removing common secret query values."""
    try:
        parsed = urlsplit(value)
        if not parsed.query:
            return value
        redacted = [
            (key, "[REDACTED]" if key.casefold().replace("-", "_") in _SENSITIVE_QUERY_KEYS else item)
            for key, item in parse_qsl(parsed.query, keep_blank_values=True)
        ]
        return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(redacted), ""))
    except (TypeError, ValueError):
        return "<invalid-url>"


@dataclass(frozen=True, slots=True)
class NormalizedURL:
    url: str
    scheme: str
    host: str
    port: int
    path: str


@dataclass(frozen=True, slots=True)
class RunScopeSnapshot:
    """Bind an assessment to its exact reviewed program and scope hash."""

    program: ProgramConfig
    scope_hash: str
    created_at: datetime

    def __post_init__(self) -> None:
        verify_rules_source(self.program)
        if self.scope_hash != _canonical_scope_hash(self.program):
            raise ValueError("scope_hash does not match the immutable program profile")
        if self.created_at.tzinfo is None or self.created_at.utcoffset() is None:
            raise ValueError("snapshot creation time must include a timezone")

    @property
    def policy_hash(self) -> str:
        """Return the identity of the run-frozen execution policy."""
        return self.program.execution_policy.policy_hash

    def check_url(self, url: str) -> NormalizedURL:
        verify_rules_source(self.program)
        return require_in_scope(self, url)


def _normalize_path(path: str) -> str:
    if re.search(r"%(?![0-9a-fA-F]{2})", path):
        raise ScopeViolation("URL path contains malformed percent encoding")
    if "\\" in path:
        raise ScopeViolation("backslashes are not allowed in URL paths")

    output: list[str] = []
    raw_components = path.split("/")
    for raw_component in raw_components:
        component = raw_component
        encoded = False
        for _ in range(8):
            if re.search(r"%(?:2f|5c)", component, re.IGNORECASE):
                raise ScopeViolation("encoded path separators are not allowed")
            if re.search(r"%(?![0-9a-fA-F]{2})", component):
                raise ScopeViolation("URL path contains malformed percent encoding")
            decoded = unquote(component, errors="strict")
            if decoded == component:
                break
            encoded = True
            component = decoded
        else:
            raise ScopeViolation("URL path has excessive nested percent encoding")

        component = unicodedata.normalize("NFC", component)
        if component in {".", ".."}:
            if encoded:
                raise ScopeViolation("encoded path traversal is not allowed")
            if component == "..":
                if not output:
                    raise ScopeViolation("URL path escapes its root")
                output.pop()
            continue
        output.append(component)

    normalized = "/".join(output)
    if not normalized.startswith("/"):
        normalized = "/" + normalized
    if path.endswith("/") and not normalized.endswith("/"):
        normalized += "/"
    return normalized or "/"


def normalize_url(value: str) -> NormalizedURL:
    """Return an unambiguous HTTP(S) URL without userinfo or fragment."""
    if not isinstance(value, str) or not value or value != value.strip():
        raise ScopeViolation("URL must be a non-empty string without surrounding whitespace")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ScopeViolation("URL cannot contain control characters")
    if "\\" in value:
        raise ScopeViolation("backslashes are not allowed in URLs")

    try:
        parsed = urlsplit(value)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            raise ScopeViolation("only HTTP and HTTPS URLs are supported")
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise ScopeViolation("URL user information is not allowed")
        if "%" in parsed.netloc:
            raise ScopeViolation("percent encoding is not allowed in URL authority")
        host_value = parsed.hostname
        if not host_value:
            raise ScopeViolation("URL must have a hostname")
        host = _canonical_host(host_value)
        explicit_port = parsed.port
    except ScopeViolation:
        raise
    except (UnicodeError, ValueError) as exc:
        raise ScopeViolation(f"invalid URL authority: {exc}") from exc

    default_port = 443 if scheme == "https" else 80
    port = explicit_port if explicit_port is not None else default_port
    if port < 1 or port > 65535:
        raise ScopeViolation("URL port must be between 1 and 65535")

    path = _normalize_path(parsed.path or "/")
    if any(ord(char) < 32 or ord(char) == 127 for char in parsed.query):
        raise ScopeViolation("URL query cannot contain control characters")

    authority_host = f"[{host}]" if ":" in host else host
    authority = authority_host if port == default_port else f"{authority_host}:{port}"
    encoded_path = quote(path, safe="/%:@!$&'()*+,;=-._~")
    canonical = urlunsplit((scheme, authority, encoded_path, parsed.query, ""))
    return NormalizedURL(canonical, scheme, host, port, path)


def _host_pattern_matches(pattern: str, host: str) -> bool:
    if pattern.startswith("*."):
        base = pattern[2:]
        return host != base and host.endswith("." + base)
    return host == pattern


def _matches_any(value: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatchcase(value, pattern) for pattern in patterns)


def require_in_scope(scope: ProgramConfig | RunScopeSnapshot, candidate_url: str) -> NormalizedURL:
    """Validate canonical URL against host, scheme, port, and path policy."""
    program = scope.program if isinstance(scope, RunScopeSnapshot) else scope
    candidate = normalize_url(candidate_url)
    rules = program.scope

    if candidate.scheme not in rules.permitted_schemes:
        raise ScopeViolation(f"scheme {candidate.scheme!r} is not permitted")

    allowed_ports = rules.permitted_ports or tuple(
        443 if scheme == "https" else 80 for scheme in rules.permitted_schemes
    )
    if candidate.port not in allowed_ports:
        raise ScopeViolation(f"port {candidate.port} is not permitted")

    if any(_host_pattern_matches(pattern, candidate.host) for pattern in rules.excluded_hosts):
        raise ScopeViolation("hostname is explicitly excluded")
    if not any(_host_pattern_matches(pattern, candidate.host) for pattern in rules.in_scope_hosts):
        raise ScopeViolation("hostname is not explicitly in scope")

    if _matches_any(candidate.path, (*rules.path_exclusions, *rules.excluded_paths)):
        raise ScopeViolation("path is explicitly excluded")
    if rules.path_allowlist and not _matches_any(candidate.path, rules.path_allowlist):
        raise ScopeViolation("path does not match the configured allowlist")
    return candidate


def _canonical_scope_hash(program: ProgramConfig) -> str:
    canonical = json.dumps(
        program.model_dump(mode="json"), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def create_run_snapshot(program: ProgramConfig) -> RunScopeSnapshot:
    """Freeze validated scope data and derive its stable SHA-256 identity."""
    return RunScopeSnapshot(
        program=program,
        scope_hash=_canonical_scope_hash(program),
        created_at=datetime.now(UTC),
    )


def resolve_dns_addresses(host: str) -> tuple[str, ...]:
    """Resolve a hostname once; returned addresses are later pinned for connect."""
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        try:
            results = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ScopeViolation(f"DNS resolution failed: {exc}") from exc
        addresses = {str(result[4][0]).split("%", 1)[0] for result in results}
    else:
        addresses = {literal.compressed}
    if not addresses:
        raise ScopeViolation("DNS returned no addresses")
    return tuple(sorted(addresses, key=lambda item: (ipaddress.ip_address(item).version, item)))


def validate_public_addresses(
    host: str,
    addresses: tuple[str, ...] | list[str],
    excluded_ranges: tuple[str, ...] = (),
    *,
    private_lab: bool = False,
) -> tuple[str, ...]:
    """Reject unsafe DNS answers, allowing private ranges only for named lab hosts."""
    if not addresses:
        raise ScopeViolation("DNS returned no addresses")
    networks = tuple(ipaddress.ip_network(value, strict=False) for value in excluded_ranges)
    normalized: set[str] = set()
    for value in addresses:
        try:
            address = ipaddress.ip_address(value.split("%", 1)[0])
        except ValueError as exc:
            raise ScopeViolation(f"DNS returned an invalid IP address for {host}") from exc
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        if private_lab:
            if (
                address.is_global
                or address.is_multicast
                or address.is_unspecified
                or address.is_reserved
                or not (address.is_private or address.is_loopback or address.is_link_local)
            ):
                raise ScopeViolation(f"private lab host {host} resolved outside private lab ranges: {address}")
        elif not address.is_global:
            raise ScopeViolation(f"DNS returned a non-public address for {host}: {address}")
        if any(address.version == network.version and address in network for network in networks):
            raise ScopeViolation(f"DNS address for {host} matches an excluded IP range")
        normalized.add(address.compressed)
    return tuple(sorted(normalized, key=lambda item: (ipaddress.ip_address(item).version, item)))


def resolve_and_validate(
    host: str,
    resolver: Callable[[str], Iterable[str]] | None = resolve_dns_addresses,
    excluded_ranges: tuple[str, ...] = (),
    *,
    private_lab: bool = False,
) -> tuple[str, ...]:
    selected_resolver = resolver or resolve_dns_addresses
    return validate_public_addresses(host, tuple(selected_resolver(host)), excluded_ranges, private_lab=private_lab)


def resolve_redirect(base_url: str, location: str) -> str:
    """Resolve a Location header; scope validation remains a separate required step."""
    if not location or any(ord(char) < 32 or ord(char) == 127 for char in location):
        raise ScopeViolation("redirect has an empty or invalid Location header")
    return urljoin(base_url, location)
