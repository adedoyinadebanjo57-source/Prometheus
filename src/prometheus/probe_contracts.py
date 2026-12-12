# SPDX-License-Identifier: AGPL-3.0-only
"""Low-level method, header, body and risk limits for native verification probes.

The values here are the hard ceiling for every probe. A skill contract may use
less, never more. Credential-bearing and framing headers are listed so the
network layer can accept them for authorized probes and redact their values.
"""

from __future__ import annotations

# Methods a verification probe may use. The per-validator map below narrows this.
_PROBE_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})

# Read-only observation.
_READ = ("GET", "HEAD")
_READ_POST = ("GET", "HEAD", "POST")
_WRITE_POST = ("GET", "HEAD", "POST", "PUT", "PATCH")
_DELETE_POST = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")
# State-changing and framing probes.
_STATE = ("GET", "POST", "PUT", "PATCH")
_FRAMING = ("POST",)

# Every validator id used by `skills/*.md` and the verification registry.
VALIDATOR_METHODS: dict[str, tuple[str, ...]] = {
    "api_inventory_diff_v1": ("GET", "HEAD", "OPTIONS"),
    "auth_matrix_v1": _READ_POST,
    "role_matrix_v1": _READ_POST,
    "business_logic_state_v1": _WRITE_POST,
    "cache_key_diff_v1": _READ,
    "cache_poison_v1": _READ,
    "frame_protection_v1": _READ,
    "client_redirect_trace_v1": _READ,
    "command_boundary_v1": _READ_POST,
    "cors_origin_matrix_v1": _READ,
    "csrf_state_change_v1": _FRAMING,
    "deserialization_type_v1": _FRAMING,
    "dom_clobber_map_v1": _READ,
    "error_disclosure_v1": _READ_POST,
    "inclusion_boundary_v1": _READ_POST,
    "upload_boundary_v1": _FRAMING,
    "graphql_authz_v1": _READ_POST,
    "header_split_v1": _READ_POST,
    "host_header_trust_v1": _READ_POST,
    "idor_pairwise_v1": _DELETE_POST,
    "jwt_verification_v1": _READ_POST,
    "ldap_filter_boundary_v1": _READ_POST,
    "audit_event_check_v1": _FRAMING,
    "mass_assignment_v1": ("GET", "POST", "PUT", "PATCH"),
    "mfa_enforcement_v1": _READ_POST,
    "nosql_operator_v1": _READ_POST,
    "oauth_binding_v1": _READ_POST,
    "redirect_allowlist_v1": _READ,
    "reset_token_v1": _READ_POST,
    "path_boundary_v1": _READ_POST,
    "prototype_merge_v1": _READ_POST,
    "race_pair_v1": _FRAMING,
    "smuggling_desync_v1": _FRAMING,
    "resource_amplification_v1": _READ_POST,
    "header_security_observation_v1": _READ,
    "flow_state_v1": _WRITE_POST,
    "exposure_scan_v1": _READ,
    "session_lifecycle_v1": _READ_POST,
    "sql_syntax_probe_v1": _READ_POST,
    "ssrf_callback_v1": _READ_POST,
    "template_eval_v1": _READ_POST,
    "subdomain_claim_v1": _READ,
    "external_data_trust_v1": _READ,
    "crypto_profile_v1": _READ,
    "websocket_authz_v1": _READ,
    "xpath_boundary_v1": _READ_POST,
    "inert_marker_xss_v1": _READ_POST,
    "xxe_entity_v1": _FRAMING,
    "custom_operator_probe_v1": _WRITE_POST,
}

# Validators that only read state. Everything else is considered active.
READ_ONLY_VALIDATORS = frozenset(
    validator for validator, methods in VALIDATOR_METHODS.items() if set(methods) <= {"GET", "HEAD", "OPTIONS"}
)

# Validators that may change application state even with a GET (for example a
# logout link or a cache-poisoning follow-up). They need the state-change switch.
STATE_CHANGE_VALIDATORS = frozenset(
    {
        "csrf_state_change_v1",
        "mass_assignment_v1",
        "business_logic_state_v1",
        "flow_state_v1",
        "reset_token_v1",
        "session_lifecycle_v1",
        "mfa_enforcement_v1",
        "upload_boundary_v1",
        "cache_poison_v1",
        "audit_event_check_v1",
        "race_pair_v1",
        "smuggling_desync_v1",
        "oauth_binding_v1",
        "websocket_authz_v1",
    }
)

# Validators that can disrupt availability or request framing. They need the
# destructive-check switch and, unless explicitly waived, an owned lab host.
DESTRUCTIVE_VALIDATORS = frozenset(
    {
        "race_pair_v1",
        "smuggling_desync_v1",
        "resource_amplification_v1",
        "cache_poison_v1",
    }
)

# Validators whose payload can be interpreted as shell/filter/template syntax.
METACHARACTER_VALIDATORS = frozenset(
    {
        "command_boundary_v1",
        "ldap_filter_boundary_v1",
        "nosql_operator_v1",
        "xpath_boundary_v1",
        "template_eval_v1",
    }
)

# Validators that prove execution by calling the operator callback.
CALLBACK_VALIDATORS = frozenset(
    {
        "ssrf_callback_v1",
        "xxe_entity_v1",
        "inert_marker_xss_v1",
        "template_eval_v1",
    }
)

# Validators that need two authenticated identities.
IDENTITY_VALIDATORS = frozenset(
    {
        "idor_pairwise_v1",
        "role_matrix_v1",
        "auth_matrix_v1",
        "mfa_enforcement_v1",
        "session_lifecycle_v1",
        "csrf_state_change_v1",
        "mass_assignment_v1",
        "business_logic_state_v1",
        "flow_state_v1",
        "graphql_authz_v1",
        "websocket_authz_v1",
        "jwt_verification_v1",
        "oauth_binding_v1",
        "reset_token_v1",
        "api_inventory_diff_v1",
    }
)

HEADER_ALLOWLIST = frozenset(
    {
        "accept",
        "accept-language",
        "user-agent",
        "origin",
        "referer",
        "host",
        "x-forwarded-host",
        "x-forwarded-for",
        "x-forwarded-proto",
        "x-real-ip",
        "x-original-url",
        "x-rewrite-url",
        "cookie",
        "authorization",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-requested-with",
        "x-http-method-override",
        "cache-control",
        "pragma",
        "if-none-match",
        "if-modified-since",
        "range",
        "upgrade",
        "connection",
        "sec-websocket-key",
        "sec-websocket-version",
    }
)

SENSITIVE_HEADERS = frozenset(
    {
        "cookie",
        "authorization",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
        "x-xsrf-token",
    }
)

BODY_CONTENT_TYPES = frozenset(
    {
        "application/x-www-form-urlencoded",
        "application/json",
        "application/xml",
        "text/xml",
        "text/plain",
        "multipart/form-data",
    }
)

MAX_PROBE_BODY_BYTES = 16_384
MAX_PROBE_HEADERS = 20


def methods_for(validator_id: str) -> tuple[str, ...]:
    try:
        return VALIDATOR_METHODS[validator_id]
    except KeyError as exc:
        raise ValueError(f"validator {validator_id!r} is not registered") from exc


def check_probe_request(
    *,
    validator_id: str,
    method: str,
    headers: tuple[tuple[str, str], ...],
    body: bytes | None,
    content_type: str | None,
) -> None:
    """Raise ValueError when a probe request exceeds the registry ceiling."""
    allowed_methods = methods_for(validator_id)
    if method.upper() not in allowed_methods:
        raise ValueError(f"validator {validator_id!r} permits only {', '.join(allowed_methods)}")
    if len(headers) > MAX_PROBE_HEADERS:
        raise ValueError("probe request carries too many headers")
    names = [name.casefold() for name, _value in headers]
    if len(names) != len(set(names)):
        raise ValueError("probe request headers must be unique")
    for name, value in headers:
        if name.casefold() not in HEADER_ALLOWLIST:
            raise ValueError(f"probe header {name!r} is not allowlisted")
        if not isinstance(value, str) or not value or len(value) > 4096:
            raise ValueError("probe header values must be bounded non-empty strings")
        if "\r" in value or "\n" in value:
            raise ValueError("probe header values cannot contain line breaks")
    if body is not None:
        if len(body) > MAX_PROBE_BODY_BYTES:
            raise ValueError("probe body exceeds the bounded size limit")
        base_type = (content_type or "").split(";", 1)[0].strip().lower()
        if not base_type or base_type not in BODY_CONTENT_TYPES:
            raise ValueError("probe body requires an allowlisted content type")
    elif content_type is not None:
        raise ValueError("probe content type requires a body")
