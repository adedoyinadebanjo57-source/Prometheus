# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import hashlib
import json
from dataclasses import FrozenInstanceError

import pytest
from pydantic import ValidationError

from prometheus.config import ProgramConfig, load_program_config
from prometheus.scope import (
    ScopeViolation,
    create_run_snapshot,
    normalize_url,
    require_in_scope,
)

PROGRAM_PATH = "config/programs/example-program.yaml"


def load_sample():
    return load_program_config(PROGRAM_PATH)


def test_sample_profile_is_valid_and_snapshot_hash_is_canonical() -> None:
    program = load_sample()
    snapshot = create_run_snapshot(program)
    canonical = json.dumps(program.model_dump(mode="json"), sort_keys=True, separators=(",", ":")).encode("utf-8")

    assert snapshot.scope_hash == hashlib.sha256(canonical).hexdigest()
    assert snapshot.program is program
    with pytest.raises((FrozenInstanceError, ValidationError, AttributeError)):
        snapshot.program.program_name = "changed"

    with pytest.raises(ValueError, match="does not match"):
        type(snapshot)(program, "0" * 64, snapshot.created_at)


def test_missing_or_empty_scope_fails_closed() -> None:
    with pytest.raises(ValidationError):
        ProgramConfig.model_validate({})
    with pytest.raises(ValidationError):
        ProgramConfig.model_validate(
            {
                "program_id": "empty",
                "program_name": "Empty",
                "program_url": "https://example.test",
                "authorization_reference": "policy",
                "reviewed_at": "2026-11-13",
                "reviewed_by": "operator",
                "scope": {"in_scope_hosts": []},
            }
        )


def test_exact_host_and_explicit_wildcard_boundaries() -> None:
    program = load_sample().model_copy(
        update={
            "scope": load_sample().scope.model_copy(
                update={"in_scope_hosts": ("app.example.test", "*.wild.example.test")}
            )
        }
    )

    assert require_in_scope(program, "https://app.example.test").host == "app.example.test"
    assert require_in_scope(program, "https://api.wild.example.test").host == "api.wild.example.test"
    assert require_in_scope(program, "https://deep.api.wild.example.test").host == "deep.api.wild.example.test"
    for url in (
        "https://example.test/",
        "https://sibling.example.test/",
        "https://wild.example.test/",
        "https://notwild.example.test/",
    ):
        with pytest.raises(ScopeViolation):
            require_in_scope(program, url)


def test_scheme_port_path_exclusions_and_allowlist() -> None:
    base = load_sample()
    scope = base.scope.model_copy(
        update={
            "permitted_schemes": ("https",),
            "permitted_ports": (443, 8443),
            "path_allowlist": ("/public/*",),
            "path_exclusions": ("/public/private/*",),
            "excluded_hosts": ("blocked.example.test",),
        }
    )
    program = base.model_copy(update={"scope": scope})
    assert require_in_scope(program, "https://app.example.test/public/index.html").path == "/public/index.html"
    assert require_in_scope(program, "https://app.example.test:8443/public/x").port == 8443
    for url in (
        "http://app.example.test/public/x",
        "https://app.example.test:444/public/x",
        "https://app.example.test/private/x",
        "https://app.example.test/public/private/x",
        "https://blocked.example.test/public/x",
    ):
        with pytest.raises(ScopeViolation):
            require_in_scope(program, url)


@pytest.mark.parametrize(
    "url",
    [
        "https://app.example.test/%2e%2e/admin",
        "https://app.example.test/%252e%252e/admin",
        "https://app.example.test/a/%2E./admin",
        "https://app.example.test/a%2f..%2fadmin",
        "https://user:password@app.example.test/",
        "https://app.example.test\\@evil.example/",
        "https://app.example.test:65536/",
        "file:///etc/passwd",
    ],
)
def test_ambiguous_or_unsafe_urls_are_rejected(url: str) -> None:
    with pytest.raises(ScopeViolation):
        normalize_url(url)


def test_idn_and_default_port_normalization() -> None:
    normalized = normalize_url("HTTPS://APP.EXAMPLE.TEST.:443/a/../b#fragment")
    assert normalized.host == "app.example.test"
    assert normalized.port == 443
    assert normalized.url == "https://app.example.test/b"

    internationalized = normalize_url("https://bücher.example/")
    assert internationalized.host == "xn--bcher-kva.example"


def test_ipv6_literal_is_normalized_but_non_global_resolution_is_blocked() -> None:
    normalized = normalize_url("https://[2001:4860:4860::8888]/")
    assert normalized.host == "2001:4860:4860::8888"
    assert normalized.url == "https://[2001:4860:4860::8888]/"

    with pytest.raises(ScopeViolation, match="non-public"):
        from prometheus.scope import validate_public_addresses

        validate_public_addresses("local.example", ["::1"])


def test_dns_answer_set_fails_closed_on_private_or_excluded_address() -> None:
    from prometheus.scope import validate_public_addresses

    with pytest.raises(ScopeViolation, match="non-public"):
        validate_public_addresses("app.example.test", ["93.184.216.34", "10.0.0.4"])
    with pytest.raises(ScopeViolation, match="excluded IP range"):
        validate_public_addresses("app.example.test", ["93.184.216.34"], ("93.184.216.0/24",))


def test_explicit_numeric_ip_hostname_shorthand_is_rejected() -> None:
    with pytest.raises(ScopeViolation):
        normalize_url("http://2130706433/")


def test_private_lab_host_must_be_exact_and_in_scope() -> None:
    from prometheus.config import ScopeConfig

    with pytest.raises(ValidationError, match="private_lab_hosts"):
        ScopeConfig.model_validate(
            {
                "in_scope_hosts": ["*.lab.example.test"],
                "private_lab_hosts": ["lab.example.test"],
            }
        )
