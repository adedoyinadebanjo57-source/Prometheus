# SPDX-License-Identifier: AGPL-3.0-only
"""Native verification contracts, planners, evaluators and engine safety."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import httpx
import pytest

from prometheus.config import (
    VerificationConfig,
    load_program_config,
)
from prometheus.probe_contracts import check_probe_request
from prometheus.scope import create_run_snapshot
from prometheus.verification import engine as engine_module
from prometheus.verification.contracts import CONTRACTS, contract_for
from prometheus.verification.evaluators import evaluate
from prometheus.verification.models import (
    CallbackProfile,
    Identity,
    Observation,
    ProbeContext,
    ProbeRequest,
)
from prometheus.verification.planner import build_requests

SKILLS = Path("skills")
PROGRAM_PATH = "config/programs/example-program.yaml"


def _context(skill_id: str) -> ProbeContext:
    return ProbeContext(
        skill_id=skill_id,
        target_url="https://app.example.test/item?id=1",
        method="GET",
        parameter="id",
        identities=(
            Identity("user-a", (("Cookie", "session=user-a"),)),
            Identity("user-b", (("Cookie", "session=user-b"),)),
            Identity("mfa-partial", (("Cookie", "session=partial"),)),
        ),
        identity_urls=(
            "https://app.example.test/item?id=11",
            "https://app.example.test/item?id=22",
        ),
        callback=CallbackProfile(
            "https://callback.example.test",
            "probe-token",
            "https://callback.example.test/poll",
        ),
        source_text="const target = req.query.id; window.location = target;",
        fixture_marker="SAFE_FIXTURE_MARKER",
        expected_field="role",
        reset_url="https://app.example.test/reset",
        logout_url="https://app.example.test/logout",
        documented_routes=("https://app.example.test/api/v1/items",),
        observed_routes=(
            "https://app.example.test/api/v1/items",
            "https://app.example.test/api/internal",
        ),
        extra={
            "state_steps": "https://app.example.test/step1,https://app.example.test/step2",
            "audit_events": "SAFE_AUDIT_9f2c present",
            "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLWEifQ.signature",
        },
    )


def test_every_skillfile_has_a_contract() -> None:
    skill_ids = {path.stem for path in SKILLS.glob("*.md")}
    assert skill_ids == set(CONTRACTS), sorted(skill_ids ^ set(CONTRACTS))


def test_every_contract_declares_a_registered_validator_and_methods() -> None:
    for skill_id, contract in CONTRACTS.items():
        assert contract.skill_id == skill_id
        assert contract.methods, skill_id
        assert contract.action_class in {"low_impact_validation", "active_validation"}


def test_every_contract_kind_has_a_planner_and_an_evaluator() -> None:
    from prometheus.verification import evaluators as evaluators_module
    from prometheus.verification import planner as planner_module

    for contract in CONTRACTS.values():
        assert contract.kind in planner_module._PLANNERS, contract.skill_id
        assert contract.kind in evaluators_module._EVALUATORS, contract.skill_id


def test_every_planner_request_stays_inside_its_registry_ceiling() -> None:
    for skill_id, contract in CONTRACTS.items():
        requests = build_requests(contract, _context(skill_id))
        for request in requests:
            check_probe_request(
                validator_id=contract.validator_id,
                method=request.method,
                headers=request.headers,
                body=request.body,
                content_type=request.content_type,
            )


def test_every_skillfile_names_its_registered_contract() -> None:
    import re

    for path in SKILLS.glob("*.md"):
        text = path.read_text(encoding="utf-8")
        line = next(item for item in text.splitlines() if item.startswith("**Executable contract:**"))
        match = re.search(r"`([a-z][a-z0-9_]+_v1)", line)
        assert match is not None, path.name
        assert match.group(1) == CONTRACTS[path.stem].validator_id, path.name
        assert "contract_pending" not in line, path.name
        assert "executable via prometheus verify" in line, path.name


def _decision(validator_id: str, method: str, url: str):
    class _Authorization:
        allowed = True
        validator_id_ = validator_id

    authorization = _Authorization()
    authorization.validator_id = validator_id
    authorization.method = method
    authorization.target_url = url
    return authorization


# --------------------------------------------------------------------------- #
# Evaluators
# --------------------------------------------------------------------------- #


def _req(label: str = "probe", url: str = "https://app.example.test/item?id=SAFE") -> ProbeRequest:
    return ProbeRequest(label, "GET", url)


def _evaluate(skill_id: str, observations, requests=None) -> tuple[str, str, str]:
    contract = contract_for(skill_id)
    return evaluate(contract, _context(skill_id), tuple(observations), requests or (_req(),))


def test_reflection_executable_payload_is_vulnerable() -> None:
    payload = '"><img src=x onerror=alert(1)>'
    from urllib.parse import urlencode

    url = "https://app.example.test/item?" + urlencode({"id": payload})
    request = ProbeRequest("probe", "GET", url)
    outcome, confidence, _ = _evaluate(
        "xss",
        (Observation("probe", 200, {}, f"<html>{payload}</html>"),),
        (request,),
    )
    assert outcome == "vulnerable"
    assert confidence == "medium"


def test_reflection_encoded_payload_is_not_vulnerable() -> None:
    request = ProbeRequest(
        "probe",
        "GET",
        "https://app.example.test/?q=" + "INERT_MARKER_ABC123",
    )
    outcome, _, _ = _evaluate(
        "xss",
        (Observation("probe", 200, {}, "<html>INERT_MARKER_ABC123</html>"),),
        (request,),
    )
    assert outcome == "not_vulnerable"


def test_template_arithmetic_evaluation_is_vulnerable() -> None:
    from urllib.parse import urlencode

    value = "{{7*7}}SAFE_TEMPLATE_ABC"
    request = ProbeRequest(
        "probe",
        "GET",
        "https://app.example.test/item?" + urlencode({"id": value}),
    )
    outcome, confidence, _ = _evaluate(
        "ssti",
        (
            Observation("baseline", 200, {}, "value"),
            Observation("probe", 200, {}, "49SAFE_TEMPLATE_ABC"),
        ),
        (request,),
    )
    assert (outcome, confidence) == ("vulnerable", "high")


def test_template_literally_rendered_is_not_vulnerable() -> None:
    from urllib.parse import urlencode

    value = "{{7*7}}SAFE_TEMPLATE_ABC"
    request = ProbeRequest(
        "probe",
        "GET",
        "https://app.example.test/item?" + urlencode({"id": value}),
    )
    outcome, confidence, _ = _evaluate("ssti", (Observation("probe", 200, {}, value),), (request,))
    assert (outcome, confidence) == ("not_vulnerable", "high")


def test_sql_syntax_error_new_to_the_quote_probe_is_vulnerable() -> None:
    requests = (
        ProbeRequest("baseline", "GET", "https://app.example.test/?id=SAFE_SQLI_A"),
        ProbeRequest("control", "GET", "https://app.example.test/?id=SAFE_SQLI_A_control"),
        ProbeRequest("probe", "GET", "https://app.example.test/?id=SAFE_SQLI_A%27"),
    )
    outcome, confidence, _ = _evaluate(
        "sql-injection",
        (
            Observation("baseline", 200, {}, "one"),
            Observation("control", 200, {}, "one"),
            Observation("probe", 500, {}, "SQLSTATE[42000]: syntax error at or near"),
        ),
        requests,
    )
    assert (outcome, confidence) == ("vulnerable", "high")


def test_cors_reflected_origin_with_credentials_is_vulnerable() -> None:
    outcome, confidence, _ = _evaluate(
        "cors",
        (
            Observation(
                "origin_a",
                200,
                {
                    "access-control-allow-origin": "https://a-1.example.com",
                    "access-control-allow-credentials": "true",
                },
                "",
            ),
        ),
        (
            ProbeRequest(
                "origin_a", "GET", "https://app.example.test/", headers=(("Origin", "https://a-1.example.com"),)
            ),
        ),
    )
    assert (outcome, confidence) == ("vulnerable", "high")


def test_missing_framing_protection_is_vulnerable() -> None:
    outcome, _, _ = _evaluate("clickjacking", (Observation("frame", 200, {}, "ok"),))
    assert outcome == "vulnerable"


def test_frame_ancestors_is_not_vulnerable() -> None:
    outcome, _, _ = _evaluate(
        "clickjacking", (Observation("frame", 200, {"content-security-policy": "frame-ancestors 'none'"}, ""),)
    )
    assert outcome == "not_vulnerable"


def test_external_redirect_location_is_vulnerable() -> None:
    request = ProbeRequest(
        "probe",
        "GET",
        "https://app.example.test/go?id=https%3A%2F%2Fevil.example.com%2F",
    )
    outcome, confidence, _ = _evaluate(
        "open-redirect", (Observation("probe", 302, {"location": "https://evil.example.com/"}, ""),), (request,)
    )
    assert (outcome, confidence) == ("vulnerable", "high")


def test_cross_account_object_read_is_vulnerable() -> None:
    outcome, confidence, _ = _evaluate(
        "idor",
        (
            Observation("owner_a", 200, {}, "object-a"),
            Observation("owner_b", 200, {}, "object-b"),
            Observation("cross_a_to_b", 200, {}, "object-b"),
            Observation("cross_b_to_a", 403, {}, ""),
        ),
    )
    assert (outcome, confidence) == ("vulnerable", "high")


def test_cross_account_denial_is_not_vulnerable() -> None:
    outcome, _, _ = _evaluate(
        "idor",
        (
            Observation("owner_a", 200, {}, "object-a"),
            Observation("owner_b", 200, {}, "object-b"),
            Observation("cross_a_to_b", 403, {}, ""),
        ),
    )
    assert outcome == "not_vulnerable"


def test_csrf_without_token_is_vulnerable() -> None:
    outcome, confidence, _ = _evaluate(
        "csrf",
        (Observation("no_token", 200, {}, "saved"),),
    )
    assert (outcome, confidence) == ("vulnerable", "high")


def test_mass_assignment_readback_is_vulnerable() -> None:
    outcome, _, _ = _evaluate(
        "mass-assignment",
        (
            Observation("update", 200, {}, "{}"),
            Observation("readback", 200, {}, '{"role":"prometheus-probe"}'),
        ),
    )
    assert outcome == "vulnerable"


def test_workflow_final_step_without_prerequisites_is_vulnerable() -> None:
    outcome, _, _ = _evaluate("business-logic", (Observation("skip_final", 200, {}, "order placed"),))
    assert outcome == "vulnerable"


def test_workflow_final_step_refused_without_prerequisites_is_not_vulnerable() -> None:
    outcome, _, _ = _evaluate("business-logic", (Observation("skip_final", 409, {}, "checkout not started"),))
    assert outcome == "not_vulnerable"


def test_callback_hit_is_vulnerable() -> None:
    outcome, confidence, _ = _evaluate("ssrf", (Observation("probe", 200, {}, "", callback_hits=("probe-token",)),))
    assert (outcome, confidence) == ("vulnerable", "high")


def test_no_callback_hit_is_not_vulnerable() -> None:
    outcome, _, _ = _evaluate("ssrf", (Observation("probe", 200, {}, ""),))
    assert outcome == "not_vulnerable"


def test_header_split_is_vulnerable() -> None:
    outcome, _, _ = _evaluate("header-injection", (Observation("probe", 200, {"x-probe-abc": "1"}, ""),))
    assert outcome == "vulnerable"


def test_host_header_reflection_is_vulnerable() -> None:
    outcome, _, _ = _evaluate(
        "host-header", (Observation("host", 200, {}, "https://prometheus-abc.example.com/reset"),)
    )
    assert outcome == "vulnerable"


def test_cache_poison_clean_hit_is_vulnerable() -> None:
    outcome, _, _ = _evaluate(
        "cache-poisoning",
        (
            Observation("poison", 200, {}, "cached"),
            Observation("clean", 200, {}, "SAFE_FIXTURE_MARKER"),
        ),
    )
    assert outcome == "vulnerable"


def test_cache_key_variation_is_vulnerable() -> None:
    outcome, _, _ = _evaluate(
        "cache-deception",
        (
            Observation("baseline", 200, {}, "one"),
            Observation("variant", 200, {"x-cache": "HIT"}, "two"),
        ),
    )
    assert outcome == "vulnerable"


def test_cache_key_without_an_indicator_is_inconclusive() -> None:
    outcome, _, _ = _evaluate(
        "cache-deception",
        (
            Observation("baseline", 200, {}, "one"),
            Observation("variant", 200, {}, "two"),
        ),
    )
    assert outcome == "inconclusive"


def test_cache_poison_without_an_indicator_is_inconclusive() -> None:
    outcome, _, _ = _evaluate(
        "cache-poisoning",
        (
            Observation("poison", 200, {}, "cached"),
            Observation("clean", 200, {}, "clean response"),
        ),
    )
    assert outcome == "inconclusive"


def test_amplification_is_vulnerable() -> None:
    outcome, _, _ = _evaluate(
        "resource-consumption",
        (
            Observation("baseline", 200, {}, "x"),
            Observation("probe", 200, {}, "A" * 200_000),
        ),
    )
    assert outcome == "vulnerable"


def test_undocumented_route_is_vulnerable() -> None:
    outcome, _, _ = _evaluate("api-inventory", (Observation("route_0", 200, {}, "secret route"),))
    assert outcome == "vulnerable"


def test_graphql_sensitive_data_is_vulnerable() -> None:
    outcome, _, _ = _evaluate(
        "graphql",
        (
            Observation("introspection", 200, {}, '{"data":{}}'),
            Observation("sensitive", 200, {}, '{"data":{"viewer":{"email":"a@b.c"}}}'),
        ),
    )
    assert outcome == "vulnerable"


def test_websocket_upgrade_is_vulnerable() -> None:
    outcome, confidence, _ = _evaluate("websocket", (Observation("handshake", 101, {}, ""),))
    assert (outcome, confidence) == ("vulnerable", "high")


def test_unsigned_jwt_acceptance_is_vulnerable() -> None:
    outcome, _, _ = _evaluate(
        "jwt",
        (
            Observation("valid", 200, {}, "ok"),
            Observation("unsigned", 200, {}, "ok"),
        ),
    )
    assert outcome == "vulnerable"


def test_session_after_logout_is_vulnerable() -> None:
    outcome, _, _ = _evaluate(
        "session-management",
        (
            Observation("valid", 200, {}, "ok"),
            Observation("logout", 200, {}, "bye"),
            Observation("after_logout", 200, {}, "ok"),
        ),
    )
    assert outcome == "vulnerable"


def test_invalid_credential_acceptance_is_vulnerable() -> None:
    outcome, _, _ = _evaluate(
        "authentication",
        (
            Observation("valid", 200, {}, "ok"),
            Observation("invalid", 200, {}, "ok"),
        ),
    )
    assert outcome == "vulnerable"


def test_partial_mfa_identity_acceptance_is_vulnerable() -> None:
    outcome, _, _ = _evaluate(
        "mfa",
        (
            Observation("valid", 200, {}, "ok"),
            Observation("invalid", 200, {}, "ok"),
        ),
    )
    assert outcome == "vulnerable"


def test_invalid_reset_token_acceptance_is_vulnerable() -> None:
    outcome, _, _ = _evaluate("password-reset", (Observation("probe", 200, {}, "password changed"),))
    assert outcome == "vulnerable"


def test_reset_rejection_is_not_vulnerable() -> None:
    outcome, _, _ = _evaluate("password-reset", (Observation("probe", 400, {}, "Invalid or expired token"),))
    assert outcome == "not_vulnerable"


def test_race_both_successes_is_vulnerable() -> None:
    outcome, _, _ = _evaluate(
        "race-condition",
        (
            Observation("race_a", 200, {}, "ok"),
            Observation("race_b", 200, {}, "ok"),
        ),
    )
    assert outcome == "vulnerable"


def test_smuggled_header_is_vulnerable() -> None:
    outcome, _, _ = _evaluate("request-smuggling", (Observation("probe", 200, {"x-probe-smuggled": "1"}, ""),))
    assert outcome == "vulnerable"


def test_inclusion_marker_is_vulnerable() -> None:
    outcome, _, _ = _evaluate(
        "path-traversal",
        (
            Observation("baseline", 200, {}, "welcome"),
            Observation("probe", 200, {}, "SAFE_FIXTURE_MARKER"),
        ),
    )
    assert outcome == "vulnerable"


def test_command_marker_reflection_is_not_execution() -> None:
    request = ProbeRequest(
        "probe",
        "GET",
        "https://app.example.test/item?id=%3Bprintf+SAFE_CMD_ABC123",
    )
    outcome, _, _ = _evaluate(
        "command-injection",
        (
            Observation("baseline", 200, {}, "plain"),
            Observation("probe", 200, {}, ";printf SAFE_CMD_ABC123"),
        ),
        (ProbeRequest("baseline", "GET", "https://app.example.test/item?id=x"), request),
    )
    assert outcome == "inconclusive"


def test_upload_acceptance_without_retrieval_is_inconclusive() -> None:
    outcome, _, _ = _evaluate("file-upload", (Observation("upload", 200, {}, "upload accepted"),))
    assert outcome == "inconclusive"


def test_upload_acceptance_with_retrieval_is_vulnerable() -> None:
    outcome, _, _ = _evaluate("file-upload", (Observation("upload", 200, {}, "SAFE_FIXTURE_MARKER"),))
    assert outcome == "vulnerable"


def test_type_confusion_server_error_is_vulnerable() -> None:
    outcome, _, _ = _evaluate(
        "deserialization",
        (
            Observation("baseline", 200, {}, "ok"),
            Observation("probe", 500, {}, "error"),
        ),
    )
    assert outcome == "vulnerable"


def test_error_disclosure_is_vulnerable() -> None:
    outcome, confidence, _ = _evaluate(
        "error-handling", (Observation("probe", 500, {}, "Traceback (most recent call last): ..."),)
    )
    assert (outcome, confidence) == ("vulnerable", "high")


def test_missing_security_headers_is_vulnerable() -> None:
    outcome, _, _ = _evaluate(
        "security-misconfiguration", (Observation("probe", 200, {"content-type": "text/html"}, "ok"),)
    )
    assert outcome == "vulnerable"


def test_exposed_secret_is_vulnerable() -> None:
    outcome, _, _ = _evaluate("sensitive-exposure", (Observation("probe", 200, {}, "key AKIAIOSFODNN7EXAMPLE"),))
    assert outcome == "vulnerable"


def test_exposure_without_a_completed_response_is_inconclusive() -> None:
    outcome, _, _ = _evaluate("sensitive-exposure", ())
    assert outcome == "inconclusive"


def test_unclaimed_dns_fingerprint_is_vulnerable() -> None:
    outcome, _, _ = _evaluate("subdomain-takeover", (Observation("probe", 200, {}, "NoSuchBucket"),))
    assert outcome == "vulnerable"


def test_audit_event_present_is_not_vulnerable() -> None:
    from prometheus.verification.planner import audit_marker

    context = _context("logging-monitoring")
    context = replace(context, extra={**context.extra, "audit_events": audit_marker(context) + " recorded"})
    outcome, _, _ = evaluate(contract_for("logging-monitoring"), context, (), ())
    assert outcome == "not_vulnerable"


def test_source_sink_with_tainted_parameter_is_vulnerable() -> None:
    context = _context("client-side-redirect")
    outcome, _, _ = evaluate(
        contract_for("client-side-redirect"),
        context,
        (),
        (ProbeRequest("probe", "GET", context.target_url),),
    )
    assert outcome == "vulnerable"


def test_weak_crypto_source_is_vulnerable() -> None:
    context = ProbeContext(
        skill_id="weak-cryptography",
        target_url="https://app.example.test/",
        source_text="digest = md5(password)",
    )
    outcome, _, _ = evaluate(
        contract_for("weak-cryptography"),
        context,
        (),
        (ProbeRequest("probe", "GET", context.target_url),),
    )
    assert outcome == "vulnerable"


def test_command_marker_in_response_is_vulnerable() -> None:
    request = ProbeRequest(
        "probe",
        "GET",
        "https://app.example.test/item?id=%3Bprintf+SAFE_CMD_ABC123",
    )
    outcome, confidence, _ = _evaluate(
        "command-injection",
        (
            Observation("baseline", 200, {}, "plain"),
            Observation("probe", 200, {}, "SAFE_CMD_ABC123"),
        ),
        (ProbeRequest("baseline", "GET", "https://app.example.test/item?id=x"), request),
    )
    assert (outcome, confidence) == ("vulnerable", "high")


# --------------------------------------------------------------------------- #
# Engine gating
# --------------------------------------------------------------------------- #


def _active_program():
    program = load_program_config(PROGRAM_PATH)
    return program.model_copy(
        update={
            "activity": program.activity.model_copy(
                update={
                    "permitted_classes": ("passive_collection", "active_validation"),
                }
            ),
            "execution_policy": program.execution_policy.model_copy(
                update={
                    "tools": program.execution_policy.tools.model_copy(
                        update={"low_impact_validation": True, "header_security_observation": True}
                    ),
                    "vulnerability_validation": program.execution_policy.vulnerability_validation.model_copy(
                        update={"xss_safe_poc": True, "sqli_non_destructive": True}
                    ),
                }
            ),
        }
    )


def _engine(**config) -> tuple[engine_module.VerificationEngine, VerificationConfig]:
    verification = VerificationConfig(**config)
    return engine_module.VerificationEngine(verification, create_run_snapshot(_active_program())), verification


def test_engine_blocks_disabled_skill() -> None:
    engine, _ = _engine()
    verdict = engine.run(_context("xss"))
    assert verdict.outcome == "blocked"
    assert "enabled_skills" in verdict.rationale


def test_engine_blocks_missing_callback_and_names_it() -> None:
    engine, _ = _engine(enabled_skills=("ssrf",))
    context = ProbeContext(
        skill_id="ssrf",
        target_url="https://app.example.test/fetch",
        parameter="url",
    )
    verdict = engine.run(context)
    assert verdict.outcome == "blocked"
    assert "callback" in " ".join(verdict.missing_inputs)


def test_engine_blocks_metacharacter_probe_without_switch() -> None:
    engine, _ = _engine(enabled_skills=("command-injection",))
    verdict = engine.run(_context("command-injection"))
    assert verdict.outcome == "blocked"
    assert "allow_metacharacter_probes" in verdict.rationale


def test_engine_blocks_cache_poisoning_without_the_destructive_switch() -> None:
    engine, _ = _engine(enabled_skills=("cache-poisoning",), allow_state_change=True)
    verdict = engine.run(_context("cache-poisoning"))
    assert verdict.outcome == "blocked"
    assert "allow_destructive_checks" in verdict.rationale


def test_engine_names_the_missing_bearer_token_for_jwt() -> None:
    engine, _ = _engine(enabled_skills=("jwt",))
    verdict = engine.run(replace(_context("jwt"), extra={}))
    assert verdict.outcome == "blocked"
    assert "Bearer JWT" in verdict.rationale


def test_engine_blocks_state_change_without_switch() -> None:
    engine, _ = _engine(enabled_skills=("csrf",))
    verdict = engine.run(_context("csrf"))
    assert verdict.outcome == "blocked"
    assert "allow_state_change" in verdict.rationale


def test_engine_requires_destructive_switch_and_owned_lab() -> None:
    engine, _ = _engine(enabled_skills=("race-condition",), allow_state_change=True)
    verdict = engine.run(_context("race-condition"))
    assert verdict.outcome == "blocked"
    assert "allow_destructive_checks" in verdict.rationale


def test_engine_blocks_when_policy_denies() -> None:
    program = load_program_config(PROGRAM_PATH)
    snapshot = create_run_snapshot(program)
    verification = VerificationConfig(enabled_skills=("cors",))
    verdict = engine_module.VerificationEngine(verification, snapshot).run(_context("cors"))
    assert verdict.outcome == "blocked"
    assert "policy denied" in verdict.rationale


def test_engine_runs_a_mocked_probe_and_returns_a_verdict(monkeypatch) -> None:
    class _FakeClient:
        stopped_reason = None

        def __init__(self, *args, **kwargs) -> None:
            pass

        def probe_request(self, **kwargs):
            from urllib.parse import parse_qsl, urlsplit

            value = next(
                (item for key, item in parse_qsl(urlsplit(kwargs["url"]).query) if key == "id"),
                "",
            )
            return httpx.Response(
                200,
                headers={"content-type": "text/html"},
                content=f"<html>{value}</html>".encode(),
            )

        def close(self) -> None:
            pass

    monkeypatch.setattr(engine_module, "ScopeAwareClient", _FakeClient)
    engine, _ = _engine(enabled_skills=("xss",), allow_active_xss_poc=True)
    verdict = engine.run(replace(_context("xss"), callback=None))
    assert verdict.outcome == "vulnerable"
    assert verdict.established


def test_engine_returns_blocked_when_the_client_stops(monkeypatch) -> None:
    class _StoppedClient:
        stopped_reason = "target returned HTTP 429"

        def __init__(self, *args, **kwargs) -> None:
            pass

        def probe_request(self, **kwargs):
            raise RuntimeError("should not be reached")

        def close(self) -> None:
            pass

    monkeypatch.setattr(engine_module, "ScopeAwareClient", _StoppedClient)
    engine, _ = _engine(enabled_skills=("xss",))
    verdict = engine.run(replace(_context("xss"), callback=None))
    assert verdict.outcome == "blocked"
    assert "HTTP 429" in verdict.rationale


def test_engine_redacts_identity_headers_in_audit(monkeypatch) -> None:
    events = []

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"content-type": "text/html"}, content=b"ok")

    client = engine_module.ScopeAwareClient(
        create_run_snapshot(_active_program()),
        resolver=lambda host: ("93.184.216.34",),
        _test_transport=httpx.MockTransport(handler),
        request_observer=events.append,
        max_redirects=0,
        return_redirects=True,
    )
    try:
        client.probe_request(
            validator_id="header_security_observation_v1",
            action_class="low_impact_validation",
            method="GET",
            url="https://app.example.test/",
            headers=(("Cookie", "session=secret-value"),),
            authorization=_decision(
                "header_security_observation_v1",
                "GET",
                "https://app.example.test/",
            ),
        )
    finally:
        client.close()
    started = next(event for event in events if event.stage == "started")
    assert started.request_headers["Cookie"] == "<redacted>"
    assert "secret-value" not in json.dumps(events, default=str)


def test_probe_rejects_a_method_outside_the_validator_registry() -> None:
    with pytest.raises(ValueError, match="permits only"):
        check_probe_request(
            validator_id="frame_protection_v1",
            method="POST",
            headers=(),
            body=None,
            content_type=None,
        )


def test_probe_rejects_unknown_headers() -> None:
    with pytest.raises(ValueError, match="not allowlisted"):
        check_probe_request(
            validator_id="header_security_observation_v1",
            method="GET",
            headers=(("X-Exec", "whoami"),),
            body=None,
            content_type=None,
        )
