---
skill_id: cache-poisoning
version: 0.2.0
vulnerability_name: Web cache poisoning
vulnerability_type: CACHE_POISONING
applicable_technologies:
- HTTP caches
references:
- https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/
selection:
  manual_only: true
---

# Web cache poisoning analysis skill

## Definition and threat model

An unkeyed input changes a cacheable response seen by another requester. This is a candidate pattern, not a verified vulnerability; establish the actual trust boundary and impact before reporting.

## Preconditions and attacker capabilities

Use supplied code, saved artifacts, or a researcher-owned fixture. Identify who controls the input, which principal or process acts on it, and the intended security rule. Do not infer attacker control from a variable name or a single response. Any target-side action must pass the active frozen assessment policy.

## Candidate signals and source-to-sink checklist

- Compare cache key response variance and scope using isolated test data.
- Follow the relevant input through validation, transformations, and the final decision or sink.
- Check middleware, framework defaults, downstream services, and deployment rules that may enforce the missing control.

## Evidence that is sufficient or insufficient

Record exact source lines or sanitized request and response evidence showing the input, decision, and effect. A verified impact requires a bounded, authorized observation plus human confirmation. A scanner alert, model assertion, isolated header, or incomplete code excerpt is insufficient.

## Safe validation plan

Start with local reasoning and synthetic fixtures. If a later live comparison is necessary, use only operator-owned accounts and data, an in-scope host, and the action class and budget already allowed by the frozen policy. Prefer read-only observations. Do not use destructive, high-volume, credential-attack, or unrelated third-party tests. Stop on unexpected state changes, sensitive data, rate limits, or instability.

## Verification procedure

**Objective:** Prove whether an unkeyed input is persisted into a cached response that other clients then receive.

**Required inputs:** An owned-lab cache target and its cache indicator.

**Bounded test:** Send one request carrying an inert marker in the candidate unkeyed input, then one clean request to the same URL and compare the cached body.

**Vulnerable if:** The inert marker appears in the clean follow-up response from cache, proving the unkeyed input was persisted.

**Not vulnerable if:** The marker never appears in the cached response, or the cache key includes the input.

**Inconclusive if:** The relevant request/response pair, source path, identity context, or authorization decision is missing, ambiguous, or inconsistent between observations.

**Evidence to capture:** Both requests, both responses, cache headers, and the marker value.

**Executable contract:** `cache_poison_v1 (executable via prometheus verify: unkeyed marker only; gated by allow_state_change and allow_destructive_checks)`

## Outcomes

- `NO_BUG_FOUND`: the complete observed path enforces the relevant control or the behavior is intentionally public.
- `INSUFFICIENT_EVIDENCE`: input control, final sink, authorization, configuration, or impact remains ambiguous.
- A candidate is a hypothesis until evidence and human review establish the result.

## False positives and exclusions

- A response that is uncacheable or keyed on the varying input.
- Dead code, synthetic examples, and observations from a different deployment do not establish a live flaw.

## Confidence rubric

- Low: a plausible signal exists but the end-to-end path is missing.
- Medium: the supplied path suggests a control gap, with no approved impact observation.
- High: only a complete, reproducible, operator-confirmed evidence record; never from model output alone.

## Remediation and report notes

Align cache keys with all response-influencing inputs. Keep observed facts separate from inferred impact, cite immutable evidence, redact secrets and personal data, and leave the report as a human-reviewed draft.
