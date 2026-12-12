---
skill_id: cache-deception
version: 0.2.0
vulnerability_name: Web cache deception
vulnerability_type: CACHE_DECEPTION
applicable_technologies:
- HTTP caches
references:
- https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/
selection:
  manual_only: true
---

# Web cache deception analysis skill

## Definition and threat model

A private response is cached under a public-looking path. This is a candidate pattern, not a verified vulnerability; establish the actual trust boundary and impact before reporting.

## Preconditions and attacker capabilities

Use supplied code, saved artifacts, or a researcher-owned fixture. Identify who controls the input, which principal or process acts on it, and the intended security rule. Do not infer attacker control from a variable name or a single response. Any target-side action must pass the active frozen assessment policy.

## Candidate signals and source-to-sink checklist

- Inspect cache rules path normalization and authenticated response headers.
- Follow the relevant input through validation, transformations, and the final decision or sink.
- Check middleware, framework defaults, downstream services, and deployment rules that may enforce the missing control.

## Evidence that is sufficient or insufficient

Record exact source lines or sanitized request and response evidence showing the input, decision, and effect. A verified impact requires a bounded, authorized observation plus human confirmation. A scanner alert, model assertion, isolated header, or incomplete code excerpt is insufficient.

## Safe validation plan

Start with local reasoning and synthetic fixtures. If a later live comparison is necessary, use only operator-owned accounts and data, an in-scope host, and the action class and budget already allowed by the frozen policy. Prefer read-only observations. Do not use destructive, high-volume, credential-attack, or unrelated third-party tests. Stop on unexpected state changes, sensitive data, rate limits, or instability.

## Verification procedure

**Objective:** Prove whether the cache key omits a component whose value changes the response, allowing one URL to serve content generated for a different request context.

**Required inputs:** The cached URL, its response headers (Age, Cache-Control, Vary, X-Cache), and the varying request component.

**Bounded test:** Compare one origin response with one cache-served response for the same URL while changing a single header or query component with an inert marker.

**Vulnerable if:** The cache serves a response that reflects the changed component while the origin does not, or serves private content to a different context.

**Not vulnerable if:** The response is identical across the changed component, or Vary/cache key includes it so no context bleed occurs.

**Inconclusive if:** The relevant request/response pair, source path, identity context, or authorization decision is missing, ambiguous, or inconsistent between observations.

**Evidence to capture:** The exact request and response (method, URL, status, relevant headers, body hash) or source file with line range, plus the run ID, scope hash, policy decision ID, and redaction status.

**Executable contract:** `cache_key_diff_v1 (executable via prometheus verify: read-only cache comparison)`

## Outcomes

- `NO_BUG_FOUND`: the complete observed path enforces the relevant control or the behavior is intentionally public.
- `INSUFFICIENT_EVIDENCE`: input control, final sink, authorization, configuration, or impact remains ambiguous.
- A candidate is a hypothesis until evidence and human review establish the result.

## False positives and exclusions

- An explicitly public response with no private content.
- Dead code, synthetic examples, and observations from a different deployment do not establish a live flaw.

## Confidence rubric

- Low: a plausible signal exists but the end-to-end path is missing.
- Medium: the supplied path suggests a control gap, with no approved impact observation.
- High: only a complete, reproducible, operator-confirmed evidence record; never from model output alone.

## Remediation and report notes

Mark private responses uncacheable and align route and cache interpretation. Keep observed facts separate from inferred impact, cite immutable evidence, redact secrets and personal data, and leave the report as a human-reviewed draft.
