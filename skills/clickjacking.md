---
skill_id: clickjacking
version: 0.2.0
vulnerability_name: Clickjacking exposure
vulnerability_type: CLICKJACKING
applicable_technologies:
- browser UI
references:
- https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/
selection:
  manual_only: true
---

# Clickjacking exposure analysis skill

## Definition and threat model

A sensitive page can be embedded in an untrusted frame. This is a candidate pattern, not a verified vulnerability; establish the actual trust boundary and impact before reporting.

## Preconditions and attacker capabilities

Use supplied code, saved artifacts, or a researcher-owned fixture. Identify who controls the input, which principal or process acts on it, and the intended security rule. Do not infer attacker control from a variable name or a single response. Any target-side action must pass the active frozen assessment policy.

## Candidate signals and source-to-sink checklist

- Inspect framing controls and whether the framed action is sensitive.
- Follow the relevant input through validation, transformations, and the final decision or sink.
- Check middleware, framework defaults, downstream services, and deployment rules that may enforce the missing control.

## Evidence that is sufficient or insufficient

Record exact source lines or sanitized request and response evidence showing the input, decision, and effect. A verified impact requires a bounded, authorized observation plus human confirmation. A scanner alert, model assertion, isolated header, or incomplete code excerpt is insufficient.

## Safe validation plan

Start with local reasoning and synthetic fixtures. If a later live comparison is necessary, use only operator-owned accounts and data, an in-scope host, and the action class and budget already allowed by the frozen policy. Prefer read-only observations. Do not use destructive, high-volume, credential-attack, or unrelated third-party tests. Stop on unexpected state changes, sensitive data, rate limits, or instability.

## Verification procedure

**Objective:** Prove whether a sensitive page can be framed by a third-party origin because the response omits framing protection.

**Required inputs:** The target page URL and its response headers.

**Bounded test:** Read X-Frame-Options and CSP frame-ancestors, then load the page in a local harness page on a different origin owned by the operator.

**Vulnerable if:** The page renders inside the foreign-origin frame and contains a sensitive state-changing control.

**Not vulnerable if:** The response sends DENY/SAMEORIGIN or a frame-ancestors directive that blocks the foreign origin, or the page has no sensitive action.

**Inconclusive if:** The relevant request/response pair, source path, identity context, or authorization decision is missing, ambiguous, or inconsistent between observations.

**Evidence to capture:** Header values, harness screenshot, and the framed page URL.

**Executable contract:** `frame_protection_v1 (executable via prometheus verify: header observation is deterministic; framing proof needs an owned lab)`

## Outcomes

- `NO_BUG_FOUND`: the complete observed path enforces the relevant control or the behavior is intentionally public.
- `INSUFFICIENT_EVIDENCE`: input control, final sink, authorization, configuration, or impact remains ambiguous.
- A candidate is a hypothesis until evidence and human review establish the result.

## False positives and exclusions

- An intentionally embeddable public page with no sensitive action.
- Dead code, synthetic examples, and observations from a different deployment do not establish a live flaw.

## Confidence rubric

- Low: a plausible signal exists but the end-to-end path is missing.
- Medium: the supplied path suggests a control gap, with no approved impact observation.
- High: only a complete, reproducible, operator-confirmed evidence record; never from model output alone.

## Remediation and report notes

Set an appropriate frame-ancestors policy. Keep observed facts separate from inferred impact, cite immutable evidence, redact secrets and personal data, and leave the report as a human-reviewed draft.
