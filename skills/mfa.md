---
skill_id: mfa
version: 0.2.0
vulnerability_name: Multi-factor authentication flow weakness
vulnerability_type: MFA_FLOW
applicable_technologies:
- authentication flows
references:
- https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/
selection:
  manual_only: true
---

# Multi-factor authentication flow weakness analysis skill

## Definition and threat model

Protected actions may accept a session before the second factor is complete. This is a candidate pattern, not a verified vulnerability; establish the actual trust boundary and impact before reporting.

## Preconditions and attacker capabilities

Use supplied code, saved artifacts, or a researcher-owned fixture. Identify who controls the input, which principal or process acts on it, and the intended security rule. Do not infer attacker control from a variable name or a single response. Any target-side action must pass the active frozen assessment policy.

## Candidate signals and source-to-sink checklist

- Trace assurance state across login recovery refresh and sensitive actions.
- Follow the relevant input through validation, transformations, and the final decision or sink.
- Check middleware, framework defaults, downstream services, and deployment rules that may enforce the missing control.

## Evidence that is sufficient or insufficient

Record exact source lines or sanitized request and response evidence showing the input, decision, and effect. A verified impact requires a bounded, authorized observation plus human confirmation. A scanner alert, model assertion, isolated header, or incomplete code excerpt is insufficient.

## Safe validation plan

Start with local reasoning and synthetic fixtures. If a later live comparison is necessary, use only operator-owned accounts and data, an in-scope host, and the action class and budget already allowed by the frozen policy. Prefer read-only observations. Do not use destructive, high-volume, credential-attack, or unrelated third-party tests. Stop on unexpected state changes, sensitive data, rate limits, or instability.

## Verification procedure

**Objective:** Prove whether every required authentication factor is actually enforced for the protected session.

**Required inputs:** The login and MFA endpoints, one test account with MFA enabled, and a baseline full login.

**Bounded test:** Attempt the protected action after completing only the first factor, then replay a used OTP code in the owned lab.

**Vulnerable if:** The protected action succeeds without the second factor, or a used code is accepted again.

**Not vulnerable if:** The session remains unauthenticated until every factor completes, and codes are single-use.

**Inconclusive if:** The relevant request/response pair, source path, identity context, or authorization decision is missing, ambiguous, or inconsistent between observations.

**Evidence to capture:** The exact request and response (method, URL, status, relevant headers, body hash) or source file with line range, plus the run ID, scope hash, policy decision ID, and redaction status.

**Executable contract:** `mfa_enforcement_v1 (executable via prometheus verify: partial-MFA identity labelled mfa-partial)`

## Outcomes

- `NO_BUG_FOUND`: the complete observed path enforces the relevant control or the behavior is intentionally public.
- `INSUFFICIENT_EVIDENCE`: input control, final sink, authorization, configuration, or impact remains ambiguous.
- A candidate is a hypothesis until evidence and human review establish the result.

## False positives and exclusions

- A route requires the same completed assurance state across all channels.
- Dead code, synthetic examples, and observations from a different deployment do not establish a live flaw.

## Confidence rubric

- Low: a plausible signal exists but the end-to-end path is missing.
- Medium: the supplied path suggests a control gap, with no approved impact observation.
- High: only a complete, reproducible, operator-confirmed evidence record; never from model output alone.

## Remediation and report notes

Bind assurance level to the session and enforce it server-side. Keep observed facts separate from inferred impact, cite immutable evidence, redact secrets and personal data, and leave the report as a human-reviewed draft.
