---
skill_id: authentication
version: 0.2.0
vulnerability_name: Broken authentication
vulnerability_type: BROKEN_AUTHENTICATION
applicable_technologies:
- login and API identity
references:
- https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/
selection:
  manual_only: true
intelligence:
  schema_version: '1.0'
  content_version: 1.0.0
  review_status: author_reviewed
  execution_readiness: analysis_only
  relevant_observations:
  - session_observation
  - auth_required
  detection_triggers:
  - A recorded authentication challenge on a session-related route supports reviewing
    the identity boundary.
  required_preconditions:
  - Identify the intended authentication state and credential lifecycle using operator-owned
    test identities.
  supporting_evidence:
  - A recorded authentication challenge on a session-related route supports reviewing
    the identity boundary.
  contradicting_evidence:
  - Correct invalid/expired credential rejection contradicts an authentication-bypass
    hypothesis for that observed path.
  false_positive_conditions:
  - A login form, uniform error page or an HTTP 200 login response does not establish
    a credential acceptance defect.
  uncertainty_conditions:
  - Identity provider, middleware or token-validation context may be missing from
    reconnaissance observations.
  compatible_capabilities:
  - auth_matrix_v1
  required_activity_classes:
  - active_validation
  required_permissions:
  - active assessment and explicit frozen policy are required for any separate execution
  required_evidence:
  - Same-assessment evidence reference and recorded endpoint/observation identity.
  verification_criteria:
  - Independent operator review of category-specific evidence; model output cannot
    verify a finding.
  reporting_guidance:
  - Record supporting and contradictory evidence, missing context, outcomes and limitations
    separately from severity.
  mitigation_guidance:
  - Validate credentials and token claims server-side, enforce lifecycle checks and
    avoid disclosing authentication secrets.
  source_attribution:
  - Project-authored analysis review; not independent editorial adjudication.
  - https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/
---

# Broken authentication analysis skill

## Definition and threat model

An identity decision can be bypassed or confused across entry points. This is a candidate pattern, not a verified vulnerability; establish the actual trust boundary and impact before reporting.

## Preconditions and attacker capabilities

Use supplied code, saved artifacts, or a researcher-owned fixture. Identify who controls the input, which principal or process acts on it, and the intended security rule. Do not infer attacker control from a variable name or a single response. Any target-side action must pass the active frozen assessment policy.

## Candidate signals and source-to-sink checklist

- Compare authentication middleware and identity propagation for each protected route.
- Follow the relevant input through validation, transformations, and the final decision or sink.
- Check middleware, framework defaults, downstream services, and deployment rules that may enforce the missing control.

## Evidence that is sufficient or insufficient

Record exact source lines or sanitized request and response evidence showing the input, decision, and effect. A verified impact requires a bounded, authorized observation plus human confirmation. A scanner alert, model assertion, isolated header, or incomplete code excerpt is insufficient.

## Safe validation plan

Start with local reasoning and synthetic fixtures. If a later live comparison is necessary, use only operator-owned accounts and data, an in-scope host, and the action class and budget already allowed by the frozen policy. Prefer read-only observations. Do not use destructive, high-volume, credential-attack, or unrelated third-party tests. Stop on unexpected state changes, sensitive data, rate limits, or instability.

## Verification procedure

**Objective:** Prove whether the authentication boundary can be crossed with invalid, expired, or revoked credentials, or without completing every required factor.

**Required inputs:** The protected endpoint and one authorized test account; the probe synthesizes a deliberately invalid credential.

**Bounded test:** Send one valid baseline request and one request with a modified invalid credential; no guessing, spraying, or rate-limit pressure.

**Vulnerable if:** The protected endpoint returns success for the invalid credential.

**Not vulnerable if:** The invalid credential is rejected with 401/403 and the valid baseline succeeds.

**Inconclusive if:** The relevant request/response pair, source path, identity context, or authorization decision is missing, ambiguous, or inconsistent between observations.

**Evidence to capture:** The exact request and response (method, URL, status, relevant headers, body hash) or source file with line range, plus the run ID, scope hash, policy decision ID, and redaction status.

**Executable contract:** `auth_matrix_v1 (executable via prometheus verify: invalid-credential probe only; no brute force)`

## Outcomes

- `NO_BUG_FOUND`: the complete observed path enforces the relevant control or the behavior is intentionally public.
- `INSUFFICIENT_EVIDENCE`: input control, final sink, authorization, configuration, or impact remains ambiguous.
- A candidate is a hypothesis until evidence and human review establish the result.

## False positives and exclusions

- A public route intentionally exposes only public data.
- Dead code, synthetic examples, and observations from a different deployment do not establish a live flaw.

## Confidence rubric

- Low: a plausible signal exists but the end-to-end path is missing.
- Medium: the supplied path suggests a control gap, with no approved impact observation.
- High: only a complete, reproducible, operator-confirmed evidence record; never from model output alone.

## Remediation and report notes

Apply a consistent server-side authentication boundary and identity binding. Keep observed facts separate from inferred impact, cite immutable evidence, redact secrets and personal data, and leave the report as a human-reviewed draft.


## Phase 17 advisory review (content version 1.0.0)

Authentication validates a principal's identity or credential before a session is established. It must be distinguished from authorization decisions on objects and operations.

Identify the intended authentication state and credential lifecycle using operator-owned test identities.

A login form, uniform error page or an HTTP 200 login response does not establish a credential acceptance defect.

Validate credentials and token claims server-side, enforce lifecycle checks and avoid disclosing authentication secrets.

This extension supports evidence-linked analysis only. It does not change the existing manual-only flag, authorize a tool, or establish a verified vulnerability.
