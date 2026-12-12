---
skill_id: session-management
version: 0.2.0
vulnerability_name: Session management weakness
vulnerability_type: SESSION_MANAGEMENT
applicable_technologies:
- cookies and sessions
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
  detection_triggers:
  - Session-related routes identify a lifecycle-review question, not an observed session
    compromise.
  required_preconditions:
  - Establish session lifecycle expectations and capture only redacted operator-owned
    session metadata.
  supporting_evidence:
  - Session-related routes identify a lifecycle-review question, not an observed session
    compromise.
  contradicting_evidence:
  - Correct rotation, invalidation and expiry evidence can contradict a particular
    lifecycle hypothesis.
  false_positive_conditions:
  - A cookie name or a logout response alone does not establish whether the server
    invalidated the session.
  uncertainty_conditions:
  - Missing server state or post-expiry/revocation evidence leaves the lifecycle question
    unresolved.
  compatible_capabilities:
  - session_lifecycle_v1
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
  - Use secure cookie settings, rotate session identifiers at trust changes and enforce
    server-side expiry and revocation.
  source_attribution:
  - Project-authored analysis review; not independent editorial adjudication.
  - https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/
---

# Session management weakness analysis skill

## Definition and threat model

Session identifiers or lifecycle rules permit unintended reuse or exposure. This is a candidate pattern, not a verified vulnerability; establish the actual trust boundary and impact before reporting.

## Preconditions and attacker capabilities

Use supplied code, saved artifacts, or a researcher-owned fixture. Identify who controls the input, which principal or process acts on it, and the intended security rule. Do not infer attacker control from a variable name or a single response. Any target-side action must pass the active frozen assessment policy.

## Candidate signals and source-to-sink checklist

- Inspect issuance rotation invalidation expiry cookie flags and server-side binding.
- Follow the relevant input through validation, transformations, and the final decision or sink.
- Check middleware, framework defaults, downstream services, and deployment rules that may enforce the missing control.

## Evidence that is sufficient or insufficient

Record exact source lines or sanitized request and response evidence showing the input, decision, and effect. A verified impact requires a bounded, authorized observation plus human confirmation. A scanner alert, model assertion, isolated header, or incomplete code excerpt is insufficient.

## Safe validation plan

Start with local reasoning and synthetic fixtures. If a later live comparison is necessary, use only operator-owned accounts and data, an in-scope host, and the action class and budget already allowed by the frozen policy. Prefer read-only observations. Do not use destructive, high-volume, credential-attack, or unrelated third-party tests. Stop on unexpected state changes, sensitive data, rate limits, or instability.

## Verification procedure

**Objective:** Prove whether a session can be fixed, replayed, or kept alive after it should end.

**Required inputs:** The session cookie or token, login/logout endpoints, and a test account.

**Bounded test:** Compare the session identifier before and after login, then reuse it after logout and after a password change.

**Vulnerable if:** The identifier is unchanged across login (fixation), or remains valid after logout or credential change.

**Not vulnerable if:** A new high-entropy identifier is issued at login and invalidated on logout and credential change.

**Inconclusive if:** The relevant request/response pair, source path, identity context, or authorization decision is missing, ambiguous, or inconsistent between observations.

**Evidence to capture:** The exact request and response (method, URL, status, relevant headers, body hash) or source file with line range, plus the run ID, scope hash, policy decision ID, and redaction status.

**Executable contract:** `session_lifecycle_v1 (executable via prometheus verify: logout replay probe)`

## Outcomes

- `NO_BUG_FOUND`: the complete observed path enforces the relevant control or the behavior is intentionally public.
- `INSUFFICIENT_EVIDENCE`: input control, final sink, authorization, configuration, or impact remains ambiguous.
- A candidate is a hypothesis until evidence and human review establish the result.

## False positives and exclusions

- A session correctly rotated and invalidated under the tested lifecycle.
- Dead code, synthetic examples, and observations from a different deployment do not establish a live flaw.

## Confidence rubric

- Low: a plausible signal exists but the end-to-end path is missing.
- Medium: the supplied path suggests a control gap, with no approved impact observation.
- High: only a complete, reproducible, operator-confirmed evidence record; never from model output alone.

## Remediation and report notes

Rotate at privilege changes enforce expiry and protect cookie transport. Keep observed facts separate from inferred impact, cite immutable evidence, redact secrets and personal data, and leave the report as a human-reviewed draft.


## Phase 17 advisory review (content version 1.0.0)

A session binds subsequent requests to an authenticated principal. Rotation, expiry, revocation and cookie handling address different parts of that binding.

Establish session lifecycle expectations and capture only redacted operator-owned session metadata.

A cookie name or a logout response alone does not establish whether the server invalidated the session.

Use secure cookie settings, rotate session identifiers at trust changes and enforce server-side expiry and revocation.

This extension supports evidence-linked analysis only. It does not change the existing manual-only flag, authorize a tool, or establish a verified vulnerability.
