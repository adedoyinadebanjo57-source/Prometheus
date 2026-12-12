---
skill_id: security-misconfiguration
version: 0.2.0
vulnerability_name: Security misconfiguration
vulnerability_type: SECURITY_MISCONFIGURATION
applicable_technologies:
- web deployments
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
  - security_headers_observation
  detection_triggers:
  - Recorded security-header metadata can identify a specific configuration review
    question.
  required_preconditions:
  - Identify the sensitive application behavior and the protection expected for the
    recorded response.
  supporting_evidence:
  - Recorded security-header metadata can identify a specific configuration review
    question.
  contradicting_evidence:
  - An equivalent enforced control, inapplicable browser context or documented intended
    behavior may explain the response.
  false_positive_conditions:
  - Absence of a header on a static resource does not establish impact on a sensitive
    application flow.
  uncertainty_conditions:
  - Deployment overrides, browser enforcement and response context require explicit
    evidence.
  compatible_capabilities:
  - header_security_observation_v1
  required_activity_classes:
  - low_impact_validation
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
  - Apply appropriate secure deployment defaults and verify the effective policy at
    the sensitive response boundary.
  source_attribution:
  - Project-authored analysis review; not independent editorial adjudication.
  - https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/
---

# Security misconfiguration analysis skill

## Definition and threat model

Deployment settings expose debug features defaults or unsafe behavior. This is a candidate pattern, not a verified vulnerability; establish the actual trust boundary and impact before reporting.

## Preconditions and attacker capabilities

Use supplied code, saved artifacts, or a researcher-owned fixture. Identify who controls the input, which principal or process acts on it, and the intended security rule. Do not infer attacker control from a variable name or a single response. Any target-side action must pass the active frozen assessment policy.

## Candidate signals and source-to-sink checklist

- Compare observed setting with the intended environment and actual impact.
- Follow the relevant input through validation, transformations, and the final decision or sink.
- Check middleware, framework defaults, downstream services, and deployment rules that may enforce the missing control.

## Evidence that is sufficient or insufficient

Record exact source lines or sanitized request and response evidence showing the input, decision, and effect. A verified impact requires a bounded, authorized observation plus human confirmation. A scanner alert, model assertion, isolated header, or incomplete code excerpt is insufficient.

## Safe validation plan

Start with local reasoning and synthetic fixtures. If a later live comparison is necessary, use only operator-owned accounts and data, an in-scope host, and the action class and budget already allowed by the frozen policy. Prefer read-only observations. Do not use destructive, high-volume, credential-attack, or unrelated third-party tests. Stop on unexpected state changes, sensitive data, rate limits, or instability.

## Verification procedure

**Objective:** Prove whether a security control expected for this application class is absent or weakened in the deployed configuration.

**Required inputs:** The target response headers.

**Bounded test:** Read one response's security headers and record which expected controls are present.

**Vulnerable if:** A required header control is missing, such as HSTS on an HTTPS service, frame protection, or `X-Content-Type-Options`.

**Not vulnerable if:** The expected header controls are present.

**Inconclusive if:** The relevant request/response pair, source path, identity context, or authorization decision is missing, ambiguous, or inconsistent between observations.

**Evidence to capture:** The exact request and response (method, URL, status, relevant headers, body hash) or source file with line range, plus the run ID, scope hash, policy decision ID, and redaction status.

**Executable contract:** `header_security_observation_v1 (executable via prometheus verify: header observation only)`

## Outcomes

- `NO_BUG_FOUND`: the complete observed path enforces the relevant control or the behavior is intentionally public.
- `INSUFFICIENT_EVIDENCE`: input control, final sink, authorization, configuration, or impact remains ambiguous.
- A candidate is a hypothesis until evidence and human review establish the result.

## False positives and exclusions

- A harmless banner or version string without an exposure path.
- Dead code, synthetic examples, and observations from a different deployment do not establish a live flaw.

## Confidence rubric

- Low: a plausible signal exists but the end-to-end path is missing.
- Medium: the supplied path suggests a control gap, with no approved impact observation.
- High: only a complete, reproducible, operator-confirmed evidence record; never from model output alone.

## Remediation and report notes

Harden deployment defaults and remove debug surfaces. Keep observed facts separate from inferred impact, cite immutable evidence, redact secrets and personal data, and leave the report as a human-reviewed draft.


## Phase 17 advisory review (content version 1.0.0)

A configuration weakness depends on an intended protection and the application's behavior. Security headers constrain particular browser actions; a missing header is not universal exploitability evidence.

Identify the sensitive application behavior and the protection expected for the recorded response.

Absence of a header on a static resource does not establish impact on a sensitive application flow.

Apply appropriate secure deployment defaults and verify the effective policy at the sensitive response boundary.

This extension supports evidence-linked analysis only. It does not change the existing manual-only flag, authorize a tool, or establish a verified vulnerability.
