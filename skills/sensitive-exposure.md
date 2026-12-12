---
skill_id: sensitive-exposure
version: 0.2.0
vulnerability_name: Sensitive information exposure
vulnerability_type: SENSITIVE_EXPOSURE
applicable_technologies:
- web and API responses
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
  - sensitive_content_observation
  detection_triggers:
  - A source-linked structured disclosure observation can justify reviewing an error
    or debug response.
  required_preconditions:
  - Establish the intended audience and data sensitivity without collecting unnecessary
    personal or authentication data.
  supporting_evidence:
  - A source-linked structured disclosure observation can justify reviewing an error
    or debug response.
  contradicting_evidence:
  - Documented public metadata or a redacted non-sensitive diagnostic may be intentionally
    accessible.
  false_positive_conditions:
  - Framework branding and generic stack-trace templates do not prove exposure of
    private application data.
  uncertainty_conditions:
  - If ownership, confidentiality or source provenance is unknown, retain an unverified
    review question.
  compatible_capabilities:
  - exposure_scan_v1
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
  - Minimize error detail at public boundaries, restrict diagnostic access and redact
    sensitive values from responses and logs.
  source_attribution:
  - Project-authored analysis review; not independent editorial adjudication.
  - https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/
---

# Sensitive information exposure analysis skill

## Definition and threat model

A response or artifact reveals data beyond the intended audience. This is a candidate pattern, not a verified vulnerability; establish the actual trust boundary and impact before reporting.

## Preconditions and attacker capabilities

Use supplied code, saved artifacts, or a researcher-owned fixture. Identify who controls the input, which principal or process acts on it, and the intended security rule. Do not infer attacker control from a variable name or a single response. Any target-side action must pass the active frozen assessment policy.

## Candidate signals and source-to-sink checklist

- Identify the exact sensitive field recipient and authorized need without retaining secrets.
- Follow the relevant input through validation, transformations, and the final decision or sink.
- Check middleware, framework defaults, downstream services, and deployment rules that may enforce the missing control.

## Evidence that is sufficient or insufficient

Record exact source lines or sanitized request and response evidence showing the input, decision, and effect. A verified impact requires a bounded, authorized observation plus human confirmation. A scanner alert, model assertion, isolated header, or incomplete code excerpt is insufficient.

## Safe validation plan

Start with local reasoning and synthetic fixtures. If a later live comparison is necessary, use only operator-owned accounts and data, an in-scope host, and the action class and budget already allowed by the frozen policy. Prefer read-only observations. Do not use destructive, high-volume, credential-attack, or unrelated third-party tests. Stop on unexpected state changes, sensitive data, rate limits, or instability.

## Verification procedure

**Objective:** Prove whether real secrets, credentials, or personal data are exposed in a response or artifact.

**Required inputs:** The candidate response or artifact and the redaction/pattern rules.

**Bounded test:** Scan the saved bytes with secret and PII patterns, then confirm one match by inspecting a redacted excerpt.

**Vulnerable if:** A live secret, credential, token, or unnecessary personal data value is present and usable, not a placeholder or sample.

**Not vulnerable if:** Matches are placeholders, test fixtures, or already-redacted values with no real data.

**Inconclusive if:** The relevant request/response pair, source path, identity context, or authorization decision is missing, ambiguous, or inconsistent between observations.

**Evidence to capture:** The exact request and response (method, URL, status, relevant headers, body hash) or source file with line range, plus the run ID, scope hash, policy decision ID, and redaction status.

**Executable contract:** `exposure_scan_v1 (executable via prometheus verify: local pattern confirmation; redacted)`

## Outcomes

- `NO_BUG_FOUND`: the complete observed path enforces the relevant control or the behavior is intentionally public.
- `INSUFFICIENT_EVIDENCE`: input control, final sink, authorization, configuration, or impact remains ambiguous.
- A candidate is a hypothesis until evidence and human review establish the result.

## False positives and exclusions

- Public documentation or a synthetic value with no sensitive context.
- Dead code, synthetic examples, and observations from a different deployment do not establish a live flaw.

## Confidence rubric

- Low: a plausible signal exists but the end-to-end path is missing.
- Medium: the supplied path suggests a control gap, with no approved impact observation.
- High: only a complete, reproducible, operator-confirmed evidence record; never from model output alone.

## Remediation and report notes

Minimize responses and enforce access controls and redaction. Keep observed facts separate from inferred impact, cite immutable evidence, redact secrets and personal data, and leave the report as a human-reviewed draft.


## Phase 17 advisory review (content version 1.0.0)

Information exposure occurs when a response reveals data beyond its intended audience. A technical string becomes a security finding only with a supported sensitivity and access-boundary assessment.

Establish the intended audience and data sensitivity without collecting unnecessary personal or authentication data.

Framework branding and generic stack-trace templates do not prove exposure of private application data.

Minimize error detail at public boundaries, restrict diagnostic access and redact sensitive values from responses and logs.

This extension supports evidence-linked analysis only. It does not change the existing manual-only flag, authorize a tool, or establish a verified vulnerability.
