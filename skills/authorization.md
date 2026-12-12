---
skill_id: authorization
version: 0.2.0
vulnerability_name: Broken function-level authorization
vulnerability_type: BROKEN_FUNCTION_AUTHORIZATION
applicable_technologies:
- web and API routes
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
  - api_endpoint
  - auth_required
  detection_triggers:
  - An API access denial establishes that a permission boundary is present and worth
    understanding.
  required_preconditions:
  - Document the operation's role matrix and authorized synthetic principal roles;
    authentication alone does not establish function access.
  supporting_evidence:
  - An API access denial establishes that a permission boundary is present and worth
    understanding.
  contradicting_evidence:
  - A correct role check or a documented public function can explain observed access.
  false_positive_conditions:
  - A 401 or 403 response is not an authorization vulnerability and cannot substitute
    for an identity comparison.
  uncertainty_conditions:
  - Missing role assignments, middleware or intended access rules require operator
    review.
  compatible_capabilities:
  - role_matrix_v1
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
  - Deny by default and enforce centralized, server-side operation authorization for
    each route and role.
  source_attribution:
  - Project-authored analysis review; not independent editorial adjudication.
  - https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/
---

# Broken function-level authorization analysis skill

## Definition and threat model

A protected function executes without checking the caller's role or permission. This is a candidate pattern, not a verified vulnerability; establish the actual trust boundary and impact before reporting.

## Preconditions and attacker capabilities

Use supplied code, saved artifacts, or a researcher-owned fixture. Identify who controls the input, which principal or process acts on it, and the intended security rule. Do not infer attacker control from a variable name or a single response. Any target-side action must pass the active frozen assessment policy.

## Candidate signals and source-to-sink checklist

- Compare route action and server-side policy for an operator-owned low-privilege test identity.
- Follow the relevant input through validation, transformations, and the final decision or sink.
- Check middleware, framework defaults, downstream services, and deployment rules that may enforce the missing control.

## Evidence that is sufficient or insufficient

Record exact source lines or sanitized request and response evidence showing the input, decision, and effect. A verified impact requires a bounded, authorized observation plus human confirmation. A scanner alert, model assertion, isolated header, or incomplete code excerpt is insufficient.

## Safe validation plan

Start with local reasoning and synthetic fixtures. If a later live comparison is necessary, use only operator-owned accounts and data, an in-scope host, and the action class and budget already allowed by the frozen policy. Prefer read-only observations. Do not use destructive, high-volume, credential-attack, or unrelated third-party tests. Stop on unexpected state changes, sensitive data, rate limits, or instability.

## Verification procedure

**Objective:** Prove whether a lower-privileged principal can perform a function-level action reserved for a higher role.

**Required inputs:** Role definitions, the privileged endpoint, and one authorized account per role.

**Bounded test:** Send the same privileged request as the lowest and highest role, keeping target and parameters identical.

**Vulnerable if:** The lowest-privilege account receives the same success status and effect as the privileged account.

**Not vulnerable if:** The lowest-privilege account receives 403 (or an equivalent denial) and no state change occurs.

**Inconclusive if:** The relevant request/response pair, source path, identity context, or authorization decision is missing, ambiguous, or inconsistent between observations.

**Evidence to capture:** The exact request and response (method, URL, status, relevant headers, body hash) or source file with line range, plus the run ID, scope hash, policy decision ID, and redaction status.

**Executable contract:** `role_matrix_v1 (executable via prometheus verify: two authorized identities)`

## Outcomes

- `NO_BUG_FOUND`: the complete observed path enforces the relevant control or the behavior is intentionally public.
- `INSUFFICIENT_EVIDENCE`: input control, final sink, authorization, configuration, or impact remains ambiguous.
- A candidate is a hypothesis until evidence and human review establish the result.

## False positives and exclusions

- A route with an independently enforced role check.
- Dead code, synthetic examples, and observations from a different deployment do not establish a live flaw.

## Confidence rubric

- Low: a plausible signal exists but the end-to-end path is missing.
- Medium: the supplied path suggests a control gap, with no approved impact observation.
- High: only a complete, reproducible, operator-confirmed evidence record; never from model output alone.

## Remediation and report notes

Authorize each function and action on the server. Keep observed facts separate from inferred impact, cite immutable evidence, redact secrets and personal data, and leave the report as a human-reviewed draft.


## Phase 17 advisory review (content version 1.0.0)

Function-level authorization determines which authenticated roles may perform an operation, independently of object ownership. BFLA and BOLA require different comparison contracts.

Document the operation's role matrix and authorized synthetic principal roles; authentication alone does not establish function access.

A 401 or 403 response is not an authorization vulnerability and cannot substitute for an identity comparison.

Deny by default and enforce centralized, server-side operation authorization for each route and role.

This extension supports evidence-linked analysis only. It does not change the existing manual-only flag, authorize a tool, or establish a verified vulnerability.
