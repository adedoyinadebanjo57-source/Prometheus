---
skill_id: sql-injection
version: 0.2.0
vulnerability_name: SQL injection
vulnerability_type: SQL_INJECTION
applicable_technologies:
- SQL databases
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
  - input_parameter
  - sql_context
  detection_triggers:
  - A captured database-related error associated with a recorded input can justify
    reviewing query construction.
  required_preconditions:
  - Establish that the recorded parameter reaches a SQL operation and identify the
    relevant query construction boundary.
  supporting_evidence:
  - A captured database-related error associated with a recorded input can justify
    reviewing query construction.
  contradicting_evidence:
  - Correct value binding and a reviewed query contract may contradict syntax-control
    claims.
  false_positive_conditions:
  - A generic HTTP 500, validation rejection or static database-error text does not
    demonstrate SQL injection.
  uncertainty_conditions:
  - Missing application traces, baseline behavior or query context prevents a runtime
    verdict.
  compatible_capabilities:
  - sql_syntax_probe_v1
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
  - Use parameterized queries, allowlisted structural query choices and least-privilege
    database identities.
  source_attribution:
  - Project-authored analysis review; not independent editorial adjudication.
  - https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/
---

# SQL injection analysis skill

## Definition and threat model

Untrusted values become SQL syntax rather than bound data. This is a candidate pattern, not a verified vulnerability; establish the actual trust boundary and impact before reporting.

## Preconditions and attacker capabilities

Use supplied code, saved artifacts, or a researcher-owned fixture. Identify who controls the input, which principal or process acts on it, and the intended security rule. Do not infer attacker control from a variable name or a single response. Any target-side action must pass the active frozen assessment policy.

## Candidate signals and source-to-sink checklist

- Trace input into query construction and identify parameter binding at the actual execution point.
- Follow the relevant input through validation, transformations, and the final decision or sink.
- Check middleware, framework defaults, downstream services, and deployment rules that may enforce the missing control.

## Evidence that is sufficient or insufficient

Record exact source lines or sanitized request and response evidence showing the input, decision, and effect. A verified impact requires a bounded, authorized observation plus human confirmation. A scanner alert, model assertion, isolated header, or incomplete code excerpt is insufficient.

## Safe validation plan

Start with local reasoning and synthetic fixtures. If a later live comparison is necessary, use only operator-owned accounts and data, an in-scope host, and the action class and budget already allowed by the frozen policy. Prefer read-only observations. Do not use destructive, high-volume, credential-attack, or unrelated third-party tests. Stop on unexpected state changes, sensitive data, rate limits, or instability.

## Verification procedure

**Objective:** Prove whether a request value changes SQL syntax rather than being bound as data.

**Required inputs:** A parameter that reaches a SQL query, a baseline request, and a control request.

**Bounded test:** Send the fixed synthetic baseline, control, and quote requests defined by the probe contract and compare status, body, timing, and error shape.

**Vulnerable if:** The quote request produces a distinct database error or a reproducible boolean/timing difference not present in the control.

**Not vulnerable if:** All three responses are equivalent and no database error or differential appears.

**Inconclusive if:** The relevant request/response pair, source path, identity context, or authorization decision is missing, ambiguous, or inconsistent between observations.

**Evidence to capture:** The exact request and response (method, URL, status, relevant headers, body hash) or source file with line range, plus the run ID, scope hash, policy decision ID, and redaction status.

**Executable contract:** `sql_syntax_probe_v1 (executable via prometheus verify: quote-only syntax probe; still an unverified signal until human review)`

## Outcomes

- `NO_BUG_FOUND`: the complete observed path enforces the relevant control or the behavior is intentionally public.
- `INSUFFICIENT_EVIDENCE`: input control, final sink, authorization, configuration, or impact remains ambiguous.
- A candidate is a hypothesis until evidence and human review establish the result.

## False positives and exclusions

- A string containing SQL keywords or a query built from trusted constants.
- Dead code, synthetic examples, and observations from a different deployment do not establish a live flaw.

## Confidence rubric

- Low: a plausible signal exists but the end-to-end path is missing.
- Medium: the supplied path suggests a control gap, with no approved impact observation.
- High: only a complete, reproducible, operator-confirmed evidence record; never from model output alone.

## Remediation and report notes

Bind values and constrain dynamic identifiers through allowlists. Keep observed facts separate from inferred impact, cite immutable evidence, redact secrets and personal data, and leave the report as a human-reviewed draft.


## Phase 17 advisory review (content version 1.0.0)

SQL injection arises when request-controlled data becomes query syntax instead of a bound value. An error message is an observation about a parser or error path, not proof of data access.

Establish that the recorded parameter reaches a SQL operation and identify the relevant query construction boundary.

A generic HTTP 500, validation rejection or static database-error text does not demonstrate SQL injection.

Use parameterized queries, allowlisted structural query choices and least-privilege database identities.

This extension supports evidence-linked analysis only. It does not change the existing manual-only flag, authorize a tool, or establish a verified vulnerability.
