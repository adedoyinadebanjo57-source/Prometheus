---
skill_id: path-traversal
version: 0.2.0
vulnerability_name: Path traversal
vulnerability_type: PATH_TRAVERSAL
applicable_technologies:
- file handlers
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
  - filesystem_parameter
  detection_triggers:
  - A file/path input identifies a filesystem-boundary question requiring source or
    controlled evidence.
  required_preconditions:
  - Document the intended resource root and trace the recorded reference through decoding
    and canonical resolution.
  supporting_evidence:
  - A file/path input identifies a filesystem-boundary question requiring source or
    controlled evidence.
  contradicting_evidence:
  - A server-side resource identifier map or enforced containment check may prevent
    boundary escape.
  false_positive_conditions:
  - A static file name, blocked path or missing-resource response does not demonstrate
    unauthorized file access.
  uncertainty_conditions:
  - Absent root, decoding or file-access provenance, leave the hypothesis analysis-only.
  compatible_capabilities:
  - path_boundary_v1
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
  - Map opaque resource identifiers to approved resources and enforce canonical containment
    and least-privilege file access.
  source_attribution:
  - Project-authored analysis review; not independent editorial adjudication.
  - https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/
---

# Path traversal analysis skill

## Definition and threat model

Untrusted path segments escape an intended storage root. This is a candidate pattern, not a verified vulnerability; establish the actual trust boundary and impact before reporting.

## Preconditions and attacker capabilities

Use supplied code, saved artifacts, or a researcher-owned fixture. Identify who controls the input, which principal or process acts on it, and the intended security rule. Do not infer attacker control from a variable name or a single response. Any target-side action must pass the active frozen assessment policy.

## Candidate signals and source-to-sink checklist

- Trace canonicalization and root containment through the final file open.
- Follow the relevant input through validation, transformations, and the final decision or sink.
- Check middleware, framework defaults, downstream services, and deployment rules that may enforce the missing control.

## Evidence that is sufficient or insufficient

Record exact source lines or sanitized request and response evidence showing the input, decision, and effect. A verified impact requires a bounded, authorized observation plus human confirmation. A scanner alert, model assertion, isolated header, or incomplete code excerpt is insufficient.

## Safe validation plan

Start with local reasoning and synthetic fixtures. If a later live comparison is necessary, use only operator-owned accounts and data, an in-scope host, and the action class and budget already allowed by the frozen policy. Prefer read-only observations. Do not use destructive, high-volume, credential-attack, or unrelated third-party tests. Stop on unexpected state changes, sensitive data, rate limits, or instability.

## Verification procedure

**Objective:** Prove whether a path parameter can select a file outside the intended directory.

**Required inputs:** The path parameter, the intended directory, and an owned lab fixture file.

**Bounded test:** Send one inert traversal marker aimed at the fixture file in the owned lab and compare with a normal path.

**Vulnerable if:** The fixture file's content is returned, or the marker resolves outside the intended directory.

**Not vulnerable if:** The path is normalized, canonicalized, and confined to the intended root.

**Inconclusive if:** The relevant request/response pair, source path, identity context, or authorization decision is missing, ambiguous, or inconsistent between observations.

**Evidence to capture:** The exact request and response (method, URL, status, relevant headers, body hash) or source file with line range, plus the run ID, scope hash, policy decision ID, and redaction status.

**Executable contract:** `path_boundary_v1 (executable via prometheus verify: fixture marker; no absolute system paths)`

## Outcomes

- `NO_BUG_FOUND`: the complete observed path enforces the relevant control or the behavior is intentionally public.
- `INSUFFICIENT_EVIDENCE`: input control, final sink, authorization, configuration, or impact remains ambiguous.
- A candidate is a hypothesis until evidence and human review establish the result.

## False positives and exclusions

- A validated resolved path confined to a server-owned directory.
- Dead code, synthetic examples, and observations from a different deployment do not establish a live flaw.

## Confidence rubric

- Low: a plausible signal exists but the end-to-end path is missing.
- Medium: the supplied path suggests a control gap, with no approved impact observation.
- High: only a complete, reproducible, operator-confirmed evidence record; never from model output alone.

## Remediation and report notes

Resolve once and enforce containment using path-aware checks. Keep observed facts separate from inferred impact, cite immutable evidence, redact secrets and personal data, and leave the report as a human-reviewed draft.


## Phase 17 advisory review (content version 1.0.0)

Path traversal arises when an untrusted reference escapes the intended filesystem resource boundary after decoding and path resolution. A file-like parameter does not establish that it reaches a filesystem API.

Document the intended resource root and trace the recorded reference through decoding and canonical resolution.

A static file name, blocked path or missing-resource response does not demonstrate unauthorized file access.

Map opaque resource identifiers to approved resources and enforce canonical containment and least-privilege file access.

This extension supports evidence-linked analysis only. It does not change the existing manual-only flag, authorize a tool, or establish a verified vulnerability.
