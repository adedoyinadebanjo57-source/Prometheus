---
skill_id: mass-assignment
version: 0.2.0
vulnerability_name: Mass assignment or property-level authorization
vulnerability_type: MASS_ASSIGNMENT
applicable_technologies:
- JSON APIs
references:
- https://api-security.owasp.org/editions/2023/en/0x11-t10/
selection:
  manual_only: true
---

# Mass assignment or property-level authorization analysis skill

## Definition and threat model

Client-supplied properties alter fields beyond the caller's authority. This is a candidate pattern, not a verified vulnerability; establish the actual trust boundary and impact before reporting.

## Preconditions and attacker capabilities

Use supplied code, saved artifacts, or a researcher-owned fixture. Identify who controls the input, which principal or process acts on it, and the intended security rule. Do not infer attacker control from a variable name or a single response. Any target-side action must pass the active frozen assessment policy.

## Candidate signals and source-to-sink checklist

- Compare accepted input schema with server-owned fields and property policy.
- Follow the relevant input through validation, transformations, and the final decision or sink.
- Check middleware, framework defaults, downstream services, and deployment rules that may enforce the missing control.

## Evidence that is sufficient or insufficient

Record exact source lines or sanitized request and response evidence showing the input, decision, and effect. A verified impact requires a bounded, authorized observation plus human confirmation. A scanner alert, model assertion, isolated header, or incomplete code excerpt is insufficient.

## Safe validation plan

Start with local reasoning and synthetic fixtures. If a later live comparison is necessary, use only operator-owned accounts and data, an in-scope host, and the action class and budget already allowed by the frozen policy. Prefer read-only observations. Do not use destructive, high-volume, credential-attack, or unrelated third-party tests. Stop on unexpected state changes, sensitive data, rate limits, or instability.

## Verification procedure

**Objective:** Prove whether an update endpoint accepts fields the caller is not allowed to set.

**Required inputs:** The object update endpoint, its documented editable fields, and an authorized test account.

**Bounded test:** Submit the normal update plus one non-editable field (role, owner, verified flag) with a test object.

**Vulnerable if:** The privileged field is persisted, or the response reflects the new value.

**Not vulnerable if:** The extra field is ignored or rejected, and the stored object is unchanged.

**Inconclusive if:** The relevant request/response pair, source path, identity context, or authorization decision is missing, ambiguous, or inconsistent between observations.

**Evidence to capture:** The exact request and response (method, URL, status, relevant headers, body hash) or source file with line range, plus the run ID, scope hash, policy decision ID, and redaction status.

**Executable contract:** `mass_assignment_v1 (executable via prometheus verify: non-editable field probe gated by allow_state_change)`

## Outcomes

- `NO_BUG_FOUND`: the complete observed path enforces the relevant control or the behavior is intentionally public.
- `INSUFFICIENT_EVIDENCE`: input control, final sink, authorization, configuration, or impact remains ambiguous.
- A candidate is a hypothesis until evidence and human review establish the result.

## False positives and exclusions

- A field ignored or rejected by the server regardless of client input.
- Dead code, synthetic examples, and observations from a different deployment do not establish a live flaw.

## Confidence rubric

- Low: a plausible signal exists but the end-to-end path is missing.
- Medium: the supplied path suggests a control gap, with no approved impact observation.
- High: only a complete, reproducible, operator-confirmed evidence record; never from model output alone.

## Remediation and report notes

Use explicit writable-field schemas and per-property authorization. Keep observed facts separate from inferred impact, cite immutable evidence, redact secrets and personal data, and leave the report as a human-reviewed draft.
