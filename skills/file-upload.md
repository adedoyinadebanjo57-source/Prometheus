---
skill_id: file-upload
version: 0.2.0
vulnerability_name: Unsafe file upload
vulnerability_type: FILE_UPLOAD
applicable_technologies:
- upload handlers
references:
- https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/
selection:
  manual_only: true
---

# Unsafe file upload analysis skill

## Definition and threat model

Uploaded content can be served or processed with unintended privileges. This is a candidate pattern, not a verified vulnerability; establish the actual trust boundary and impact before reporting.

## Preconditions and attacker capabilities

Use supplied code, saved artifacts, or a researcher-owned fixture. Identify who controls the input, which principal or process acts on it, and the intended security rule. Do not infer attacker control from a variable name or a single response. Any target-side action must pass the active frozen assessment policy.

## Candidate signals and source-to-sink checklist

- Inspect type validation storage location execution settings and post-processing.
- Follow the relevant input through validation, transformations, and the final decision or sink.
- Check middleware, framework defaults, downstream services, and deployment rules that may enforce the missing control.

## Evidence that is sufficient or insufficient

Record exact source lines or sanitized request and response evidence showing the input, decision, and effect. A verified impact requires a bounded, authorized observation plus human confirmation. A scanner alert, model assertion, isolated header, or incomplete code excerpt is insufficient.

## Safe validation plan

Start with local reasoning and synthetic fixtures. If a later live comparison is necessary, use only operator-owned accounts and data, an in-scope host, and the action class and budget already allowed by the frozen policy. Prefer read-only observations. Do not use destructive, high-volume, credential-attack, or unrelated third-party tests. Stop on unexpected state changes, sensitive data, rate limits, or instability.

## Verification procedure

**Objective:** Prove whether the upload path accepts a file type, name, or location that the application should reject.

**Required inputs:** The upload endpoint, its documented allowed types, and an authorized test account.

**Bounded test:** Upload one harmless text file containing the fixture marker, then inspect whether the response accepts and exposes that content.

**Vulnerable if:** The uploaded fixture content is accepted and returned or retrievable.

**Not vulnerable if:** The upload is rejected.

**Inconclusive if:** The upload is accepted but the fixture content cannot be retrieved, or the relevant request/response pair, identity context, or authorization decision is missing or ambiguous.

**Evidence to capture:** The exact request and response (method, URL, status, relevant headers, body hash) or source file with line range, plus the run ID, scope hash, policy decision ID, and redaction status.

**Executable contract:** `upload_boundary_v1 (executable via prometheus verify: bounded text fixture; gated by allow_state_change)`

## Outcomes

- `NO_BUG_FOUND`: the complete observed path enforces the relevant control or the behavior is intentionally public.
- `INSUFFICIENT_EVIDENCE`: input control, final sink, authorization, configuration, or impact remains ambiguous.
- A candidate is a hypothesis until evidence and human review establish the result.

## False positives and exclusions

- An inert object stored outside executable paths with independent access control.
- Dead code, synthetic examples, and observations from a different deployment do not establish a live flaw.

## Confidence rubric

- Low: a plausible signal exists but the end-to-end path is missing.
- Medium: the supplied path suggests a control gap, with no approved impact observation.
- High: only a complete, reproducible, operator-confirmed evidence record; never from model output alone.

## Remediation and report notes

Validate content store outside executable roots and serve with safe headers. Keep observed facts separate from inferred impact, cite immutable evidence, redact secrets and personal data, and leave the report as a human-reviewed draft.
