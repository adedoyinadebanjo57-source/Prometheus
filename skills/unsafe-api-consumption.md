---
skill_id: unsafe-api-consumption
version: 0.2.0
vulnerability_name: Unsafe consumption of upstream APIs
vulnerability_type: UNSAFE_API_CONSUMPTION
applicable_technologies:
- third-party API clients
references:
- https://api-security.owasp.org/editions/2023/en/0x11-t10/
selection:
  manual_only: true
---

# Unsafe consumption of upstream APIs analysis skill

## Definition and threat model

Trusted application logic accepts unvalidated upstream data. This is a candidate pattern, not a verified vulnerability; establish the actual trust boundary and impact before reporting.

## Preconditions and attacker capabilities

Use supplied code, saved artifacts, or a researcher-owned fixture. Identify who controls the input, which principal or process acts on it, and the intended security rule. Do not infer attacker control from a variable name or a single response. Any target-side action must pass the active frozen assessment policy.

## Candidate signals and source-to-sink checklist

- Trace upstream response fields into privileged decisions or output sinks.
- Follow the relevant input through validation, transformations, and the final decision or sink.
- Check middleware, framework defaults, downstream services, and deployment rules that may enforce the missing control.

## Evidence that is sufficient or insufficient

Record exact source lines or sanitized request and response evidence showing the input, decision, and effect. A verified impact requires a bounded, authorized observation plus human confirmation. A scanner alert, model assertion, isolated header, or incomplete code excerpt is insufficient.

## Safe validation plan

Start with local reasoning and synthetic fixtures. If a later live comparison is necessary, use only operator-owned accounts and data, an in-scope host, and the action class and budget already allowed by the frozen policy. Prefer read-only observations. Do not use destructive, high-volume, credential-attack, or unrelated third-party tests. Stop on unexpected state changes, sensitive data, rate limits, or instability.

## Verification procedure

**Objective:** Prove whether data from an external API is trusted without validation in a security-relevant decision.

**Required inputs:** The client or server call to the external API and the code that consumes its response.

**Bounded test:** Trace the response fields into a decision, URL, or sink and test one benign wrong-type value in the owned lab.

**Vulnerable if:** Unvalidated external data controls authorization, a redirect target, HTML output, or a file path.

**Not vulnerable if:** The response is schema-validated and untrusted fields cannot reach a security-relevant sink.

**Inconclusive if:** The relevant request/response pair, source path, identity context, or authorization decision is missing, ambiguous, or inconsistent between observations.

**Evidence to capture:** The exact request and response (method, URL, status, relevant headers, body hash) or source file with line range, plus the run ID, scope hash, policy decision ID, and redaction status.

**Executable contract:** `external_data_trust_v1 (executable via prometheus verify: source trace only)`

## Outcomes

- `NO_BUG_FOUND`: the complete observed path enforces the relevant control or the behavior is intentionally public.
- `INSUFFICIENT_EVIDENCE`: input control, final sink, authorization, configuration, or impact remains ambiguous.
- A candidate is a hypothesis until evidence and human review establish the result.

## False positives and exclusions

- A validated response used only as inert display data.
- Dead code, synthetic examples, and observations from a different deployment do not establish a live flaw.

## Confidence rubric

- Low: a plausible signal exists but the end-to-end path is missing.
- Medium: the supplied path suggests a control gap, with no approved impact observation.
- High: only a complete, reproducible, operator-confirmed evidence record; never from model output alone.

## Remediation and report notes

Validate upstream data and isolate failure and trust boundaries. Keep observed facts separate from inferred impact, cite immutable evidence, redact secrets and personal data, and leave the report as a human-reviewed draft.
