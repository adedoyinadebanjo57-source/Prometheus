---
skill_id: resource-consumption
version: 0.2.0
vulnerability_name: Unrestricted API resource consumption
vulnerability_type: RESOURCE_CONSUMPTION
applicable_technologies:
- API workloads
references:
- https://api-security.owasp.org/editions/2023/en/0x11-t10/
selection:
  manual_only: true
---

# Unrestricted API resource consumption analysis skill

## Definition and threat model

A request can consume disproportionate compute storage or paid resources. This is a candidate pattern, not a verified vulnerability; establish the actual trust boundary and impact before reporting.

## Preconditions and attacker capabilities

Use supplied code, saved artifacts, or a researcher-owned fixture. Identify who controls the input, which principal or process acts on it, and the intended security rule. Do not infer attacker control from a variable name or a single response. Any target-side action must pass the active frozen assessment policy.

## Candidate signals and source-to-sink checklist

- Inspect quotas pagination complexity and cancellation without load testing.
- Follow the relevant input through validation, transformations, and the final decision or sink.
- Check middleware, framework defaults, downstream services, and deployment rules that may enforce the missing control.

## Evidence that is sufficient or insufficient

Record exact source lines or sanitized request and response evidence showing the input, decision, and effect. A verified impact requires a bounded, authorized observation plus human confirmation. A scanner alert, model assertion, isolated header, or incomplete code excerpt is insufficient.

## Safe validation plan

Start with local reasoning and synthetic fixtures. If a later live comparison is necessary, use only operator-owned accounts and data, an in-scope host, and the action class and budget already allowed by the frozen policy. Prefer read-only observations. Do not use destructive, high-volume, credential-attack, or unrelated third-party tests. Stop on unexpected state changes, sensitive data, rate limits, or instability.

## Verification procedure

**Objective:** Prove whether a small, bounded input causes disproportionate server work or response size.

**Required inputs:** A candidate expensive endpoint, a baseline response, and the configured size/time limits.

**Bounded test:** Send one baseline request and one varied request with the same small input size, bounded by timeout and response-size caps; do not attempt load or denial of service.

**Vulnerable if:** The varied request produces a disproportionately large response or processing time compared with the baseline.

**Not vulnerable if:** Work and response size stay proportional to the input and within normal limits.

**Inconclusive if:** The relevant request/response pair, source path, identity context, or authorization decision is missing, ambiguous, or inconsistent between observations.

**Evidence to capture:** The exact request and response (method, URL, status, relevant headers, body hash) or source file with line range, plus the run ID, scope hash, policy decision ID, and redaction status.

**Executable contract:** `resource_amplification_v1 (executable via prometheus verify: one bounded request; owned lab only)`

## Outcomes

- `NO_BUG_FOUND`: the complete observed path enforces the relevant control or the behavior is intentionally public.
- `INSUFFICIENT_EVIDENCE`: input control, final sink, authorization, configuration, or impact remains ambiguous.
- A candidate is a hypothesis until evidence and human review establish the result.

## False positives and exclusions

- Documented bounded requests with enforced per-identity limits.
- Dead code, synthetic examples, and observations from a different deployment do not establish a live flaw.

## Confidence rubric

- Low: a plausible signal exists but the end-to-end path is missing.
- Medium: the supplied path suggests a control gap, with no approved impact observation.
- High: only a complete, reproducible, operator-confirmed evidence record; never from model output alone.

## Remediation and report notes

Bound work and enforce quotas and cost budgets. Keep observed facts separate from inferred impact, cite immutable evidence, redact secrets and personal data, and leave the report as a human-reviewed draft.
