---
skill_id: weak-cryptography
version: 0.2.0
vulnerability_name: Weak cryptographic use
vulnerability_type: WEAK_CRYPTOGRAPHY
applicable_technologies:
- application cryptography
references:
- https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/
selection:
  manual_only: true
---

# Weak cryptographic use analysis skill

## Definition and threat model

Sensitive data depends on an unsuitable algorithm key or protocol configuration. This is a candidate pattern, not a verified vulnerability; establish the actual trust boundary and impact before reporting.

## Preconditions and attacker capabilities

Use supplied code, saved artifacts, or a researcher-owned fixture. Identify who controls the input, which principal or process acts on it, and the intended security rule. Do not infer attacker control from a variable name or a single response. Any target-side action must pass the active frozen assessment policy.

## Candidate signals and source-to-sink checklist

- Inspect exact primitive key handling protocol role and threat model.
- Follow the relevant input through validation, transformations, and the final decision or sink.
- Check middleware, framework defaults, downstream services, and deployment rules that may enforce the missing control.

## Evidence that is sufficient or insufficient

Record exact source lines or sanitized request and response evidence showing the input, decision, and effect. A verified impact requires a bounded, authorized observation plus human confirmation. A scanner alert, model assertion, isolated header, or incomplete code excerpt is insufficient.

## Safe validation plan

Start with local reasoning and synthetic fixtures. If a later live comparison is necessary, use only operator-owned accounts and data, an in-scope host, and the action class and budget already allowed by the frozen policy. Prefer read-only observations. Do not use destructive, high-volume, credential-attack, or unrelated third-party tests. Stop on unexpected state changes, sensitive data, rate limits, or instability.

## Verification procedure

**Objective:** Prove whether the deployment or code uses a cryptographic primitive that is inappropriate for the protected asset.

**Required inputs:** The target URL and, optionally, the code paths that hash, encrypt, or generate randomness for sensitive values.

**Bounded test:** Scan the supplied source for weak primitives; when only a URL is supplied, record the HSTS control on the HTTPS response.

**Vulnerable if:** Passwords or tokens use a fast or broken hash, encryption uses a deprecated mode or static IV, or the HTTPS deployment omits HSTS.

**Not vulnerable if:** Current primitives are used with appropriate parameters, or the supplied source has no weak primitive and HSTS is present.

**Inconclusive if:** The relevant request/response pair, source path, identity context, or authorization decision is missing, ambiguous, or inconsistent between observations.

**Evidence to capture:** TLS scan output, the exact call sites with line ranges, and the affected asset.

**Executable contract:** `crypto_profile_v1 (executable via prometheus verify: header and source observation only)`

## Outcomes

- `NO_BUG_FOUND`: the complete observed path enforces the relevant control or the behavior is intentionally public.
- `INSUFFICIENT_EVIDENCE`: input control, final sink, authorization, configuration, or impact remains ambiguous.
- A candidate is a hypothesis until evidence and human review establish the result.

## False positives and exclusions

- A legacy identifier or hash used only for non-security deduplication.
- Dead code, synthetic examples, and observations from a different deployment do not establish a live flaw.

## Confidence rubric

- Low: a plausible signal exists but the end-to-end path is missing.
- Medium: the supplied path suggests a control gap, with no approved impact observation.
- High: only a complete, reproducible, operator-confirmed evidence record; never from model output alone.

## Remediation and report notes

Use current reviewed primitives and managed key lifecycle. Keep observed facts separate from inferred impact, cite immutable evidence, redact secrets and personal data, and leave the report as a human-reviewed draft.
