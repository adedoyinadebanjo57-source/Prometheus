---
skill_id: oauth-oidc
version: 0.2.0
vulnerability_name: OAuth or OIDC flow weakness
vulnerability_type: OAUTH_OIDC
applicable_technologies:
- OAuth and OpenID Connect
references:
- https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/
selection:
  manual_only: true
---

# OAuth or OIDC flow weakness analysis skill

## Definition and threat model

A redirect token or identity response is not bound to the initiating client session. This is a candidate pattern, not a verified vulnerability; establish the actual trust boundary and impact before reporting.

## Preconditions and attacker capabilities

Use supplied code, saved artifacts, or a researcher-owned fixture. Identify who controls the input, which principal or process acts on it, and the intended security rule. Do not infer attacker control from a variable name or a single response. Any target-side action must pass the active frozen assessment policy.

## Candidate signals and source-to-sink checklist

- Review state nonce PKCE issuer audience redirect matching and token destination.
- Follow the relevant input through validation, transformations, and the final decision or sink.
- Check middleware, framework defaults, downstream services, and deployment rules that may enforce the missing control.

## Evidence that is sufficient or insufficient

Record exact source lines or sanitized request and response evidence showing the input, decision, and effect. A verified impact requires a bounded, authorized observation plus human confirmation. A scanner alert, model assertion, isolated header, or incomplete code excerpt is insufficient.

## Safe validation plan

Start with local reasoning and synthetic fixtures. If a later live comparison is necessary, use only operator-owned accounts and data, an in-scope host, and the action class and budget already allowed by the frozen policy. Prefer read-only observations. Do not use destructive, high-volume, credential-attack, or unrelated third-party tests. Stop on unexpected state changes, sensitive data, rate limits, or instability.

## Verification procedure

**Objective:** Prove whether the authorization endpoint exact-matches a registered `redirect_uri`.

**Required inputs:** The authorize endpoint, the `redirect_uri` parameter, and an operator-owned callback URL that is not registered to the test client.

**Bounded test:** Send one authorization request with `redirect_uri` set to the operator callback and inspect the response without following it.

**Vulnerable if:** The response is a 3xx whose Location host is the operator callback, proving the unregistered URI was accepted.

**Not vulnerable if:** The authorization server rejects the unregistered URI or rewrites the destination to the registered client.

**Inconclusive if:** The relevant request/response pair, source path, identity context, or authorization decision is missing, ambiguous, or inconsistent between observations.

**Evidence to capture:** The exact request and response (method, URL, status, relevant headers, body hash) or source file with line range, plus the run ID, scope hash, policy decision ID, and redaction status.

**Executable contract:** `oauth_binding_v1 (executable via prometheus verify: redirect_uri allowlist probe)`

## Outcomes

- `NO_BUG_FOUND`: the complete observed path enforces the relevant control or the behavior is intentionally public.
- `INSUFFICIENT_EVIDENCE`: input control, final sink, authorization, configuration, or impact remains ambiguous.
- A candidate is a hypothesis until evidence and human review establish the result.

## False positives and exclusions

- A standards-conformant flow with exact redirect and session binding.
- Dead code, synthetic examples, and observations from a different deployment do not establish a live flaw.

## Confidence rubric

- Low: a plausible signal exists but the end-to-end path is missing.
- Medium: the supplied path suggests a control gap, with no approved impact observation.
- High: only a complete, reproducible, operator-confirmed evidence record; never from model output alone.

## Remediation and report notes

Enforce exact redirects PKCE state nonce and token validation as applicable. Keep observed facts separate from inferred impact, cite immutable evidence, redact secrets and personal data, and leave the report as a human-reviewed draft.
