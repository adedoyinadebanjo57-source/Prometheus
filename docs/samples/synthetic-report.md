# Inert marker rendering behavior

**DRAFT - AWAITING OPERATOR SIGN-OFF**
Report ID: `03905e20-3fde-4865-9a59-1806cedd4301`
Generated: `2026-11-20T10:39:18.076960+00:00`

## Program and affected target

- Program: Example Program (`example-program`)
- Target: `https://app.example.test/profile`

## Vulnerability location

- Class: XSS
- Component: `/profile; parameters: q`
`GET https://app.example.test/profile; parameters: q`

## Summary

A controlled marker was observed in the synthetic response fixture.

## Threat model

An unauthenticated visitor may view the public profile response.

## Preconditions, roles, and test accounts

### Preconditions
- The operator uses the approved inert marker SAFE\_MARKER\_42.

### Roles
- Unauthenticated visitor

### Test account labels
- Not applicable; no account was used.

## Reproduction steps

1. Send the policy-authorized GET request to https://app.example.test/profile?q=SAFE\_MARKER\_42.
   - Request header: `accept: text/plain`
   - Expected: The response should encode the marker as inert text.
   - Observed: HTTP 200 response was recorded. Excerpt: SAFE\_MARKER\_42 was returned as inert text.
   - Evidence: `92a2d832-0e0a-4557-a21b-047be6f31fbc`, `c70e9055-c199-4856-b25c-b34ff1e3289b`

## Demonstrated impact

Demonstrated: No script execution or user impact is established by this synthetic fixture.

## Theoretical impact (not demonstrated)

No additional theoretical impact is recorded.

## Evidence references

### Claims and evidence IDs

- `C-1` (verified): The test response included the supplied inert marker as text.
  - Evidence: `5392b2dd-dedf-4990-83bb-1e0e8c5b8f96`

### Evidence records

- `92a2d832-0e0a-4557-a21b-047be6f31fbc` — http\_request, attempted, redaction: not\_required
  - Request: `GET https://app.example.test/profile?q=SAFE\_MARKER\_42` (policy decision `2d48b78d-554f-4385-9da9-592cf30d53b0`)
  - MCP execution: `dffda3ba-2dca-4d60-9f75-f1975a542daf`; server `prometheus` (prometheus-builtin/0.1); tool `inert\_marker\_xss\_v1`; schema `a61db59c21d26846aa2d6750da00dc4c9c94b8e308927b56df3702676ff77cb3`; status `completed`; policy decision `2d48b78d-554f-4385-9da9-592cf30d53b0`
  - HTTP status: `200`
- `c70e9055-c199-4856-b25c-b34ff1e3289b` — http\_response, observed, redaction: not\_required
  - Request: `GET https://app.example.test/profile?q=SAFE\_MARKER\_42` (policy decision `2d48b78d-554f-4385-9da9-592cf30d53b0`)
  - MCP execution: `dffda3ba-2dca-4d60-9f75-f1975a542daf`; server `prometheus` (prometheus-builtin/0.1); tool `inert\_marker\_xss\_v1`; schema `a61db59c21d26846aa2d6750da00dc4c9c94b8e308927b56df3702676ff77cb3`; status `completed`; policy decision `2d48b78d-554f-4385-9da9-592cf30d53b0`
  - HTTP status: `200`
  - Sanitized excerpt: `SAFE\_MARKER\_42 was returned as inert text.`
- `5392b2dd-dedf-4990-83bb-1e0e8c5b8f96` — operator\_note, verified, redaction: not\_required

### Supplemental knowledge references (not evidence)

These references informed analysis context only. They do not prove a claim or establish verification.

## Severity recommendation

- Tentative recommendation: **low**
- Rationale: Tentative low impact because only inert text was observed; confirm program taxonomy.
- Taxonomy: The local program profile has no structured severity taxonomy; recommendation is tentative.

## Remediation

- Keep context-appropriate output encoding in place.

## Scope and authorization

Program authorization reference: example-program-policy. The recorded profile was reviewed on \[REDACTED\_PII\]. The finding target was checked against the run's immutable scope hash 26f42c7db590c1f6f13c095655b5e5395065af3444a26b7184d748b1b65ab5c7.

## Limitations and missing information

- This synthetic fixture does not demonstrate script execution.

### Missing-information checklist

- [ ] This synthetic fixture does not demonstrate script execution.

## Readiness status

- Scope in recorded profile: yes
- Policy-authorized reproducible request evidence: yes
- Operator-verified evidence: yes
- Claims mapped to evidence: yes
- Redaction checks: passed
- Duplicate review: requires operator sign-off.
- External submission: not performed.
