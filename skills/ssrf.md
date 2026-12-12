---
skill_id: ssrf
version: 0.2.0
vulnerability_name: Server-Side Request Forgery
vulnerability_type: SSRF
applicable_technologies:
- server-side URL fetchers
- webhook handlers
- image or document importers
- proxy and callback features
references:
- https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html
- https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/
selection:
  require_any:
  - url_input
intelligence:
  schema_version: '1.0'
  content_version: 1.0.0
  review_status: author_reviewed
  execution_readiness: analysis_only
  relevant_observations:
  - url_parameter
  detection_triggers:
  - A recorded URL input identifies a destination-validation question requiring further
    evidence.
  required_preconditions:
  - Confirm the server-side fetch contract and destination authorization before interpreting
    a URL-input observation.
  supporting_evidence:
  - A recorded URL input identifies a destination-validation question requiring further
    evidence.
  contradicting_evidence:
  - A fixed server-selected destination or validated fetch service may prevent attacker-controlled
    routing.
  false_positive_conditions:
  - Client-side navigation, local string parsing or a denied fetch can resemble a
    server-side fetch opportunity.
  uncertainty_conditions:
  - Absent server-side request provenance, keep the hypothesis unverified; never infer
    internal reachability.
  compatible_capabilities:
  - ssrf_callback_v1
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
  - Constrain scheme, host, port, resolved destinations and redirects with a reviewed
    allowlist and network controls.
  source_attribution:
  - Project-authored analysis review; not independent editorial adjudication.
  - https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html
  - https://owasp.org/API-Security/editions/2023/en/0xa7-server-side-request-forgery/
---

# SSRF analysis skill

## Definition and threat model

Server-side request forgery is possible when untrusted input can influence a server-side network request without an effective destination policy. A URL parser, outbound request call, or user-controlled URL is only a candidate signal; the complete data flow and destination controls matter.

## Preconditions and attacker capabilities

Review only supplied code and collected artifacts. Determine whether an untrusted party can control or influence the destination and whether the request runs from a server-side component. Do not assume access to any network location from a source snippet.

## Candidate signals and source-to-sink checklist

- Identify the untrusted URL or destination value and its validation/normalization path.
- Trace the value to the server-side HTTP client or equivalent request sink.
- Inspect scheme, hostname, port, redirect, DNS-resolution, and address-range controls.
- Check whether downstream libraries re-resolve names or follow redirects outside the policy.
- Distinguish a fixed public destination from a destination controlled by a caller.

These signals select material for review; they do not prove reachability or impact.

## Evidence that is sufficient or insufficient

Source evidence can support a candidate when a caller-controlled destination reaches a server-side request and the provided path does not establish an effective destination policy. A verified result requires a recorded, policy-authorized harmless check against a callback domain the researcher controls, plus sanitized evidence and operator confirmation of the result.

An outbound request call, URL field, DNS helper, error message, or model inference alone is insufficient. Do not infer internal reachability or access to protected services.

## Safe validation plan

Phase 4 performs no target-side validation. Any later validation must use only a researcher-controlled callback domain after exact frozen scope and policy checks; routine actions already permitted by the operator-confirmed policy need no per-action approval. Never probe cloud metadata, loopback, private, link-local, internal, or third-party destinations; never scan ports or infer internal topology. Use a single minimal callback check and stop on sensitive data, unexpected state changes, instability, or scope ambiguity.

## Verification procedure

**Objective:** Prove whether a server-side request can be directed to an operator-controlled callback destination.

**Required inputs:** A URL-bearing parameter, an operator-owned callback endpoint, and the frozen policy scope.

**Bounded test:** Send one request whose URL value points at the operator-owned callback and check whether the callback receives a request from the target.

**Vulnerable if:** The operator callback receives a request, proving the server followed the supplied destination.

**Not vulnerable if:** No callback arrives and the response shows the destination was rejected or resolved to an allowlisted host.

**Inconclusive if:** The relevant request/response pair, source path, identity context, or authorization decision is missing, ambiguous, or inconsistent between observations.

**Evidence to capture:** The request, the callback log entry with source address and timestamp, and the response.

**Executable contract:** `ssrf_callback_v1 (executable via prometheus verify: operator-owned callback only; never metadata, loopback, or internal ranges)`

## Outcomes

- `NO_BUG_FOUND`: the complete supplied flow fixes the destination to an approved public host or enforces a robust allowlist and redirect/DNS policy.
- `INSUFFICIENT_EVIDENCE`: the caller control, server-side sink, validation helper, or redirect behavior is not present in the supplied evidence.
- A source-only hypothesis must remain unverified; do not suggest internal-network probes.

## False positives and exclusions

- Fixed public URLs or destinations selected only from a strict server-side allowlist.
- Client-side URL handling that never causes a server-side request.
- A helper call whose implementation is not supplied; do not assume it is absent or unsafe.
- Documentation, test-only code, comments, and unreachable branches.

## Confidence rubric

- Low: a possible untrusted-input-to-request path appears, but source or configuration context is incomplete.
- Medium: the complete supplied path shows caller control and no effective destination policy, but no approved callback evidence exists.
- High: reserved for a reproducible, operator-confirmed callback result. Source analysis alone must not use high confidence.

## Remediation and report notes

Prefer fixed destinations or strict allowlists. Validate schemes and canonical hostnames, resolve and check addresses at connection time, reject prohibited address ranges, and reapply policy to every redirect. Disable unused schemes and outbound access where possible. Report the observed input-to-sink path separately from any impact not demonstrated by an approved callback test.


## Phase 17 advisory review (content version 1.0.0)

SSRF concerns server-initiated requests whose destination or routing is influenced by untrusted input. A browser-side redirect or a URL-shaped parameter is not evidence that the server fetched it.

Confirm the server-side fetch contract and destination authorization before interpreting a URL-input observation.

Client-side navigation, local string parsing or a denied fetch can resemble a server-side fetch opportunity.

Constrain scheme, host, port, resolved destinations and redirects with a reviewed allowlist and network controls.

This extension supports evidence-linked analysis only. It does not change the existing manual-only flag, authorize a tool, or establish a verified vulnerability.
