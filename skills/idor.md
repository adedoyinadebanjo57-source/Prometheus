---
skill_id: idor
version: 0.2.0
vulnerability_name: Insecure Direct Object Reference / Broken Object Level Authorization
vulnerability_type: IDOR_BOLA
applicable_technologies:
- HTTP APIs
- REST
- GraphQL
- server-side object handlers
references:
- https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/
- https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/12-API_Testing/02-API_Broken_Object_Level_Authorization/
selection:
  require_all:
  - object_identifier
  require_any:
  - api_route
  - authorization_term
intelligence:
  schema_version: '1.0'
  content_version: 1.0.0
  review_status: author_reviewed
  execution_readiness: analysis_only
  relevant_observations:
  - api_endpoint
  - object_path
  detection_triggers:
  - An object-specific API route identifies an authorization question, not an access-control
    failure.
  required_preconditions:
  - Establish ownership rules, two authorized synthetic principals and the expected
    visibility of the same owned object.
  supporting_evidence:
  - An object-specific API route identifies an authorization question, not an access-control
    failure.
  contradicting_evidence:
  - A documented public object or a server-side ownership/tenant check may explain
    access correctly.
  false_positive_conditions:
  - Sequential identifiers, different object lengths or an HTTP 200 status do not
    establish unauthorized disclosure.
  uncertainty_conditions:
  - Without comparative identity, tenant and ownership context, keep the hypothesis
    analysis-only.
  compatible_capabilities:
  - idor_pairwise_v1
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
  - Enforce server-side object and tenant authorization for every access; opaque identifiers
    are defense in depth.
  source_attribution:
  - Project-authored analysis review; not independent editorial adjudication.
  - https://api-security.owasp.org/editions/2023/en/0xa1-broken-object-level-authorization/
  - https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/12-API_Testing/02-API_Broken_Object_Level_Authorization/
---

# IDOR / BOLA analysis skill

## Definition and threat model

Broken object level authorization occurs when a server accepts an object reference but does not enforce that the authenticated principal may perform the requested action on that specific object. Identifiers may appear in paths, query parameters, request bodies, or GraphQL variables. An identifier or an endpoint name alone is not evidence of an authorization failure.

## Preconditions and attacker capabilities

Assess only the supplied source and captured evidence. A meaningful authorization comparison requires two operator-controlled test identities and objects the operator is expressly authorized to use. Never infer access to another person's real data and never enumerate identifiers.

## Candidate signals and source-to-sink checklist

- Locate the object identifier and follow it to the object lookup or mutation.
- Identify the authenticated principal and the authorization decision applied to that object and action.
- Check whether an authorization helper is present in another layer before treating an omitted local check as meaningful.
- Distinguish object-level authorization from function-level permission checks and public resources.

These signals select code for review. They do not prove a vulnerability.

## Evidence that is sufficient or insufficient

Source-only evidence can support a low-confidence candidate when the object reference reaches a sensitive lookup and the supplied code does not show an object-specific authorization decision. A verified impact requires a separately recorded comparison permitted by the operator-confirmed frozen policy, using operator-provided accounts and objects, with sanitized request/response evidence and operator confirmation of the result.

An identifier, route, naming pattern, missing check in a partial snippet, or model inference alone is insufficient to verify BOLA. Do not treat public or intentionally shared data as private.

## Safe validation plan

Phase 4 performs no target-side validation. For a later phase, propose only a minimal read-only comparison using two researcher-controlled accounts and researcher-created objects after the exact action has passed frozen scope and policy checks. Routine actions covered by that confirmed policy need no additional per-action prompt. Capture only the smallest non-sensitive result needed to compare ownership behavior. Stop if unrelated or sensitive data appears, the action could modify state, authorization is unclear, or the target becomes unstable.

Permitted future proof is limited to the operator-approved test identities and objects. Prohibited actions include identifier enumeration, credential attacks, accessing real users' objects, modifying or deleting data, and any out-of-scope request.

## Verification procedure

**Objective:** Prove whether an authenticated principal can act on an object owned by a different principal.

**Required inputs:** Two operator-controlled test accounts, one object owned by each, and the object endpoint.

**Bounded test:** With account A, request account B's object using the same route and method; repeat once in the reverse direction.

**Vulnerable if:** Account A receives account B's object data or effect, with matching request/response evidence.

**Not vulnerable if:** Account A receives 403/404 and no object data, or the response is identical to the non-owner baseline.

**Inconclusive if:** The relevant request/response pair, source path, identity context, or authorization decision is missing, ambiguous, or inconsistent between observations.

**Evidence to capture:** The exact request and response (method, URL, status, relevant headers, body hash) or source file with line range, plus the run ID, scope hash, policy decision ID, and redaction status.

**Executable contract:** `idor_pairwise_v1 (executable via prometheus verify: two authorized identities and owned object URLs)`

## Outcomes

- `NO_BUG_FOUND`: the complete supplied flow shows an object-specific authorization check, or the resource is intentionally public/shared and no contrary evidence is present.
- `INSUFFICIENT_EVIDENCE`: the relevant identity, lookup, authorization helper, or complete call path is absent or ambiguous.
- A candidate remains a hypothesis until independently supported; do not mark it verified from source analysis.

## False positives and exclusions

- Public catalogues, public profiles, tenant-wide shared objects, and intentionally public identifiers.
- Authorization enforced by middleware, a repository policy, a database row-level policy, or another omitted layer.
- Unused identifiers, test fixtures, dead code, and routes that do not access an object.
- Authentication checks that exist but do not establish an object authorization defect.

## Confidence rubric

- Low: an identifier reaches a sensitive object lookup and the supplied source does not show an object-level policy; context is incomplete.
- Medium: the full relevant source path shows a likely missing or mismatched per-object policy, but no safe approved impact evidence exists.
- High: reserved for a complete, reproducible, operator-confirmed evidence record. Source-only analysis must not use high confidence.

## Remediation and report notes

Authorize each object/action against the authenticated principal on the server. Apply the same policy to reads and mutations, use deny-by-default behavior, and add tests for permitted and denied object ownership cases. Reports must distinguish observed source behavior from inferred impact and cite the exact source or approved test evidence.


## Phase 17 advisory review (content version 1.0.0)

An object identifier selects a record; the security boundary is the server's object-level authorization decision. IDOR describes a reference-based manifestation of BOLA, not a separate permission grant.

Establish ownership rules, two authorized synthetic principals and the expected visibility of the same owned object.

Sequential identifiers, different object lengths or an HTTP 200 status do not establish unauthorized disclosure.

Enforce server-side object and tenant authorization for every access; opaque identifiers are defense in depth.

This extension supports evidence-linked analysis only. It does not change the existing manual-only flag, authorize a tool, or establish a verified vulnerability.
