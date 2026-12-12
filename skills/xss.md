---
skill_id: xss
version: 0.2.0
vulnerability_name: Cross-Site Scripting
vulnerability_type: XSS
applicable_technologies:
- browser-rendered HTML
- JavaScript and TypeScript
- server-side templates
- client-side frameworks
references:
- https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
- https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/01-Testing_for_Reflected_Cross_Site_Scripting
selection:
  require_any:
  - html_sink
intelligence:
  schema_version: '1.0'
  content_version: 1.0.0
  review_status: author_reviewed
  execution_readiness: analysis_only
  relevant_observations:
  - input_parameter
  - html_response
  detection_triggers:
  - Same-response input/output context and a traceable rendering sink justify review.
  required_preconditions:
  - Record the input origin, transformations, output context and intended browser
    behavior; a reflected string is insufficient.
  supporting_evidence:
  - Same-response input/output context and a traceable rendering sink justify review.
  contradicting_evidence:
  - Context-appropriate encoding, safe text APIs or an effective sanitizer can break
    the alleged data flow.
  false_positive_conditions:
  - HTML content type, parameter names and inert reflection alone do not demonstrate
    browser execution.
  uncertainty_conditions:
  - A missing template, sanitizer contract or browser context leaves the hypothesis
    unresolved.
  compatible_capabilities:
  - inert_marker_xss_v1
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
  - Use context-aware output encoding, safe DOM APIs and reviewed sanitization where
    HTML is intentionally accepted.
  source_attribution:
  - Project-authored analysis review; not independent editorial adjudication.
  - https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html
  - https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/01-Testing_for_Reflected_Cross_Site_Scripting
---

# XSS analysis skill

## Definition and threat model

Cross-site scripting occurs when untrusted data is interpreted as executable browser content in a relevant output context. A DOM or template sink is a candidate signal only; the source, transformations, output context, and browser behavior must be considered together.

## Preconditions and attacker capabilities

Review only the supplied source and captured evidence. Identify whether an attacker can influence the value and whether a real browser renders it in a security-sensitive context. Do not assume a marker executes or that a particular user is affected without evidence.

## Candidate signals and source-to-sink checklist

- Trace an untrusted source to the rendering sink and preserve the exact transformations in between.
- Identify the output context: HTML text, attribute, URL, script, style, or DOM API.
- Check for context-appropriate encoding, safe text APIs, framework auto-escaping, and reviewed sanitization.
- Determine whether data is actually attacker-controlled and rendered to another user.
- Treat security headers as defense in depth, not proof that an unsafe sink is safe.

These signals select code for review; they do not establish script execution.

## Evidence that is sufficient or insufficient

Source evidence can support a candidate when an untrusted value reaches an executable HTML context without a visible, context-appropriate safeguard. Verification uses a harmless inert marker by default and records the rendered text/context. When `verification.allow_active_xss_poc` is explicitly enabled, the verifier may send one benign proof payload whose only effect is an alert or an operator-owned callback; it must not read cookies, exfiltrate data, or target another user's browser.

A sink name, reflected string, sanitizer name, model statement, or response body alone is insufficient to prove execution or impact. If sanitizer behavior or the rendering context is missing, use `INSUFFICIENT_EVIDENCE`.

## Safe validation plan

Phase 4 performs no target-side validation. Any later test must use an account and marker explicitly covered by the frozen assessment policy; routine permitted actions need no additional per-action prompt. By default the marker is inert and cannot execute code or access data. Only when `verification.allow_active_xss_poc` is enabled may the verifier send one benign alert/callback payload; never use data exfiltration, another user's browser, or a payload that changes server state. Stop if the marker causes an unexpected state change or if a real user could be exposed.

## Verification procedure

**Objective:** Prove whether attacker-controlled input reaches an HTML execution context without output encoding.

**Required inputs:** A reflected parameter or stored field, the response context, and the inert-marker validator contract.

**Bounded test:** Send one SAFE_MARKER/INERT_MARKER value and inspect the exact response context where it appears.

**Vulnerable if:** The marker appears unencoded inside an HTML element, attribute, script, or event-handler context where script would execute.

**Not vulnerable if:** The marker is encoded, removed, or only appears in a non-executable text context.

**Inconclusive if:** The relevant request/response pair, source path, identity context, or authorization decision is missing, ambiguous, or inconsistent between observations.

**Evidence to capture:** The request, the response excerpt with the marker, the surrounding bytes and content type, and the render context.

**Executable contract:** `inert_marker_xss_v1 (executable via prometheus verify: inert reflection by default; execution proof gated by allow_active_xss_poc)`

## Outcomes

- `NO_BUG_FOUND`: the complete path uses a safe text sink or context-appropriate encoding/sanitization whose implementation is present and applicable.
- `INSUFFICIENT_EVIDENCE`: the input source, output context, sanitizer implementation, or rendering path is missing or ambiguous.
- A dangerous-looking sink alone is not a verified XSS finding.

## False positives and exclusions

- Framework auto-escaping or context-correct encoding shown in the complete path.
- Safe text-only insertion APIs.
- Reviewed sanitization used for the correct context.
- Static strings, dead code, test-only code, and untrusted values never rendered in a browser.

## Confidence rubric

- Low: a potentially untrusted value and sink appear in partial code, but source/context is incomplete.
- Medium: the full path shows untrusted data reaching an executable context without an evident safeguard, but no safe approved test exists.
- High: reserved for a reproducible, operator-confirmed test using a harmless inert marker. Source-only analysis must not use high confidence.

## Remediation and report notes

Prefer safe text APIs. Apply context-appropriate output encoding, use reviewed sanitizers only where HTML is required, and validate URL-bearing attributes separately. Reports must distinguish a code-level candidate from any browser behavior or impact that has not been safely demonstrated.


## Phase 17 advisory review (content version 1.0.0)

Untrusted data becomes executable browser content only when its source-to-sink path crosses an unsafe parsing context. HTML text, attributes, script and DOM APIs require different controls.

Record the input origin, transformations, output context and intended browser behavior; a reflected string is insufficient.

HTML content type, parameter names and inert reflection alone do not demonstrate browser execution.

Use context-aware output encoding, safe DOM APIs and reviewed sanitization where HTML is intentionally accepted.

This extension supports evidence-linked analysis only. It does not change the existing manual-only flag, authorize a tool, or establish a verified vulnerability.
