# SPDX-License-Identifier: AGPL-3.0-only
"""Render the reviewed Phase 12 web skill catalog; never overwrites existing skills."""

from __future__ import annotations

from pathlib import Path

import yaml


# id | name | type | technologies | mechanism | evidence to examine | exclusion | remediation
CATALOG = """
sql-injection|SQL injection|SQL_INJECTION|SQL databases|Untrusted values become SQL syntax rather than bound data|Trace input into query construction and identify parameter binding at the actual execution point|A string containing SQL keywords or a query built from trusted constants|Bind values and constrain dynamic identifiers through allowlists
nosql-injection|NoSQL injection|NOSQL_INJECTION|document databases|Untrusted input changes a document query operator or predicate|Trace parsed request fields into query objects and check type and operator validation|A document query using typed fields with a fixed server-owned structure|Validate shapes and types and construct query operators on the server
command-injection|OS command injection|COMMAND_INJECTION|server processes|Untrusted values alter a process invocation or shell interpretation|Trace request data into process arguments and identify shell use and fixed argument boundaries|A fixed executable invoked with safely separated validated arguments|Avoid shell interpretation and enforce fixed executable and argument allowlists
ldap-injection|LDAP injection|LDAP_INJECTION|LDAP directories|Untrusted values alter a directory filter|Trace input to filter construction and inspect escaping and authorization on returned entries|A filter built with correct value encoding and independent access controls|Encode filter values and enforce directory authorization
xpath-injection|XPath injection|XPATH_INJECTION|XML query engines|Untrusted values change an XPath expression|Trace inputs into expression construction and inspect parameterization or literal encoding|A fixed expression with trusted values and no sensitive result path|Use typed parameters or safe literal construction and authorize results
ssti|Server-side template injection|SSTI|template engines|User-controlled text is interpreted as template source|Distinguish variable data from template compilation and inspect sandbox boundaries|A fixed template rendering escaped data only|Keep templates fixed and treat user content as data
deserialization|Unsafe deserialization|DESERIALIZATION|serialization frameworks|Untrusted serialized data is rehydrated into privileged object behavior|Trace the input format to the deserializer and allowed types and side effects|A strict data-only parser with schema validation|Use data-only formats and explicit type allowlists
xxe|XML external entity handling|XXE|XML parsers|XML parsing can resolve external entities or resources|Inspect parser settings and whether untrusted XML reaches entity or network resolution|External entity resolution disabled for every relevant parser|Disable external entities and external resource fetching
csrf|Cross-site request forgery|CSRF|browser sessions|A browser can send a state-changing request without a trustworthy intent check|Check cookie behavior token binding origin checks and the action's side effects|A read-only endpoint or a state change with effective anti-CSRF validation|Use session-bound intent checks and suitable cookie settings
open-redirect|Open redirect|OPEN_REDIRECT|web redirects|Untrusted input controls a navigation destination|Trace redirect target normalization and destination allowlist before response construction|A fixed same-origin destination or validated relative path|Allowlist destinations and normalize before use
path-traversal|Path traversal|PATH_TRAVERSAL|file handlers|Untrusted path segments escape an intended storage root|Trace canonicalization and root containment through the final file open|A validated resolved path confined to a server-owned directory|Resolve once and enforce containment using path-aware checks
file-inclusion|Local or remote file inclusion|FILE_INCLUSION|template and file loaders|Untrusted values select executable or sensitive files|Trace input to include or template loader and check fixed mappings|A server-owned template identifier mapped to a fixed file|Use fixed file mappings and reject arbitrary paths or remote includes
file-upload|Unsafe file upload|FILE_UPLOAD|upload handlers|Uploaded content can be served or processed with unintended privileges|Inspect type validation storage location execution settings and post-processing|An inert object stored outside executable paths with independent access control|Validate content store outside executable roots and serve with safe headers
authentication|Broken authentication|BROKEN_AUTHENTICATION|login and API identity|An identity decision can be bypassed or confused across entry points|Compare authentication middleware and identity propagation for each protected route|A public route intentionally exposes only public data|Apply a consistent server-side authentication boundary and identity binding
password-reset|Password reset weakness|PASSWORD_RESET|account recovery|A recovery flow may fail to bind a short-lived single-use token to its intended account|Review token generation storage expiry reuse and account binding using synthetic accounts|A token that is single use short lived and bound to the intended identity|Bind invalidate and expire recovery tokens and audit state changes
mfa|Multi-factor authentication flow weakness|MFA_FLOW|authentication flows|Protected actions may accept a session before the second factor is complete|Trace assurance state across login recovery refresh and sensitive actions|A route requires the same completed assurance state across all channels|Bind assurance level to the session and enforce it server-side
authorization|Broken function-level authorization|BROKEN_FUNCTION_AUTHORIZATION|web and API routes|A protected function executes without checking the caller's role or permission|Compare route action and server-side policy for an operator-owned low-privilege test identity|A route with an independently enforced role check|Authorize each function and action on the server
session-management|Session management weakness|SESSION_MANAGEMENT|cookies and sessions|Session identifiers or lifecycle rules permit unintended reuse or exposure|Inspect issuance rotation invalidation expiry cookie flags and server-side binding|A session correctly rotated and invalidated under the tested lifecycle|Rotate at privilege changes enforce expiry and protect cookie transport
jwt|JWT validation weakness|JWT_VALIDATION|JWT APIs|A token verifier trusts an unvalidated claim signature algorithm issuer or audience|Trace token parsing through signature and claim validation at the resource server|A correctly verified signed token with enforced issuer audience and expiry|Pin accepted algorithms and validate all required claims
oauth-oidc|OAuth or OIDC flow weakness|OAUTH_OIDC|OAuth and OpenID Connect|A redirect token or identity response is not bound to the initiating client session|Review state nonce PKCE issuer audience redirect matching and token destination|A standards-conformant flow with exact redirect and session binding|Enforce exact redirects PKCE state nonce and token validation as applicable
cors|CORS trust misconfiguration|CORS|browser APIs|Cross-origin responses are exposed to an untrusted origin with credentials|Inspect actual origin reflection credentials and response sensitivity|A permissive header on a truly public non-credentialed resource|Allowlist trusted origins and avoid credentialed wildcard behavior
clickjacking|Clickjacking exposure|CLICKJACKING|browser UI|A sensitive page can be embedded in an untrusted frame|Inspect framing controls and whether the framed action is sensitive|An intentionally embeddable public page with no sensitive action|Set an appropriate frame-ancestors policy
mass-assignment|Mass assignment or property-level authorization|MASS_ASSIGNMENT|JSON APIs|Client-supplied properties alter fields beyond the caller's authority|Compare accepted input schema with server-owned fields and property policy|A field ignored or rejected by the server regardless of client input|Use explicit writable-field schemas and per-property authorization
sensitive-exposure|Sensitive information exposure|SENSITIVE_EXPOSURE|web and API responses|A response or artifact reveals data beyond the intended audience|Identify the exact sensitive field recipient and authorized need without retaining secrets|Public documentation or a synthetic value with no sensitive context|Minimize responses and enforce access controls and redaction
security-misconfiguration|Security misconfiguration|SECURITY_MISCONFIGURATION|web deployments|Deployment settings expose debug features defaults or unsafe behavior|Compare observed setting with the intended environment and actual impact|A harmless banner or version string without an exposure path|Harden deployment defaults and remove debug surfaces
request-smuggling|HTTP request desynchronization|REQUEST_SMUGGLING|HTTP intermediaries|Front-end and back-end parsers disagree on message boundaries|Review proxy and origin parsing configuration and bounded owned-fixture traces|A single parser interpretation with rejected ambiguous framing|Normalize or reject ambiguous framing consistently at every hop
cache-poisoning|Web cache poisoning|CACHE_POISONING|HTTP caches|An unkeyed input changes a cacheable response seen by another requester|Compare cache key response variance and scope using isolated test data|A response that is uncacheable or keyed on the varying input|Align cache keys with all response-influencing inputs
cache-deception|Web cache deception|CACHE_DECEPTION|HTTP caches|A private response is cached under a public-looking path|Inspect cache rules path normalization and authenticated response headers|An explicitly public response with no private content|Mark private responses uncacheable and align route and cache interpretation
race-condition|Race condition or TOCTOU|RACE_CONDITION|concurrent web flows|A check and state change are separated so concurrent requests can violate an invariant|Inspect transaction boundaries uniqueness and idempotency using local reasoning|Atomic database constraints or serialization preserve the invariant|Enforce invariants atomically and use idempotency where needed
business-logic|Business logic abuse|BUSINESS_LOGIC|multi-step workflows|A valid sequence of requests bypasses a business invariant|Map intended state transitions and compare server-enforced rules with synthetic workflow evidence|A documented permitted workflow with the same resulting state|Enforce invariants server-side at every transition
graphql|GraphQL authorization and exposure|GRAPHQL_SECURITY|GraphQL APIs|A resolver or field exposes data beyond the caller's allowed graph|Trace resolver-level identity field authorization and query resource bounds|An introspection response alone without sensitive access|Authorize resolvers and fields and bound query cost
websocket|WebSocket authorization and origin|WEBSOCKET_SECURITY|WebSocket services|A long-lived channel lacks handshake or per-message authorization|Review handshake origin identity and message-level object access|A public channel carrying only public messages|Validate origin where appropriate and authorize each sensitive message
api-inventory|Improper API inventory management|API_INVENTORY|versioned APIs|An undocumented or retired API remains reachable with weaker controls|Compare deployed versions documentation and actual policy in a local inventory|A documented supported version with equivalent controls|Maintain inventory and retire or protect old endpoints
unsafe-api-consumption|Unsafe consumption of upstream APIs|UNSAFE_API_CONSUMPTION|third-party API clients|Trusted application logic accepts unvalidated upstream data|Trace upstream response fields into privileged decisions or output sinks|A validated response used only as inert display data|Validate upstream data and isolate failure and trust boundaries
resource-consumption|Unrestricted API resource consumption|RESOURCE_CONSUMPTION|API workloads|A request can consume disproportionate compute storage or paid resources|Inspect quotas pagination complexity and cancellation without load testing|Documented bounded requests with enforced per-identity limits|Bound work and enforce quotas and cost budgets
sensitive-business-flow|Unrestricted sensitive business flow|SENSITIVE_BUSINESS_FLOW|transactional APIs|A legitimate high-value action can be automated beyond intended business limits|Review transaction policy and abuse controls from design and synthetic records|A documented unlimited use case with no adverse business effect|Apply proportionate business-level limits and monitoring
host-header|Host header trust|HOST_HEADER|HTTP routing|An untrusted Host value influences security links routing or tenant identity|Trace host-derived values into redirects recovery links or authorization|A fixed canonical host validated at the edge and application|Validate canonical hosts and avoid security decisions from raw headers
header-injection|HTTP response header injection|HEADER_INJECTION|HTTP responses|Untrusted values alter header structure or security attributes|Trace input into response headers and check framework encoding|A header API rejecting line breaks and preserving a single field|Validate header values and use safe framework APIs
prototype-pollution|JavaScript prototype pollution|PROTOTYPE_POLLUTION|JavaScript objects|Untrusted keys modify prototype behavior used by later logic|Trace nested merge input and dangerous key handling to a sensitive consumer|A merge into null-prototype data with key filtering and no sensitive use|Reject prototype-affecting keys and use safe data structures
dom-clobbering|DOM clobbering|DOM_CLOBBERING|browser DOM|Attacker-controlled markup shadows expected global or element references|Trace named DOM properties into security-sensitive client code|A local reference selected through explicit trusted DOM lookup|Avoid implicit globals and validate DOM references
client-side-redirect|Client-side URL trust|CLIENT_SIDE_URL|browser navigation|Untrusted client-side data controls navigation or request destination|Trace URL creation and navigation through origin validation|A fixed local route or validated same-origin URL|Constrain navigation targets and avoid trusting fragments as authority
subdomain-takeover|Dangling domain or subdomain takeover|SUBDOMAIN_TAKEOVER|DNS and hosting|A DNS record references an unclaimed external resource|Correlate DNS target hosting ownership and provider status without claiming resources|A reachable service demonstrably controlled by the domain owner|Remove stale DNS records or reclaim the owned service
weak-cryptography|Weak cryptographic use|WEAK_CRYPTOGRAPHY|application cryptography|Sensitive data depends on an unsuitable algorithm key or protocol configuration|Inspect exact primitive key handling protocol role and threat model|A legacy identifier or hash used only for non-security deduplication|Use current reviewed primitives and managed key lifecycle
error-handling|Verbose error or exception disclosure|ERROR_DISCLOSURE|web errors|An error response discloses sensitive implementation or user data|Inspect sanitized responses and the exact exposed field in context|A generic error with no sensitive detail|Return generic client errors and keep protected server-side diagnostics
logging-monitoring|Insufficient security logging|LOGGING_MONITORING|application audit|Security-relevant decisions cannot be reconstructed from protected event records|Compare expected auth and policy events with available local audit records|A valid privacy-preserving audit trail maintained outside the shown module|Record bounded redacted security events with access controls
""".strip().splitlines()

WSTG = "https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/"
API = "https://api-security.owasp.org/editions/2023/en/0x11-t10/"

SECTIONS = (
    "## Definition and threat model",
    "## Preconditions and attacker capabilities",
    "## Candidate signals and source-to-sink checklist",
    "## Evidence that is sufficient or insufficient",
    "## Safe validation plan",
    "## Outcomes",
    "## False positives and exclusions",
    "## Confidence rubric",
    "## Remediation and report notes",
)


def render(row: str) -> tuple[str, str]:
    skill_id, name, kind, technologies, mechanism, evidence, exclusion, remedy = row.split("|")
    reference = API if skill_id.startswith("api-") or skill_id in {
        "mass-assignment", "unsafe-api-consumption", "resource-consumption",
        "sensitive-business-flow", "graphql", "websocket",
    } else WSTG
    metadata = {
        "skill_id": skill_id,
        "version": "0.1.0",
        "vulnerability_name": name,
        "vulnerability_type": kind,
        "applicable_technologies": [technologies],
        "references": [reference],
        "selection": {"manual_only": True},
    }
    body = f"""# {name} analysis skill

{SECTIONS[0]}

{mechanism}. This is a candidate pattern, not a verified vulnerability; establish the actual trust boundary and impact before reporting.

{SECTIONS[1]}

Use supplied code, saved artifacts, or a researcher-owned fixture. Identify who controls the input, which principal or process acts on it, and the intended security rule. Do not infer attacker control from a variable name or a single response. Any target-side action must pass the active frozen assessment policy.

{SECTIONS[2]}

- {evidence}.
- Follow the relevant input through validation, transformations, and the final decision or sink.
- Check middleware, framework defaults, downstream services, and deployment rules that may enforce the missing control.

{SECTIONS[3]}

Record exact source lines or sanitized request and response evidence showing the input, decision, and effect. A verified impact requires a bounded, authorized observation plus human confirmation. A scanner alert, model assertion, isolated header, or incomplete code excerpt is insufficient.

{SECTIONS[4]}

Start with local reasoning and synthetic fixtures. If a later live comparison is necessary, use only operator-owned accounts and data, an in-scope host, and the action class and budget already allowed by the frozen policy. Prefer read-only observations. Do not use destructive, high-volume, credential-attack, or unrelated third-party tests. Stop on unexpected state changes, sensitive data, rate limits, or instability.

{SECTIONS[5]}

- `NO_BUG_FOUND`: the complete observed path enforces the relevant control or the behavior is intentionally public.
- `INSUFFICIENT_EVIDENCE`: input control, final sink, authorization, configuration, or impact remains ambiguous.
- A candidate is a hypothesis until evidence and human review establish the result.

{SECTIONS[6]}

- {exclusion}.
- Dead code, synthetic examples, and observations from a different deployment do not establish a live flaw.

{SECTIONS[7]}

- Low: a plausible signal exists but the end-to-end path is missing.
- Medium: the supplied path suggests a control gap, with no approved impact observation.
- High: only a complete, reproducible, operator-confirmed evidence record; never from model output alone.

{SECTIONS[8]}

{remedy}. Keep observed facts separate from inferred impact, cite immutable evidence, redact secrets and personal data, and leave the report as a human-reviewed draft.
"""
    return skill_id, "---\n" + yaml.safe_dump(metadata, sort_keys=False, allow_unicode=True) + "---\n\n" + body


def main() -> None:
    target = Path(__file__).resolve().parents[2] / "skills"
    ids: set[str] = set()
    for row in CATALOG:
        skill_id, content = render(row)
        if skill_id in ids:
            raise ValueError(f"duplicate skill: {skill_id}")
        ids.add(skill_id)
        path = target / f"{skill_id}.md"
        if path.exists():
            if path.read_text(encoding="utf-8") != content:
                raise ValueError(f"existing skill differs: {path}")
            continue
        path.write_text(content, encoding="utf-8", newline="\n")
    print(f"Validated {len(ids)} catalog entries in {target}")


if __name__ == "__main__":
    main()
