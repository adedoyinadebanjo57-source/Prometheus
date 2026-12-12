# Phase 12 web-vulnerability skill catalog

This repository has 48 versioned Markdown playbooks in `skills/`: the existing IDOR/BOLA, SSRF, and XSS skills plus 45 Phase 12 additions. The coverage baseline uses the [OWASP Web Security Testing Guide v4.2](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/) and [OWASP API Security Top 10 2023](https://api-security.owasp.org/editions/2023/en/0x11-t10/). These are broad taxonomies, not a finite enumeration of every future flaw, CVE, framework-specific issue, or exploit variant. New research and local evaluation findings should add or revise skills with a version bump and fixtures.

| Area | Skill IDs |
| --- | --- |
| Injection and parsing | `sql-injection`, `nosql-injection`, `command-injection`, `ldap-injection`, `xpath-injection`, `ssti`, `deserialization`, `xxe`, `xss`, `header-injection` |
| Files and navigation | `path-traversal`, `file-inclusion`, `file-upload`, `open-redirect`, `client-side-redirect`, `subdomain-takeover` |
| Identity and access | `idor`, `authentication`, `password-reset`, `mfa`, `authorization`, `session-management`, `jwt`, `oauth-oidc`, `csrf`, `mass-assignment` |
| HTTP, cache, browser | `ssrf`, `cors`, `clickjacking`, `request-smuggling`, `cache-poisoning`, `cache-deception`, `host-header`, `prototype-pollution`, `dom-clobbering`, `websocket` |
| API and workflow | `graphql`, `api-inventory`, `unsafe-api-consumption`, `resource-consumption`, `sensitive-business-flow`, `race-condition`, `business-logic` |
| Configuration and disclosure | `sensitive-exposure`, `security-misconfiguration`, `weak-cryptography`, `error-handling`, `logging-monitoring` |

Each playbook has versioned metadata, a reference, a source-to-sink review checklist, sufficient and insufficient evidence, safe validation boundaries, false-positive exclusions, outcomes, a confidence rubric, and report guidance. They are analytical instructions only. They cannot override the frozen assessment policy, scope guards, stop conditions, evidence validation, redaction, or human finding review.

The seven existing deterministic signals are too broad to route all these topics safely. The 45 additions set `selection.manual_only: true`; only `idor`, `ssrf`, and `xss` auto-select. Use the ID from this table with `prometheus analysis run --run-id RUN_ID --artifact-id ARTIFACT_ID --skill sql-injection` for a saved artifact. The analysis command reads local evidence; any subsequent target operation still requires the active assessment policy.

The generator in `tools/qa/build_web_skill_catalog.py` refuses to overwrite a differing existing file. Edit and version a skillfile deliberately rather than regenerating over reviewed prose. New automatic selectors require a dedicated signal and positive, negative, and ambiguous fixtures before activation. The current catalog does not certify that a vulnerability exists in any target, nor that every framework-specific variant is covered.

The unchanged synthetic knowledge baseline was rerun and is recorded in `IMPLEMENTATION_PLAN.md`; its operator review is pending. Phase 12 remains open until the behavior corpus is curated, human-adjudicated, license and privacy reviewed, and checked for evaluation overlap. No fine-tuning, model download, or weight change is part of Phase 12. Any later training belongs to separately authorized Phase 13.
