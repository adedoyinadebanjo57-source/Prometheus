# Phase 17 skillfile audit

Files audited: 48; manual-only: 45; author-reviewed analysis subset: 10; independent editorial approvals: 0.

All files were inspected for metadata, content hashes, required sections and capability references. This is not a claim of independent technical verification of all 48 bodies.

| Skill | Version | Selection | Classification | Structured features |
| --- | --- | --- | --- | --- |
| api-inventory | 0.2.0 | manual_only | partially_reviewed | none |
| authentication | 0.2.0 | manual_only | reviewed_analysis_only | session_observation, auth_required |
| authorization | 0.2.0 | manual_only | reviewed_analysis_only | api_endpoint, auth_required |
| business-logic | 0.2.0 | manual_only | partially_reviewed | none |
| cache-deception | 0.2.0 | manual_only | partially_reviewed | none |
| cache-poisoning | 0.2.0 | manual_only | partially_reviewed | none |
| clickjacking | 0.2.0 | manual_only | partially_reviewed | none |
| client-side-redirect | 0.2.0 | manual_only | partially_reviewed | none |
| command-injection | 0.2.0 | manual_only | partially_reviewed | none |
| cors | 0.2.0 | manual_only | partially_reviewed | none |
| csrf | 0.2.0 | manual_only | partially_reviewed | none |
| deserialization | 0.2.0 | manual_only | partially_reviewed | none |
| dom-clobbering | 0.2.0 | manual_only | partially_reviewed | none |
| error-handling | 0.2.0 | manual_only | partially_reviewed | none |
| file-inclusion | 0.2.0 | manual_only | partially_reviewed | none |
| file-upload | 0.2.0 | manual_only | partially_reviewed | none |
| graphql | 0.2.0 | manual_only | partially_reviewed | none |
| header-injection | 0.2.0 | manual_only | partially_reviewed | none |
| host-header | 0.2.0 | manual_only | partially_reviewed | none |
| idor | 0.2.0 | legacy_indicator_rule_eligible | reviewed_analysis_only | api_endpoint, object_path |
| jwt | 0.2.0 | manual_only | partially_reviewed | none |
| ldap-injection | 0.2.0 | manual_only | partially_reviewed | none |
| logging-monitoring | 0.2.0 | manual_only | partially_reviewed | none |
| mass-assignment | 0.2.0 | manual_only | partially_reviewed | none |
| mfa | 0.2.0 | manual_only | partially_reviewed | none |
| nosql-injection | 0.2.0 | manual_only | partially_reviewed | none |
| oauth-oidc | 0.2.0 | manual_only | partially_reviewed | none |
| open-redirect | 0.2.0 | manual_only | partially_reviewed | none |
| password-reset | 0.2.0 | manual_only | partially_reviewed | none |
| path-traversal | 0.2.0 | manual_only | reviewed_analysis_only | filesystem_parameter |
| prototype-pollution | 0.2.0 | manual_only | partially_reviewed | none |
| race-condition | 0.2.0 | manual_only | partially_reviewed | none |
| request-smuggling | 0.2.0 | manual_only | partially_reviewed | none |
| resource-consumption | 0.2.0 | manual_only | partially_reviewed | none |
| security-misconfiguration | 0.2.0 | manual_only | reviewed_analysis_only | security_headers_observation |
| sensitive-business-flow | 0.2.0 | manual_only | partially_reviewed | none |
| sensitive-exposure | 0.2.0 | manual_only | reviewed_analysis_only | sensitive_content_observation |
| session-management | 0.2.0 | manual_only | reviewed_analysis_only | session_observation |
| sql-injection | 0.2.0 | manual_only | reviewed_analysis_only | input_parameter, sql_context |
| ssrf | 0.2.0 | legacy_indicator_rule_eligible | reviewed_analysis_only | url_parameter |
| ssti | 0.2.0 | manual_only | partially_reviewed | none |
| subdomain-takeover | 0.2.0 | manual_only | partially_reviewed | none |
| unsafe-api-consumption | 0.2.0 | manual_only | partially_reviewed | none |
| weak-cryptography | 0.2.0 | manual_only | partially_reviewed | none |
| websocket | 0.2.0 | manual_only | partially_reviewed | none |
| xpath-injection | 0.2.0 | manual_only | partially_reviewed | none |
| xss | 0.2.0 | legacy_indicator_rule_eligible | reviewed_analysis_only | input_parameter, html_response |
| xxe | 0.2.0 | manual_only | partially_reviewed | none |

Complete per-file metadata, preconditions, evidence, permissions, capabilities, false positives, attribution, gaps and hashes are retained in `evaluation/phase17-skill-audit-2026-12-09.json`.

## Interpretation

Manual-only status is independent of content quality. Existing verification-procedure text and registered contracts are inventoried, not treated as proof that every validator is operational. The 10 annotations are author reviews for analysis-only use; 38 files still need structured editorial review. No manual-only restriction was removed.

No identical complete normalized bodies were found.
Common section headings and contract boilerplate intentionally overlap; semantic duplication still needs editorial adjudication.
