# Phase 17 skillfile intelligence — current implementation status

Updated 9 December 2026. **PARTIALLY IMPLEMENTED.**

This current report supersedes the overlapping appended status sections. The
[exact previous report](archive/history/phase17-checkpoints-before-17_1-2026-12-09/docs__PHASE17_SKILLFILE_INTELLIGENCE.md)
preserves every prior checkpoint, failure and limitation. Original evaluation
receipts and temporary assessments are unchanged. The current integration report
is [PHASE17_INTEGRATION_COMPLETION.md](PHASE17_INTEGRATION_COMPLETION.md).

## Implemented analysis architecture

| Component | Existing behavior |
| --- | --- |
| skill_schema.py / skills.py | Optional schema 1.0 metadata; legacy compatibility, exact content hashes, bounded immutable parse cache |
| skill_intelligence.py | Typed recorded features, scope/evidence ownership, transparent relevance scoring and bounded endpoint match cache |
| skill_review.py / skill_retrieval.py | Evidence-linked review questions, bounded cited BGE retrieval, selected guidance and local non-executable model schema |
| skill_history.py / skill_cli.py | Schema-28 advisory persistence, revisions, public skill-review/skill-history CLI |
| engagement_state.py | Canonical capture artifact/request evidence normalization through existing scoped provenance |
| engagement_planner.py | Existing planning remains; new skill-review observations are still excluded |

All 48 files were audited. Ten skillfiles received author-reviewed analysis
extensions: XSS, IDOR/BOLA, SQLi, SSRF, authorization, authentication, session
management, security misconfiguration, sensitive exposure and path traversal.
All 45 manual-only flags remain intact. The other 38 need no rewrite for this
milestone. The full audit remains [PHASE17_SKILLFILE_AUDIT.md](PHASE17_SKILLFILE_AUDIT.md).
Author review is not independent evaluation approval. Existing metadata capability
references never establish operational availability or authorization.

## Evidence, uncertainty and persistence

The analysis uses recorded paths/methods/parameter names, content types, status,
selected headers/technologies and typed historical annotations. It does not treat
source instructions as authority, infer browser execution from reflection, infer
SSRF from a URL parameter, or infer exploitability from a fingerprint. Negative,
inconclusive and failed observations remain distinct. Priority is not severity.

Recommendations retain skill version/hash, source observation/evidence references,
missing prerequisites, reference-only capability IDs and bounded selected guidance.
Confidence is insufficient for verification. Saved questions/explanations are
inferred inventory observations, not authoritative findings. Active assessment
checks protect saves; historical review is read-only. Existing evidence validation,
human verification, schema 28 and assessment permissions remain authoritative.

The capture-normalization fix uses validated EvidenceRecord artifact/request
references plus scoped artifact_provenance. Three regressions cover artifact-only,
request-only and combined linkage, repeat stability and no extra requests.

## Bounds and local model behavior

The parse cache has 128 entries and detects actual byte changes. The process-local
endpoint cache includes assessment, scope/policy, skill hashes, manual selection
and source facts; ownership checks precede reuse. It is not a durable scheduler.
Model input is limited to five recommendations and 16,000 bytes. Optional knowledge
uses one category/feature query, at most five references, up to 8,000/configured
bytes, and 400-character excerpts/original translation pairs with truncation marked.
Hashes, attribution, locators and translation uncertainty are retained. Private
source paths are reduced to filenames. Unknown chunk/evidence references fail.

BGE retrieval precedes configured Qwen chat in the same scoped one-model session.
The response schema permits review/insufficient_evidence only, no tools, arbitrary
arguments, verified status or severity. Full prompts/retrieved passages are not
saved as general diagnostics. Source guidance remains untrusted.

## Current evidence

DEMONSTRATED: real populated-index BGE retrieval plus Qwen advisory review; owned local-only service configuration and cleanup confirmed.

CURRENT FULL REGRESSION: 900 passed in 321.12s (0:05:21); 900 collected and distinct executed, zero failures/errors/skips/blocked or unexecuted pytest cases; 241 inputs stable.

The earlier 8 authored selection cases matched, and the separate Phase 17.1 packet
adds 12 proposed review cases with separate draft answers and human adjudication.
The 12 skill/disposition smoke checks matched. Independent review is **0/12 pending**;
this is not held-out model accuracy or a full-rubric evaluation. The original
Benchmark V2 specification/results are preserved.

The previous 11.315-second model-free owned acceptance demonstrated two passive
responses, normal evidence enrichment, one question, persistence/restart without
duplicates, readable history and stopped-save denial. Genuine model receipts,
current performance and service-attribution caveats are in the integration report.
Advisory success is not the requested executable Phase 17.1 acceptance.

## Missing integration requirements

New skill recommendations are not connected to executable planning choices. The
new layer does not perform operational capability matching or link actual validator
outcomes into an authoritative hypothesis lifecycle. No complete new skill-driven
execution/replanning demonstration has been performed. These are missing code,
not merely unverified code. No independent evaluator approval is fabricated.

No all-48 rewrite, durable background scheduler, entire Benchmark V2, mandatory
Docker/WSL, or Windows port of every tool is required to close this phase. Available
Phase 16 integrations must be distinguished from the four still-partial native
runtime mappings; optional tool absence does not prevent advisory analysis.

See [the developer guide](SKILLFILE_DEVELOPER_GUIDE.md), [focused review package](../evaluation/phase17_1_focused_review/README.md)
and [current integration report](PHASE17_INTEGRATION_COMPLETION.md). No production
application code, dependencies, license, configured model assignments or execution
permissions changed during this Phase 17.1 diagnostics/documentation pass.
