# Skillfile authoring and advisory intelligence guide

## Existing format and compatibility

Use local UTF-8 Markdown with YAML front matter. Existing fields remain required:
skill_id, semantic version, vulnerability_name/type, applicable_technologies,
HTTPS references and selection rules. Duplicate YAML keys, duplicate IDs, path
escapes and files above 50,000 bytes fail validation. Do not add arbitrary fields.
Manual-only restrictions are independent of content quality and must be preserved.
An explicit analysis request does not authorize a validator.

## Optional intelligence schema 1.0

See the 10 reviewed examples and `SkillIntelligenceMetadata` in skill_schema.py.
Reuse existing identity/category/technology/reference fields. Add content_version,
explicit author review status, analysis_only readiness, relevant_observations,
optional endpoint/parameter/method/content-type/authentication filters, triggers,
preconditions, supporting/contradicting evidence, false positives, uncertainty,
capability references, required activity/permission descriptions, evidence,
verification/reporting/mitigation guidance and attribution.

Unknown feature names/schema fields and mismatched capability references are
errors. Capabilities are looked up in the existing verification contract table;
do not invent identifiers or copy executable arguments into metadata. Permission
text is descriptive, never evaluated as authority. Missing intelligence metadata
does not mean reviewed. No reviewed file becomes executable through this schema.

Author review requires complete structured evidence/precondition/false-positive/
uncertainty/reporting/mitigation/attribution entries. It is not independent review.
Use category-specific mechanisms rather than definitions alone. Explain what is
observed, which facts are missing, which observations contradict the question,
and what would require operator review. Describe defenses and evidence boundaries;
do not add runnable payloads or automatic tool chains in this analysis extension.

Preserve the existing skill version contract for compatibility. Track the current
analysis extension with content_version; SkillFile.sha256 hashes exact current
bytes. Keep prior hashes/results in historical manifests. Do not store a
self-referential content hash in front matter. Preserve upstream references and
source rights; a project SPDX tag does not relicense quoted third-party material.

## Analysis and provenance

The advisory engine uses recorded endpoint/observation fields and same-assessment
evidence. Every declared relevant_observation feature must match. Static resources,
unknown authentication, source gaps, previous negative/inconclusive/failed results
need explicit interpretation. A response code, route name or WAF fingerprint does
not establish exploitability. Priority is review order, not severity or confidence.

Manual-only skills remain excluded unless the operator requests --include-manual,
and still yield only manual guidance. The engine never creates a finding or
executes a capability. Persisted questions are inferred inventory observations,
with stable question identities and evidence/content revisions. Do not duplicate
the authoritative findings or verification state. Skill-review notes are excluded
from the executable planner and from recursive advisory feature extraction.

Use existing normalization interfaces for new sources. Keep source method,
authentication uncertainty, timestamps and evidence lineage. Do not equate a
completed subprocess with a negative vulnerability result. Record structured
outcomes only with the same skill/endpoint and same-assessment evidence.

## Tests and contributor workflow

1. Validate all existing files with SkillLoader and run the skill tests.
2. Add synthetic positive, static/negative, inconclusive and unsupported contexts.
3. Test malformed/unknown schema, duplicate IDs, foreign evidence, source
   injection, scope exclusions and preservation of manual-only status.
4. Test evidence references, deterministic ordering and idempotent save/restart.
5. Keep expected labels separate from model-visible inputs; record who reviewed
   them. Author-defined development cases are not a blinded held-out benchmark.
6. Run actual local model review only when permitted, using temporary data and
   the non-executable response schema. Never substitute mocks for real inference.
7. Run the complete regression suite and update actual feature status/limitations.

New audit files can be generated with tools/qa/skillfile_audit.py using new output
paths. Never overwrite historical evaluation results. The developer audit checks
metadata/structure and exact body duplication; independent technical correctness
and semantic overlap still require human adjudication.

The optional local model receives at most five advisory recommendations and no
tools. Preserve bounded context, existing model roles, one-model residency checks,
explicit unloading and failure reporting. Do not invent citations or findings.
The optional --with-knowledge path now reuses KnowledgeService with the configured
BGE role before chat in the same scoped model session. It requires --with-model
and an existing index. Keep reference citations separate from target evidence,
validate exact chunk IDs, preserve source hashes/locators/attribution/translation
uncertainty, redact excerpts and reduce private paths to filenames. Requested
retrieval failures must be reported; never silently substitute uncited success.
Actual execution verification remains subject to normal security review.

SelectionCache is a bounded process-local cache of advisory matches, including
empty matches. Scope/evidence ownership checks precede lookup. Include run/scope,
policy, skill hashes, manual selection and all endpoint/source facts in the key.
Changes must invalidate entries; this is not a persistent work scheduler.

--save also retains bounded model-review lineage in schema-28 inventory, under
the same skill-review source prefix excluded from executable planning context.
Do not save full prompts or retrieved passages. skill-history reports revisions,
completed execution records and human-verified findings as separate categories.
--refresh-inventory uses the existing EngagementStore normalizer, requires an
active assessment with --save, and must not perform target interaction.
Automatic vulnerability-testing orchestration remains outside this advisory layer.
