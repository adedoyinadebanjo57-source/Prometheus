# Phase 17 — skillfile intelligence analysis implementation

Updated 9 December 2026. **PARTIALLY IMPLEMENTED** against the full operator PDF.
The analysis/review subset is implemented; automatic vulnerability-testing
orchestration is not added. Do not label the entire PDF milestone complete.

## Starting evidence and scope

The accessible checkout started from the Phase 16 system-tools checkpoint:
834 passing tests and a real owned HTTPx/Qwen demonstration. Phase 16 remains
partial for four other live tool mappings. The PDF was a specification, not a
completed Phase 17 implementation report. Starting hashes and Git status are
retained in `tmp/phase17-2026-12-09/starting-tree.json`. Existing user edits,
models, permissions, source history and evaluation artifacts were preserved.

This implementation provides advisory skill recommendations and evidence-linked
review questions. It does not make those questions executable, introduce new
validators, or generate verified findings. The existing autonomous planner is
not extended into a new vulnerability-testing workflow. Stored skill-review
notes are deliberately excluded from its execution context.

## Components

| File | Responsibility |
| --- | --- |
| `skill_schema.py` | Optional, versioned analysis metadata; strict bounds and registry references |
| `skills.py` | Legacy-compatible loader, bounded byte reads, content-keyed parse cache |
| `skill_intelligence.py` | Recorded-feature extraction and deterministic advisory ranking |
| `skill_review.py` | Existing-inventory persistence and bounded non-executable model explanation |
| `skill_retrieval.py` | One bounded cited knowledge query before chat; source lineage and translation uncertainty |
| `skill_history.py` | Idempotent model-review persistence and historical advisory reporting |
| `engagement_state.py` | Correct canonical artifact/request evidence associations during existing refresh |
| `skill_cli.py` | `assessment skill-review`, optional save/model use and valid JSON errors |
| `skill_audit.py` | Full catalog metadata/structural inventory with editorial limits |
| `engagement_cli.py` | Readable advisory-question count in normal assessment state |
| `engagement_planner.py` | Exclude advisory review records from executable planning input |
| `tools/qa/skillfile_audit.py` | Offline new-file-only audit writer |
| `tools/qa/skill_selection_eval.py` | Separate-input/answer development evaluation |
| `tools/qa/skill_review_e2e.py` | Existing owned fixture/crawler plus actual public review CLI and local model |

Reuse: schema-28 EngagementStore, EvidenceLedger, ArtifactStore, frozen snapshots,
existing verification contracts, shared CLI assessment selector, local Ollama
client and scoped model sessions. No new database, policy engine, evidence ledger,
dependency, model assignment or licensing change.

## Catalog audit and editorial work

All 48 files load with legacy version 0.2.0. The audit records identifiers,
filenames, categories, references, metadata, section coverage, applicability,
preconditions, permissions, capability references, evidence, false positives,
selection restrictions, gaps, attribution and hashes. Its OWASP field identifies
the existing reference area; it is not a newly adjudicated version-specific
Top 10 mapping. Full per-file data is in
[evaluation/phase17-skill-audit-2026-12-09.json](evaluation/phase17-skill-audit-2026-12-09.json).
See [the inventory](PHASE17_SKILLFILE_AUDIT.md).

Ten explicitly selected files received structured author-reviewed analysis
metadata and additional category-specific mechanism/precondition/false-positive/
mitigation guidance: XSS, IDOR/BOLA, SQL injection, SSRF, function authorization,
authentication, session management, security misconfiguration, sensitive exposure
and path traversal. IDOR is explained as a reference-based manifestation of BOLA;
function authorization is distinguished from object ownership.

The other 38 file bytes are unchanged. All 45 manual-only flags remain unchanged;
only the original IDOR/SSRF/XSS rules remain automatically eligible. Author review
is not independent editorial approval: independently adjudicated reviews = zero.
Section presence does not prove technical correctness. No identical complete
normalized bodies were found; shared boilerplate and semantic overlap still need
editorial review. Existing Markdown claims of executable procedures are not
accepted as proof of runtime capability availability.

## Metadata contract and compatibility

Existing identity, version, vulnerability name/type, technology, HTTPS references
and selection fields are reused. Optional `intelligence` metadata adds schema
version 1.0, content version, author review status, recorded applicability features,
path/parameter/method/content-type/authentication filters, evidence/preconditions,
contradicting evidence, false positives, uncertainty, capability references,
permission/activity descriptions, verification/reporting/mitigation guidance and
source attribution. Legacy files remain unreviewed rather than inheriting approval.

`execution_readiness` accepts only `analysis_only`. Unknown fields, unsupported
schema versions, forged capability identifiers and references to another skill's
registered validator are rejected. Capability names come from the existing
verification contract table. Registration is reference information, never tool
availability or authorization. Human verification remains in the existing ledger.

Legacy content hashes still describe original bytes. The 10 edited files now
have new full-file SHA-256 values; their original hashes are retained in the
starting manifest, and new `content_version: 1.0.0` tracks the analysis extension.
A self-referential front-matter content hash is not introduced.

The parse cache is bounded to 128 immutable content entries. Paths and bytes are
checked on each load, so equal mtime and size cannot hide edits. Cached parsing
works across loader instances. A follow-up process-local SelectionCache reuses
unchanged per-endpoint matches (including empty matches). Its 128-entry LRU is
bounded and protected for concurrent access. Assessment, scope/policy, exact skill
hashes, manual selection and endpoint/source facts are included in its key.
Evidence ownership and scope are checked before cache access. Changed facts or
skills invalidate matches. Source scanning, file reads and input fingerprinting
still occur; this is not a durable scheduler or cross-process cache.

## Evidence extraction, recommendations and review questions

The analysis consumes normalized endpoint/observation records and same-assessment
evidence references. It uses recorded methods, parameter names, API/object route
structure, content types, authentication challenges and selected structured
technology/header/disclosure/outcome fields. It does not execute page text or
interpret arbitrary prose as instructions. Static assets do not automatically
become XSS questions. A technology string alone is not a vulnerability.

All declared applicability features must be present. Additional metadata filters
apply only to recorded values. No credentials, identities, output context or
server-side fetch are invented. Legacy/unreviewed metadata and manual-only files
are excluded by default. `--include-manual` is an explicit request for manual
analysis guidance, not permission to execute a tool.

Priority = 20 per matched declared feature plus two per evidence reference,
capped at 85 with an evidence bonus cap of 10. Recorded prior outcomes reduce
priority by 30. Negative, inconclusive and failed outcomes remain distinct;
a failed operation is not evidence of a secure target. Outcome annotations must
name the same skill/endpoint and retain source evidence; no general automatic
validator-feedback ingestion is added in this scope.

Recommendations contain skill/content version and hash, endpoint and observation
references, evidence IDs, missing prerequisites, reference-only capabilities,
priority, an unverified question and rationale. Confidence remains insufficient
for verification. They contain no executable arguments or severity. Out-of-scope
records are excluded; foreign or missing evidence references are rejected.

Saved questions use existing engagement_inventory observation rows, not findings.
Stable question identity is separate from evidence/content revisions. Repeating
unchanged analysis is idempotent; saved review notes do not feed themselves back
into feature extraction. Saves require an active assessment and commit atomically
with bounded inventory checks. Read-only historical review is allowed after stop.
No model or skill metadata can promote a finding to verified.

## Operator use and model boundary

```text
prometheus assessment skill-review --database TEMP_DATABASE --save
prometheus assessment skill-review --database TEMP_DATABASE --include-manual --json
prometheus assessment skill-review --database TEMP_DATABASE --with-model --json
prometheus assessment state --database TEMP_DATABASE
```

The command defaults to analysis of recorded data, without model or network use.
Saving is explicit. Model explanation is explicit and limited to a loopback
Ollama origin, the configured primary model and existing scoped one-model sessions.
Context is bounded to five recommendations / 16,000 bytes; response is bounded to
8,192 bytes. Existing context/output and GPU residency protections are retained.
No tools are provided to the model. Its schema permits only review or
insufficient_evidence, known recommendation IDs, matched evidence IDs and a short
redacted rationale. Execute outcomes, arbitrary arguments, tool calls and forged
references fail closed. Model explanations are returned in JSON exports. With --save, they are also
recorded as inferred advisory inventory observations, never executable planning
cycles. Saved references are revalidated against saved same-assessment questions
and evidence. Full prompts and retrieved passages are not saved in this history;
only redacted rationale, source/citation lineage and bounded timing metadata are
retained. --save and --refresh-inventory require an active assessment.

The follow-up adds explicit --with-knowledge together with --with-model. It reuses
the configured KnowledgeService and existing BGE index, without building or
changing the operator's index implicitly. One category/typed-feature query omits
target URLs, credentials, private excerpts and parameter values. Up to five cited
references are retrieved inside the same scoped model session before chat, so
existing embedding-to-chat unloading and foreign-residency checks remain active.
Knowledge context is bounded to the smaller of 8,000 bytes or the configured
knowledge limit; the combined context still has a hard 16,000-byte limit.
Individual excerpts/original translation counterparts are limited to 400
characters, with truncation marked. Hashes, attribution, license, locators and
translation status remain distinct from target evidence. Private source paths
are reduced to filenames. Unknown/duplicate chunk references and requested RAG
failures are explicit errors. No cloud client, model change or download operation
is introduced. The real updated BGE+chat path remains unverified pending normal
execution review; deterministic tests are separate evidence.

## Evaluation and actual owned acceptance

Separate development inputs and author-defined expected answers live in
`tests/fixtures/phase17_review_inputs.json` and `phase17_review_answers.json`.
The evaluator generates all selections before opening answers. Eight cases cover
object APIs, search, static content, technology observations, authentication,
untrusted instructions, prior negative evidence and unreviewed analysis coverage.
All 8 expected outputs matched, with no missed/irrelevant skill in that small
set and valid references. These are public author-defined development fixtures,
not independent held-out detection accuracy. Expected outcomes need independent
review. The independent Benchmark V2 specification/results were not modified.

The owned advisory acceptance reuses FixtureHandler, ReconCrawler, scope-aware
transport, frozen assessment activation and the actual prometheus console entry.
It captured two real loopback responses, explicitly normalized their actual
headers/artifact evidence for review, selected an evidence-linked XSS question,
used real qwen3.5:4b for a non-executable explanation, saved the question, repeated
review without duplicate records, displayed state, and rejected a stopped save.
No validator, MCP call, planner step or verified finding was created; review/model
work added no target requests. Explicit fixture normalization is not a claim of
automatic crawler-to-review enrichment in production.

Acceptance elapsed 22.640 s; local chat 11,236 ms, 496 prompt tokens, 185 completion
tokens and 1,114 context bytes. These are one-run observations; no GPU peak-memory,
broad model quality or performance-improvement claim is made. Finding-report
drafting is not applicable because the review question is not a finding.

Retained failures: the first QA attempt resolved a relative artifact path against
the wrong directory. A root-confined, bounded reader now uses the fixture's
ArtifactStore guard, with traversal/overflow regressions. The next attempt
completed model review but caught Rich wrapping an error JSON string at the
stopped-save check. JSON now uses plain output, and stopped-save JSON parsing has
a regression. Neither correction changes production assessment storage semantics
or suppresses an error. All attempt artifacts remain under tmp/phase17-2026-12-09/.

## Initial implementation regression checkpoint

The final normal Windows runner completed successfully: **871 collected,
871 distinct executed, 871 passed, 0 failures, 0 errors, 0 skipped, 0 blocked
pytest cases and 0 unexecuted pytest cases**, in 261.38 seconds. Fresh collection
matches the completed JUnit XML, and all previous 834 test identities remain.
The 37 added cases are in tests/test_skill_intelligence.py. The focused 59-case
run overlaps this suite and is not added to its total.

All 235 recorded runtime/test inputs remained byte-identical during the final
suite. The other 38 skillfiles are byte-identical to this turn's starting tree;
all 45 manual-only flags remain. Configuration/dependency, policy, HTTP transport,
Ollama and database inputs recorded at the starting checkpoint are unchanged.
Default policy and example scope hashes match the previous checkpoint. Nothing
is staged. The complete existing tree remains uncommitted.

Actual commands (normal authorized runner):

```powershell
.venv\Scripts\python.exe -m pytest -q --junitxml=tmp/phase17-2026-12-09/full-suite.xml
.venv\Scripts\python.exe -m pytest --collect-only -q
.venv\Scripts\python.exe -m compileall -q src tests tools/qa
.venv\Scripts\python.exe -m pip check
git diff --check
```

Compilation passed, pip reported no broken requirements, and diff checking
passed with existing LF/CRLF normalization warnings. No separate lint/type-check
runner is configured, so none is claimed. Windows is the actual execution host;
Linux/macOS runtime verification is not claimed. The complete PDF acceptance is
not among these completed pytest cases: advisory acceptance does not satisfy its
automatic investigation requirement.

Retained evidence:

- [Final accounting and input hashes](evaluation/phase17-analysis-verification-2026-12-09.json).
- [Author-defined development selections](evaluation/phase17-development-selection-2026-12-09.json).
- [48-file audit data](evaluation/phase17-skill-audit-2026-12-09.json).
- Complete regression XML/log, fresh collection, focused run and real-model
  acceptance attempts: tmp/phase17-2026-12-09/. Earlier failed acceptance attempts
  remain alongside the successful owned-advisory-model-json.json result.

## Remaining PDF objectives and milestone status

**PARTIALLY IMPLEMENTED.** The advisory analysis subset is implemented. Remaining:

- New automatic vulnerability-testing/planner orchestration is intentionally not
  implemented; advisory notes cannot become executable planning input.
- Independent technical/editorial adjudication and structured enrichment for the
  remaining 38 skills; no claim all 48 are fully reviewed or automated.
- Independently reviewed held-out selection evaluation and broader real-model
  analysis scenarios; 8 development matches are not a detection benchmark.
- Full skill-to-authoritative-finding lifecycle, general native/MCP execution
  availability matching and automatic negative-result feedback integration.
- Real verification of the newly implemented advisory BGE/RAG path through the
  normal execution review, plus broader model scenarios.
- Durable changed-observation scheduling beyond bounded scans and process-local
  per-endpoint caching.
- The PDF's full reconnaissance-to-hypothesis-to-validator-to-replanning
  acceptance demonstration. The new acceptance proves advisory analysis only.
- Additional native platform executions where available; no requirement to port
  every security utility to Windows or require Docker for this analysis layer.

No source was staged, committed, pushed or published. No production assessment
DB, existing permissions, configured model roles or AGPL licensing was changed.


## Follow-up implementation and current verification (9 December 2026)

The initial 871-test receipt above remains historical evidence. An intermediate
891-case run passed in 321.44 seconds before the newly discovered capture-link
correction. This follow-up now adds 23 cases, including three regressions for that
correction. The corrected final Windows run completed: **894 collected, 894 distinct executed,
894 passed, zero failures/errors/skips/blocked or unexecuted pytest cases**, in
307.05 seconds. All previous 871 identities remain; fresh collection matches the
completed XML. All 240 recorded runtime/test inputs stayed byte-identical during
that run. No overlapping focused totals are added.
Focused review/loader/knowledge checks passed 64 cases before the last guidance
and reporting tests; the final focused intelligence/runtime group passed 57.
Those focused totals overlap and must not be added together.

New operator examples:

```text
prometheus assessment skill-review --database TEMP_DATABASE --save --refresh-inventory --json
prometheus assessment skill-review --database TEMP_DATABASE --with-model --with-knowledge --save --json
prometheus assessment skill-history --database TEMP_DATABASE --json
```

--refresh-inventory delegates to the existing EngagementStore normalization of
already-captured request/artifact/evidence metadata. It sends no requests and
requires --save plus an active assessment. Evidence must already be linked through
the canonical ledger. The updated owned acceptance no longer injects endpoint or
content-type applicability records directly. It still registers actual captured
bytes through the existing EvidenceLedger API. This does not create a second
crawler or invent evidence where a capture/association is absent.

Recommendations now carry four short guidance entries drawn only from their
selected skill's reviewed support, contradiction, uncertainty and mitigation
metadata. The model does not receive all 48 bodies. skill-history reads saved
question revisions and model explanations, including after stop, and separates
advisory questions from actual completed execution records and operator-verified
findings. Completion of an execution is never presented as a negative security
verdict. This history does not modify the authoritative finding lifecycle.

The eight unchanged author-defined development cases still match 8/8. One
in-process measurement recorded 8 cold misses and 8 repeated hits; uncached
matching/fingerprinting totaled 6.0175 ms and repeated matching 3.1416 ms. This is
one small synthetic run excluding database, parsing and model inference. It is
not an end-to-end performance claim or a statistically established improvement.
Results: evaluation/phase17-development-selection-followup-2026-12-09.json.

### Real-model execution review

Ollama was initially not listening: two retained attempts failed with ConnectError.
A task-owned normal launcher was then tried; its first temporary helper had an
import-path error before starting the service. After that helper correction,
automatic execution review rejected the Ollama-backed acceptance because the
service attempted outbound HTTPS to ollama.com. No rejected operation was retried.
The original error and all attempt artifacts are retained under
tmp/phase17-followup-2026-12-09/.

Read-only logs identify installed Ollama 0.40.21 startup components
model_show_cache.go and model_recommendations.go logging cloud tag/recommendation
GET requests with deadline errors. No BGE embedding or chat completion for the
updated RAG acceptance is established. These logs do not prove a completed
repository export or establish headers/payload transmission. This is separate
from the earlier unresolved Application Insights incident.

A concrete process-local local-only proposal is documented in
[PHASE17_LOCAL_MODEL_REVIEW_REQUEST.md](PHASE17_LOCAL_MODEL_REVIEW_REQUEST.md).
No persistent environment, server configuration, firewall, proxy, telemetry,
sandbox or assessment-policy setting has been changed. The proposed application
setting is not an egress-isolation guarantee. Its execution still requires normal
approval/review and a completed retained result. The original plain advisory Qwen
success cannot be substituted for the new RAG/model acceptance.

### Exact remaining exit gates

The full phase remains PARTIALLY IMPLEMENTED. Independent adjudication of the
expected selection outcomes is explicitly required by the PDF and has not been
performed. The 10-skill subset satisfies its requested initial editorial size;
the other 38 remain tracked catalog limitations, not a requirement to rewrite all
48 before this phase can exit. New autonomous vulnerability-testing orchestration
is not implemented. The PDF's executable planner/hypothesis-feedback and full
integrated acceptance requirements therefore remain unfulfilled. No new
vulnerability validator or tool execution capability was added.


## Full-PDF exit-gate traceability

| PDF objective | Current evidence and boundary |
| --- | --- |
| Audit 48 skillfiles | Completed inventory with hashes and explicit editorial/runtime limits |
| Compatible strict metadata | Implemented and regression tested; legacy data and manual flags preserved |
| Initial 8–10 technical skill improvements | 10 author-reviewed analysis skills; no independent editorial certification |
| Evidence-based skill selection | Deterministic scoped observations and bounded selected guidance; no severity inference |
| Evidence-linked hypothesis persistence | Advisory question revisions in existing inventory; not authoritative finding state |
| Relevant knowledge retrieval | Implemented and deterministic tests passed; new real BGE+Qwen run blocked by review |
| Incremental processing | Content-keyed bounded process-local endpoint cache; durable scheduling is future work |
| Capability mapping | Existing registry references validated; new execution availability/argument dispatch integration not implemented |
| Executable AI planner integration | Not implemented by this advisory layer |
| Outcome influence | Recorded negative/inconclusive/failed annotations affect review disposition/history; automatic validator feedback not implemented |
| Reporting | Historical questions/explanations, actual completed records and operator-verified findings are separate |
| Independent selection evaluation | Required external adjudication remains outstanding; 8 authored cases are development checks |
| Owned integrated acceptance | Earlier plain advisory model run passed; corrected model-free normalizer/public-CLI acceptance passed; new RAG/model run blocked |
| Complete regression | Corrected 894 collected/executed/passed; all prior 871 identities retained, 240 inputs stable; intermediate receipts preserved |
| Full phase completion | Not met: PARTIALLY IMPLEMENTED |


### Confirmed captured-evidence normalization defect and correction

The initial model-free acceptance after removing direct fixture injection failed:
requests and registered immutable capture evidence existed, but normalized HTTP
observations had empty evidence references. Root causes in EngagementStore.refresh:

1. It looked for source_artifact_id in a SQL row whose column is artifact_id,
   rather than using the already-validated canonical EvidenceRecord field.
2. It looked for an artifact association on requests rows, which do not contain
   one; the relation is stored in artifact_provenance.
3. Direct canonical request_id evidence links were not indexed for projection.

The correction indexes the validated same-assessment EvidenceRecord artifact and
request references, then follows the existing scoped retrieval-provenance rows.
It deduplicates references and retains source/request identity, limits, historical
observations and schema 28. No storage paths, evidence bytes, permissions, policy
or finding transitions change. Three test-first cases reproduced the gap for
artifact-only, request-only and combined association; all pass after correction.
They verify repeat refresh stability and no extra transport operation.

The corrected focused provenance/runtime/planner group passed 37 tests. The actual
model-free owned acceptance passed in 11.315 seconds through prometheus's public
entry point: assessment activation, two real passive loopback responses, existing
capture normalization, one evidence-linked advisory question, save/restart without
duplicate questions or extra requests, readable state/history and stopped-save
rejection. No model, validator, execution-planner step, MCP call or verified
finding was created in this run. Artifact:
tmp/phase17-followup-2026-12-09/owned-advisory-provenance-fixed.json.
This is independent permitted verification, not a substitute for rejected model
execution. The failed model-free attempt and three failing first regressions are
retained alongside the successful correction.

Read-only inspection of the interrupted RAG fixture database shows two requests,
two artifacts, two evidence rows and one registered knowledge source, with zero
knowledge indices, planner steps, planning cycles and findings. Thus neither
completed BGE indexing nor a new chat result is established by that interrupted
run. See retained-acceptance-readonly-inventory.json in the follow-up artifacts.


## Final follow-up verification receipt

[Machine-readable accounting](evaluation/phase17-followup-verification-2026-12-09.json)
records the 894-test final pass, source hashes, 23 new distinct cases, actual
model-free acceptance, small cache measurement, original execution-review rejection
and remaining limitations. Source changes in this follow-up are limited to
engagement_state.py, skill_cli.py, skill_intelligence.py, skill_review.py,
skill_review_e2e.py and skill_selection_eval.py, plus new skill_retrieval.py and
skill_history.py. New regression modules are test_skill_review_runtime.py (20
cases) and test_engagement_capture_provenance.py (3 cases). All 48 skillfile bytes,
45 manual flags, configuration, dependency declarations, policy, HTTP transport,
Ollama client and database implementation stayed unchanged in this follow-up.
Nothing is staged, committed, pushed or published.

The normal runner executed:

```powershell
.venv\Scripts\python.exe -m pytest -q --junitxml=tmp/phase17-followup-2026-12-09/corrected-full-suite.xml
.venv\Scripts\python.exe -m pytest --collect-only -q
.venv\Scripts\python.exe -m compileall -q src tests tools/qa
.venv\Scripts\python.exe -m pip check
git diff --check
```

Compilation, dependency consistency and diff checks passed. No separate linter or
type-check command is configured, so none is claimed. Windows is the actual host;
no native Linux/macOS execution is claimed. The blocked model acceptance is a
separate requirement and is not counted as a passing or blocked pytest case.

Retained first failures include nine test-first cases for not-yet-implemented
features, one new test's mistaken assumption that the shared fixture had no
pre-existing candidate finding (corrected to assert unchanged findings), three
capture-association reproductions, the failed model-free normalizer acceptance,
service-unavailable attempts, a temporary-helper import error, and the automatic
review interruption. None is silently converted into a pass. Earlier valid
receipts and all temporary synthetic databases/evidence remain intact.

**Final full-PDF milestone status: PARTIALLY IMPLEMENTED.** The corrected advisory
code passes all current regression tests and its actual model-free acceptance.
New real BGE+chat acceptance remains blocked pending the separately documented
process-local local-only proposal and normal security review. No approval was
inferred from elapsed time. Independent expected-outcome adjudication remains
outstanding, and new executable vulnerability-testing planner/feedback integration
is not implemented. Do not describe this as complete autonomous vulnerability
discovery or full Phase 17 acceptance.
