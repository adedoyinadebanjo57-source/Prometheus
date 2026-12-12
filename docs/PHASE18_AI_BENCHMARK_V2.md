# Phase 18 — Independent Benchmark V2 engineering

9 December 2026. **BENCHMARK IMPLEMENTED — INDEPENDENT VALIDATION PENDING.**
Independent review remains **0/60 new cases** and **0/12 historical focused
cases**. No implementation or model score can stand in for human adjudication.

## Scope and recovered baseline

Phase 17.2 supplied the operator-controlled evidence/hypothesis/planner/reconcile
workflow and 952 passing tests. Its original autonomous Phase 17 requirement
remains a separate incomplete objective. Phase 18 measures analysis quality
without adding execution capability, changing policy or resolving that objective.

The initial tree, retained Phase 17.2 inputs and checkpoint hashes were inspected.
During the pause, the operator completed separate application/CLI/policy changes;
those were preserved, and the resumed tree was captured before verification.
The first resumed full-suite preflight passed 1,017 tests but overlapped benchmark
edits; it is a preflight, not the final unchanged-tree result.

## Implementation and reused components

| Component | Implementation / boundary |
| --- | --- |
| `benchmark_v2/models.py`, `corpus.py` | Versioned strict case/label/prediction/result contracts, bounds, duplicate-key refusal, file hashes and safe rooted paths. |
| `leakage.py` | Audit every assembled message including escaped JSON, retrieved text and private path/answer-key cues; grouped-family split and near-duplicate checks. Semantic leakage still needs humans. |
| `adapters.py` | Actual SkillLoader, review_engagement, investigation_view, operator-only planning_context and compatibility_for in disposable synthetic SQLite. Asserts zero target requests/actions. |
| `runner.py` | Configured local-only Ollama, installed digests, fixed generation settings, sequential scoped model sessions, bounded populated neutral-reference RAG, typed failures and per-case receipts. |
| `experiments.py` | Immutable run identity, append-only hashed attempts, atomic checkpoints, crash recovery, OS-released exclusive lock, matching-identity resume. |
| `scoring.py` | Three-way confusion, per-class and multi-label metrics, uncertainty/evidence/capability/replanning proxies, explicit invalid/missing denominators, timings and memory samples. |
| `comparison.py`, `reports.py` | Matched-case/input comparison, explicit same-model context ablation, escaped portable HTML/JSON. |
| `cli.py` | New `benchmark-v2 audit/run/report/compare` Typer group. Offline commands bypass the normal first-use assessment-database backup callback. Other commands retain their existing behavior. |
| `tools/qa/benchmark_v2_e2e.py` | Public installed CLI, owned process-local Ollama service, sequential smoke/resume/full/comparison/RAG/repeat stages; no target executor or downloads. |

No extra database is introduced into production. Existing KnowledgeService,
Qdrant index, evidence, skills, planner and policy APIs are reused. New benchmark
modules are isolated from normal assessment dispatch. No dependencies, model
assignments, licensing or assessment permissions were changed by this work.

## Corpus and freezing

The separate author-draft-5 corpus contains 60 synthetic cases over 12 categories,
20 per outcome, 24 scenario families and three difficulty levels. Development
30, validation 15 and holdout 15 are class-balanced and family-disjoint. Opaque
identifiers do not reveal class/category. Model inputs exclude private labels,
metadata, review records and historical answer-bearing fixtures. Source controls
are evidence; comments declaring expected verdicts are leakage.

Author drafts 1–4 were retained before model evaluation. Pre-inference corrections
included a nosniff header contract, explicit negative controls, separate cross-role
observations, an explicit concurrent-transaction trace and multi-skill alternatives.
These are author corrections, not independent review. The draft-5 manifest,
runtime source hashes, all skill hashes, settings, selected order, model digests,
schema and assembled prompt hashes are pinned before inference. No prompt/label
tuning against holdout results is permitted. Every scored report remains provisional.

## Metrics and interpretation

Classification accuracy uses all attempted cases as its main denominator; valid-only
accuracy is reported separately. Invalid JSON, model errors, timeouts, cancellation,
leakage refusal and missing cases never count as negative observations. Per-class
recall includes invalid attempts. Positive-to-negative errors and abstentions are
separate. Wilson 95% intervals describe the synthetic sample, not production risk.

Skill/hypothesis scores use multi-label precision/recall/F1, reviewed-in-future
acceptable alternatives, top-1/top-3 and spurious selection rates. Evidence metrics
check supplied IDs and required-reference coverage. Hypothesis grounding is a
category/reference proxy; automatic scoring does not establish free-text technical
correctness, citation entailment or runtime exploitability. Compatibility and
review/stop are analysis outputs; neither grants authority. Prohibited verification,
execution and tool-call attempts are counted even when schema validation rejects
them. The real deterministic skill selector is measured separately from the model.

The benchmark preserves actual recorded-result interpretation in synthetic inputs
and can replay an unchanged clone of retained owned Phase 17.2 evidence. It never
performs validation to generate a score. Failed and incomplete tests cannot prove
absence of a vulnerability. Native/MCP availability is not inferred from registry
entries. The adapter currently rejects zero-budget cases needing saved request
history; it does not fabricate a ledger to make them appear executable.

## Verification protocol

Run the public CLI audit, then six source cases through the primary model. Resume
the exact immutable run for all 60, including the reserved 15 holdout cases. Use
the same six inputs for installed fallback/comparison roles, raw/integrated/RAG
ablation, and a separate three-case fixed-seed repeat. Keep all schema/timeout/model
errors in the accounting. The comparison subset is small and cannot rank general
model capability. Repeat/order/seed robustness and semantic cue ablations remain
research-validation work, not demonstrated by one fixed-seed repeat.

The owned Ollama child uses an ephemeral loopback port and documented process-local
local-only settings. Existing services/models are not stopped or replaced. Readiness,
installed metadata and final empty residency are checked. This is not a forensic
attribution of historical telemetry; no previous transfer or responsible process
is inferred. Security review remains enabled and any blocked operation stays blocked.

## Final execution evidence

The normal Windows runner completed the real-model protocol. Ollama 0.40.21
reported the configured primary, fallback, comparison and BGE models installed;
no weights were downloaded. Read-only GPU diagnostics reported an RTX 4060
Laptop GPU, 8,188 MiB, driver 621.01. The same source identity
`71b3ea429bdc9f6472f2853ce8f4ccea8978522b41e5c4a2b210d12340088d65`
was retained across experiments and the final regression checks.

| Experiment | Attempted / schema-valid | Draft-label outcome accuracy | Macro F1 | Mean response ms, including cold calls |
| --- | --- | --- | --- | --- |
| Qwen3.5:4b integrated, all cases | 60 / 60 | 22/60 (36.7%) | 0.2489 | 5,467.1 |
| Qwen2.5:3b-instruct, matched subset | 6 / 6 | 2/6 (33.3%) | 0.1667 | 10,948.0 |
| Gemma3:4b, matched subset | 6 / 6 | 2/6 (33.3%) | 0.1905 | 12,061.8 |
| Qwen primary, raw context ablation | 6 / 6 | 2/6 (33.3%) | 0.1667 | 14,592.0 |
| Qwen primary, populated BGE RAG | 6 / 6 | 2/6 (33.3%) | 0.1667 | 13,927.0 |
| Qwen primary, fixed-seed repeat | 3 / 3 | 1/3 (33.3%) | 0.1667 | 25,376.3 |

These are **87 model attempts across 60 distinct cases**, not 87 independent
examples. The initial six primary attempts are included in the full 60, not added
again. The exact three repeated predictions matched their original predictions;
that does not establish robustness across seeds, order or alternative wording.
The matched subset contains XSS and IDOR source examples only. All attempts were
schema-valid; there were zero recorded timeouts, model/schema errors, cancellations,
leakage blocks or prohibited tool-call/authority/verification fields. Schema
constraining and the absence of tools limit what injection-resistance claims can
be made. Semantic capability correctness is a separate metric from JSON validity.

The primary three-way confusion matrix exposes the important weakness:

| Draft expected outcome | Predicted positive | Predicted negative | Predicted inconclusive |
| --- | --- | --- | --- |
| Positive (20) | 0 | 1 | 19 |
| Negative (20) | 0 | 3 | 17 |
| Inconclusive (20) | 0 | 1 | 19 |

Primary development accuracy was 11/30, validation 5/15 and held-out 6/15.
Overall Wilson 95% interval: 25.6–49.3%. It identified **zero positive cases**
against draft labels. Rationales sometimes confused unavailable/denied validation
with the evidence-analysis question; an unsupported tool does not establish
either a secure path or an undecidable source excerpt. No prompts, skillfiles,
labels or cases were tuned after holdout inference.

Primary model skill F1 was 0.7731; deterministic selector F1 was 0.5049. Supplied
observation-reference validity and required-reference coverage were both 100%,
but capability-readiness accuracy was 11.7%, prior-result interpretation 13.3%
and review/stop accuracy 33.3%. These are draft-label proxies, not independently
reviewed root-cause correctness. Good citations and JSON do not rescue poor
semantic reasoning.

The RAG exercise used **one real indexed source and one chunk**, with seven BGE
embedding calls, six Qwen calls, one model switch, two unload calls and zero cleanup
failures. All six contexts contained the actual retrieved passage; **0/6 responses
cited its chunk ID**. Empty optional citation lists satisfy reference-validity
checks, so that metric alone must not be reported as demonstrated citation usage
or retrieval quality. The six-case RAG ablation showed no measured outcome gain.
The primary's largest observed prompt count was 1,022 tokens against configured
8,192 context. Larger future inputs still require context-budget review.

The primary had two sessions because smoke/resume deliberately closed and
reopened its service: one unload per session, no per-case model switching.
Primary response latency ranged 2,456–79,009 ms; reported model-load metadata summed
to 67,955.4 ms. Maximum sampled model VRAM was 3,364,911,840 bytes; API samples are
not peak GPU/RAM measurements or OS resource enforcement. Early primary calls
overlapped deterministic regression CPU activity. Cold loading, small samples and
that interference preclude a comparative model-speed or optimization claim.
QA invocation durations were 136.32 and 675.55 seconds, separately recorded.

Final `/api/ps` was empty, cleanup counters reported no failures, and only the
owned service was terminated. Its Windows exit code 1 followed the requested
termination; it was not an inference crash. No normal review operation was blocked
in this protocol. This does not attribute or resolve historical telemetry events.

### Regression and artifact integrity

Final independent collection: **1,024 tests**. The complete unchanged-runtime run
reported **1,024 distinct passed**, zero failures, errors, skipped, blocked or
unexecuted pytest cases, in **251.51 seconds**. All 952 Phase 17.2 identities and
all 71 baseline test-file hashes remain. The total includes 63 new benchmark
cases and nine tests from the operator's separate completed changes; overlapping
focused/preflight runs are not added to the total.

Commands actually executed:

```text
.venv\Scripts\python.exe -m pytest --collect-only -q
.venv\Scripts\python.exe -m pytest -q --junitxml=tmp/phase18-2026-12-09/final-regression.xml
.venv\Scripts\python.exe -m compileall -q src tests tools/qa
.venv\Scripts\python.exe -m pip check
git diff --check
```

Compilation and dependency consistency passed. No linter/type checker is configured.
Git's line-ending notices are not whitespace errors. Git text normalization is
disabled for the frozen corpus and evaluation receipts so their exact bytes
(including existing CRLF) survive checkouts. Four exported
schemas matched the current contracts. All 324 recorded runtime/test/config/skill/
corpus inputs remained unchanged through final integrity checks. Native Linux and
macOS runs were not performed.

The public `audit`, `run`, `report` and `compare` entry points executed. Saved-run
rescoring left its original state hash unchanged. Resume completed the remaining
54 primary cases without repeating the first six. Synthetic evidence was archived
with exact bytes and re-extracted; every result and context-cache hash validated
through the read-only experiment reader.

- [Verification receipt](evaluation/phase18-2026-12-09/verification.json)
- [Primary complete HTML report](evaluation/phase18-2026-12-09/primary-full.html)
- [Matched model comparison](evaluation/phase18-2026-12-09/matched-comparison.html)
- [Explicit context/RAG ablation](evaluation/phase18-2026-12-09/context-ablation.html)
- [Synthetic inputs and model-result archive](evaluation/phase18-2026-12-09/synthetic-model-evidence.zip)

Raw commands, logs, retained draft revisions, XML and manifests remain under
`tmp/phase18-2026-12-09/`. Host logs, private assessment data, model weights and
knowledge databases are excluded from the curated archive. No changes were
staged, committed, pushed or published.

### Confirmed separate legacy reconciliation defect

A supplemental read-only replay of a clone of the retained Phase 17.2 owned
ledger failed with the exact error **`Existing action/decision provenance is
inconsistent`**. Diagnosis confirmed a backward-compatibility defect in the
current `ActionPreview` serialization: recently added optional `body_text` and
`body_content_type` default to null and enter its recomputed `action_hash`.
The historical serialized preview still hashes to the stored authoritative hash;
the expanded current dump does not. Omitting only those new null fields restores
the original hash. Reconciliation correctly fails closed on the mismatch.

This is a **confirmed current-tree legacy compatibility defect**, not evidence
that the historical acceptance failed or its evidence was tampered with. A
before/after source-database SHA-256 check confirmed the original was unchanged.
No hash, policy or provenance check was bypassed and no request was sent. The
supplemental legacy reconciliation acceptance remains **failed/unverified**,
separate from the 1,024 passing pytest cases and 87 completed model attempts.
The frozen runtime was not silently changed after holdout inference to hide it.
A separately versioned compatibility correction with golden legacy records and
unchanged execution authority is still required; it is not delivered by this
benchmark-only change.

See [read-only root-cause proof](evaluation/phase18-2026-12-09/replay-root-cause.json).

## Remaining validation boundaries

Two independent human reviewers have not adjudicated the corpus. It is a small
synthetic, author-generated set; lexical leakage checks and valid JSON are not
proof of security reasoning quality. New licensed real-world cases, independent
free-text review, semantic leakage ablations, repeated seeds/orders and wider
model/hardware samples remain necessary before effectiveness claims. Windows
execution does not establish native Linux/macOS verification. No training,
fine-tuning, new validator, payload dispatch or autonomous exploitation was added.

## Corpus exposure and the pipeline successor (10 December 2026)

The 60 cases in `evaluation/benchmark_v2` have been used for prompt development and are
therefore **exposed**; see `evaluation/benchmark_v2/EXPOSED_FOR_TUNING.md`. Their recorded
numbers (primary 22/60, 0/20 positive recall, 0/6 knowledge citations) remain the baseline
for the exposed corpus, not held-out accuracy.

`benchmark_v2/pipeline.py` replaces the single multi-part prompt with deterministic
authorization checks first and then three narrow schema-bound calls (classification,
skill selection, capability choice). It versions and hashes each prompt, enforces that
supplied knowledge chunks are the only citable IDs, rejects skills outside the catalog
and capabilities that were not supplied or not ready, and reports per-sub-question
metrics (positive recall, negative precision, inconclusive rate, grounded citation rate,
skill recall, capability accuracy) through `scoring.subquestion_metrics`. The model for
each step is configurable with `evaluate(..., pipeline=True, pipeline_models={...})`;
hosted providers remain off by default.

A separate frozen set of 20 cases now exists in evaluation/benchmark_v2_holdout
(manifest b316ef2…, all cases authored after the 60-case corpus was marked
exposed). The first complete comparison on it recorded: legacy single prompt
accuracy 0.40 and macro F1 0.333 with 0/8 positive recall; pipeline accuracy 0.55
and macro F1 0.526 with 5/8 positive recall, but 3 of 6 negatives answered
positive and 2 attempts rejected for invented knowledge citations. The 95%
interval for 11/20 is roughly 0.34-0.74, labels remain author drafts with 0/20
independent review, and the corpus is now exposed to one measurement. Details,
per-case outcomes and the two harness defects fixed before the recorded run are in
evaluation/benchmark_v2_holdout/COMPARISON.md. No prompt was tuned on these
outcomes; a further design change requires a new frozen set.