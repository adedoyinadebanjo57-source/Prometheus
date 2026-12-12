# Phase 18 benchmark audit

9 December 2026. Starting branch main, commit
463017173e41db9d6c7dc1303bb2919dbea37271. The pre-existing modified
pack_remaining.py and four core_update text files are preserved. This phase
changes no assessment policy, validator, skillfile, database schema or model role.

| Existing component | Reuse / limitation |
| --- | --- |
| benchmark.py / AnalysisEngine | Preserve frozen Boolean benchmark and historical results. Reuse configured Ollama transport/model roles; create separate three-way contracts rather than changing historical scoring. |
| Phase 3 / Phase 11 fixtures | Known FIXTURE_POSITIVE/NEGATIVE, explanatory comments and source identifiers leak answers. Preserve them as engineering smoke history, exclude from V2/holdout and RAG. |
| classification_evaluation.py | Human-label/hash discipline is useful; this is PDF taxonomy evaluation, not a vulnerability-quality scorer. |
| knowledge_evaluation.py / translation_evaluation.py | Existing retrieval/citation and quality-evaluation interfaces remain unchanged; do not confuse those metrics with security reasoning. |
| tools/qa/skill_selection_eval.py | Public author-defined exact skill/disposition checks; labels opened after recommendations. Does not run a model or establish independent evaluation. |
| Twelve Phase 17.1 cases | Preserve inputs, context, draft answers and pending adjudication. Independent review 0/12. Not a held-out quality corpus. |
| SkillLoader / review_engagement / investigation_view / planning_context | Reuse actual scoped normalization, bounded selection and operator-only context in temporary synthetic DBs. No new planner/executor. |
| CONTRACTS / compatibility_for / installed preview adapters / PolicyEngine | Reuse canonical non-executing preflight. Availability of a preview is not permission or support for all vulnerability interpretations. |
| OllamaClient.model_session | Keep single-model residency, foreign-model checks, sequential embedding/reasoning and explicit cleanup; pin installed digests and API version. |
| KnowledgeService | Build a separate temporary index from the single hashed neutral reference only. Never index case labels, scored answers or held-out solutions. |
| Phase 17.2 retained acceptance | Actual owned HTTP/evidence and result-reconciliation records are available for read-only replay. No need to execute validators to score predictions. |

The retained full test XML contains 952 passing identities. All 261 recorded
inputs matched at the start; the starting manifest is retained under
tmp/phase18-2026-12-09/starting-tree.json. Historical result artifacts are not
rewritten. No current independent accuracy claim follows from that regression.

## Missing interfaces selected for this phase

Separate public-case/private-label schemas; balanced three-way corpus and grouped
splits; assembled-prompt leakage checks; multi-label/category/evidence/capability/
uncertainty metrics; immutable experiment identities; crash-safe per-case results
and strict resume; escaped standalone reports and sequential real local runs.
Scores are provisional until two independent reviewers adjudicate labels.

## Protocol reconciliation and limitations

The earlier proposal requested at least 60 cases, 20 per outcome, and two
independent reviewers. The new brief permits 36–60 cases. Choose 60, 20/20/20,
with development 30, validation 15 and reserved holdout 15, each outcome balanced
within split. Related source/trace template families remain in a single split.
Both protocols are satisfied at the engineering level; reviewer certification
stays pending and is not fabricated by dataset generation or a passing run.

An author identified and corrected an initial header-capability mismatch before
model evaluation: debug-mode evidence is not something a header observation can
validate. Draft 1 is archived; draft 2 uses a defined nosniff deployment contract.
Labels remain author drafts, not objective independently certified truth.
Static/control traces support hypotheses; they do not prove runtime exploitability.
Automatic lexical checks cannot prove absence of every semantic answer cue.

## Resumed-tree audit

The operator confirmed that separate edits had finished before this resumed
verification. The tree also contains a CLI/database/MCP/report split and changes
to application planning/policy modules plus new target-intelligence, payload and
authorization-diff modules. These are pre-existing operator changes, preserved
rather than attributed to the benchmark. Resumed input hashes are retained in
`tmp/phase18-2026-12-09/resume-tree.json`. Phase 18 does not implement, exercise
live target dispatch through, or certify those expanded capabilities.

The refactored CLI still exposes the existing knowledge-service constructor;
Benchmark V2 registration was restored after that refactor. A regression first
confirmed that the normal CLI callback could prepare an assessment DB backup
during an offline benchmark audit. The callback now skips that behavior only for
the benchmark-v2 group, keeping ordinary command behavior intact.

Drafts 3–5 additionally clarify negative controls, actual trace observations,
concurrent-transaction evidence and acceptable multi-skill alternatives. All
draft revisions preceded model inference and are archived separately. Frozen
draft-5 manifest:
`c099558a25bde40dfb267daf4c45e82e9a156326c198845e6adb3271ede43b98`.

Test-first checks also confirmed that model comparisons accepted different
selected case sets. They now require identical sets or an explicit shared subset.
Conditions and assembled prompts remain matched for model comparisons; context
ablation is explicit and same-model only. RAG failures, runtime drift and cleanup
failures remain visible and never become negative security verdicts.
