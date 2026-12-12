# Phase 17.1 integration completion review

Historical checkpoint retained. See [Phase 17.2](PHASE17_2_INTEGRATION.md) for the
subsequent operator-controlled integration. Its scope does not complete the
original autonomous requirement or pending independent evaluation.


9 December 2026. **PARTIALLY IMPLEMENTED — full requested integration is not delivered.**

This report distinguishes missing implementation from tested advisory code,
permitted model verification and pending human evaluation. It does not redefine
the requested milestone as advisory-only completion.

## 1. Confirmed source gaps

- engagement_planner.planning_context still filters skill-review observations;
  it uses its older finding-type selection rather than the new contextual selector.
- New recommendations contain registry references, not operational readiness,
  validated executable arguments or runtime/policy/budget-compatible action choices.
- Existing validator outcomes are not linked automatically into new advisory
  question/hypothesis state and then into executable replanning.
- The existing model review schema is review/insufficient_evidence, distinct from
  canonical PlannerProposal. No new autonomous vulnerability-testing integration
  has been implemented in this change. This is missing scope, not a fundamental
  architecture defect or a prohibition in the project's frozen permissions.

## 2. Changes and preservation

No production application code or existing test code was modified. The existing QA harness
now derives a bounded review deadline for sequential RAG calls and records timeout
stages/configuration failures; six new QA regressions were added in tests/test_skill_review_qa.py.
The changed executable file is tools/qa/skill_review_e2e.py; no production source
module changed. Prepared
`evaluation/phase17_1_focused_review/` with 12 opaque cases, separate proposed
answers, capability-limit/uncertainty expectations, scoring and pending human form.
Reconciled IMPLEMENTATION_PLAN.md, FEATURE_STATUS.md, the Phase 17 report, ROADMAP.md,
README.md, ARCHITECTURE.md and CONTRIBUTING.md into one current checklist.
Exact prior bytes are retained in [the history index](archive/history/phase17-checkpoints-before-17_1-2026-12-09/INDEX.md)
with hashes. Older test/model receipts, failures and assessment data remain intact.
Temporary one-off model launchers reuse tools/qa/skill_review_e2e.py; no second
assessment framework, database, registry, policy engine or agent was created.

## 3. Planner, capability matching and feedback

| Requested integration | Actual status |
| --- | --- |
| New evidence-grounded skill hypotheses in executable planner | NOT IMPLEMENTED |
| Operational matching using runtime dependencies/arguments/policy/budgets | NOT IMPLEMENTED for the new advisory hypotheses |
| Existing policy checks and execution contracts | PRESERVED; no permission changes |
| Automatic real-result hypothesis updates and replanning | NOT IMPLEMENTED for the new advisory hypotheses |
| Advisory annotation influence, question history, scoped evidence | IMPLEMENTED / TESTED |
| Unsupported/manual-only categories | Analysis-only boundary preserved |
| Full Phase 17.1 validator/replanning demonstration | NOT EXECUTED / NOT ESTABLISHED |

The 48-file audit, ten improved skills, 45 manual flags, metadata/cache work,
evidence normalization and existing human-verification ledger are preserved.

## 4. Real Ollama and owned advisory acceptance

DEMONSTRATED: real populated-index BGE retrieval plus Qwen advisory review; owned local-only service configuration and cleanup confirmed.

The first newly permitted application exercise passed on the API at the default
port, including actual populated-index BGE retrieval, configured qwen3.5:4b review,
citation/source-hash agreement, saved history/restart and stopped-save rejection.
However, its spawned child logged address-in-use and exited. Its initial launcher
booleans described requested environment, not the actual serving process, and
must not be treated as proof of local-only mode. The correction receipt is retained
in tmp/phase17_1-2026-12-09/launcher-attribution-correction.json. Normal sandbox
process/TCP inventory did not identify the existing owner; the optional host
read-only connector reported the device offline. No other service was stopped.

The first owned isolated diagnostic confirmed local-only mode and populated-index
BGE operation, but the fixed 220-second wrapper killed Qwen chat before its own
180-second request window expired. This is a QA deadline defect, not a security-
review rejection or a negative target result. The failed attempt remains retained.
The wrapper now permits two configured API windows plus 60 seconds for cleanup,
with a hard 600-second ceiling (420 seconds for the unchanged 180-second default).
Production request timeouts/model/context/assessment limits are unchanged. Timeout
stages and configuration errors are recorded rather than left incomplete.
The positive model-run recipe hash is retained; the later QA configuration-error
cleanup change does not change the application/positive acceptance path.

A subsequent normal-runner diagnostic uses a task-owned service on a separate
loopback port and temporary application config, with OLLAMA_NO_CLOUD=1 and
OLLAMA_NOPRUNE=1 only for that child. It verifies child liveness, startup mode,
configured installed models, actual populated-index acceptance and empty final
model residency. It does not change persistent environment, server.json, firewall,
proxy, telemetry, sandbox, assessment policy or model assignments. No pull/install
operation is issued. Application local-only mode is not a firewall/packet-capture
proof or a guarantee about unrelated host processes.

The original rejected startup logged Ollama 0.40.21 cloud tag/recommendation GET
failures in model_show_cache.go/model_recommendations.go. This identifies that
startup activity, not a completed repository export. The earlier Application
Insights event remains a separate historical unknown. The new local-only request
uses the same normal reviewed runner; no review controls were disabled or routed
around. All rejected/failed attempts remain preserved.

Measured owned cold run: 309.952 s total; retrieval 63724 ms; chat 170363 ms; 984 prompt / 323 completion tokens; 2728 context bytes. The populated index has one licensed project-authored reference. This is functional citation/retrieval evidence, not independently measured RAG quality or a performance improvement. It is not directly comparable to the earlier warm/default-service run.

See [the actual model receipt](evaluation/phase17_1-real-advisory-rag-2026-12-09.json).
It records two target HTTP responses, one saved advisory model review, one runtime
embedding-to-chat switch, confirmed unloading, zero validator operations, zero
planning cycles and zero verified findings. The owned child was intentionally
terminated only after the successful checks; its Windows termination exit code
is not the default-port bind failure described above.

## 5. Focused evaluation and review status

[Review packet](../evaluation/phase17_1_focused_review/README.md): 12 cases with
opaque IDs, model-visible input/context separated from expected skill/category,
capability limitation and uncertainty judgments. Hash-bound pending review form
has no reviewer approvals. Independent human adjudication: **0/12 pending**.
The existing evaluator matched 12/12 authored selection/disposition expectations;
it does not score all proposed rubric dimensions or establish independent model
quality. Historical eight-case results and Benchmark V2 are unmodified.

## 6. Regression and compatibility

CURRENT FULL REGRESSION: 900 passed in 321.12s (0:05:21); 900 collected and distinct executed, zero failures/errors/skips/blocked or unexecuted pytest cases; 241 inputs stable.

The final receipt records current collection, distinct results, unchanged
input hashes and quality checks. Focused advisory and QA checks overlap the full suite
and are not added to it. The 12 draft evaluation cases and genuine model runs are
separate from pytest totals. Windows/Python 3.14 is the actual host; no native
Linux/macOS execution is claimed. No linter/type-checker is configured.

## 7. Remaining work and status

Full integration is **PARTIALLY IMPLEMENTED**: new planner/capability/real-result
feedback code and complete supported execution acceptance remain absent.
Independent evaluation is pending. Advisory RAG verification, even when genuine,
does not satisfy the missing execution loop. No comprehensive or autonomous
vulnerability-discovery claim is made. This pass adds no vulnerability category,
validator, dependency, model role, permission, unrestricted shell execution or
cloud AI dependency. Nothing is committed, pushed or published.

Current machine receipt: [phase17_1-verification-2026-12-09.json](evaluation/phase17_1-verification-2026-12-09.json).
Historical source/docs/test artifacts remain under the earlier evaluation and tmp
paths; the current temporary artifacts are tmp/phase17_1-2026-12-09/.
