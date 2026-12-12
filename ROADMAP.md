# Development roadmap

## Current forward-phase sequence — post-Phase 18 alignment, 9 December 2026

This **forward plan** follows the normative PRD v2.0 Appendix K, current source,
and [source/documentation review](docs/POST_PHASE18_ALIGNMENT_REVIEW_2026-12-09.md).
It supersedes earlier proposed post-18 numbering without renumbering historical phases.
The detailed phase gates below are plans, not authorization or claims of implementation.

| Phase | Priority and objective | Exit gate |
| --- | --- | --- |
| **Cross-cutting A: Kali/Debian realignment** | **P0** Make Kali/Debian the normative platform in PRD, AGENTS, README, install guides, CI and defaults; demote Windows/macOS to secondary compatibility. | Every normative document agrees; no core code requires a Windows-only default; native Kali/Debian acceptance recorded. |
| **Cross-cutting B: Policy as enabler** | **P0** Audit every fail-closed state against a contract/fixture/owner; ensure policy-permitted routine actions execute without extra approval; record remaining boundaries only where authorization, safety or an explicit operator choice requires them. | Friction register closed or owned; no "policy blocks it" excuse for an unimplemented claimed capability; safety boundaries unchanged. |
| **19: Integrity and benchmark review** | **P0** Fix confirmed legacy `ActionPreview` null-body hash incompatibility without weakening provenance/approval; conduct independent review of 60 new and 12 earlier benchmark cases. | Golden legacy reconciliation, preserved stored hashes, complete relevant regressions; independent-review status honestly recorded (currently 0/60 and 0/12). |
| **20: Distilled target intelligence** | **P1** Extend existing `target_intelligence.py` and bounded dossier context with evidence-linked authentication roles, multi-step flows, JS and authenticated Caido/browser observations. | Owned-fixture source attribution, privacy and scope checks, demonstrated cross-artifact correlation. |
| **21: Tier 2 and AuthZ differential acceptance** | **P1** Harden existing `payload_synthesis.py` / `authz_diff.py` and CLI routes; do not replace their implemented code. | Real owned-localhost acceptance with exact operator approval for Tier 2, scoped multi-identity fixtures and negative/blocked/inconclusive evidence. |
| **22: Native recon and selected MCP coverage** | **P1** Finish the four still-unverified live Phase 16 mappings; extend Caido/HexStrike only tool by reviewed tool. | Actual safe bounded tool executions and output/evidence contracts, not merely discovery/parser tests. |
| **23: Benchmark-informed reasoning quality** | **P1** Address the 0/20 positive recall, low capability-readiness accuracy and uncited RAG evidence after human adjudication; optionally benchmark small/quantized alternative model roles. | New independent held-out cases, measured improvement without answer leakage, sequential 8 GB VRAM residency. |
| **24: Platform/release gates** | **P2** Native Kali/Debian/Linux checks first, then secondary Windows/macOS compatibility, licensing/secret/history review and reproducible GitHub release preparation. | Recorded native Kali/Debian install, suite and bundle acceptance; per-OS compatibility notes; verified notices/bundle boundaries; credible alpha capability descriptions. |

**Unclosed earlier requirement:** the original fully autonomous Phase 17 skill-hypothesis → canonical planner → existing permitted validator → evidence → replanning loop remains separately incomplete. Phase 17.2 established the operator-controlled path; a later owned-fixture vertical slice must prove any proposed autonomous extension under frozen policy. This is not satisfied by Tier 2 custom-payload code, which always requires exact operator confirmation. Maintain it as a distinct acceptance track rather than silently declaring Phase 17 fully complete.

Independent benchmark adjudication can proceed in parallel with explicitly selected
engineering tasks; the PRD does not require halting implementation until review ends.
Phase 18 engineering completed with **1,024/1,024 Windows tests**, but benchmark labels
are still author drafts and the retained-ledger compatibility replay failed. The
Qwen3.5 4B model matched 22/60 provisional outcomes and predicted **none of 20 positives**.
A valid schema or citation ID does not establish a technically correct analysis.

Current source already contains partial Appendix K implementation:
`recon dossier`, `action synthesize`, and `recon authz-diff`. Their availability
must not be confused with fully verified real-world effectiveness; the custom
payload switch defaults false and Tier 2 needs explicit per-proposal approval.
The Phase 16 report remains **PARTIALLY IMPLEMENTED** (genuine native HTTPx only).
These source updates supersede historical statements below that **all** v2.0
features are merely planned.

## Phase 18 evaluation follow-up — 9 December 2026

The separate Benchmark V2 engineering path, 60-case author-draft corpus and
non-executing local-model runner are implemented; see
[current verification](docs/PHASE18_AI_BENCHMARK_V2.md). The next evaluation gate
is **two independent human reviews per case, adjudication and semantic leakage
review**, currently 0/60 completed. The historical focused package remains 0/12.
Model scores must remain provisional. After adjudication, version any corrected
corpus, disclose prior holdout exposure, expand matched model samples and test
seed/order and cue-ablation robustness before effectiveness or model-ranking
claims. No new tool execution, permission expansion, training or next milestone
is authorized by these follow-up items. Dated earlier roadmap items remain
historical context and are not overwritten by the benchmark.

Current-tree finding from the supplemental Phase 18 replay: added optional null
body fields change the hash of historical ActionPreview records and prevent
saved operator-result reconciliation. Preserve old authoritative hashes and
evidence; design a separately versioned, golden-record-tested compatibility fix
without weakening approval or provenance checks. No automatic execution or
retroactive re-approval should result. This known defect is outside the frozen
benchmark correction and is recorded in its root-cause receipt.

This roadmap lists **remaining work**, not a completion percentage. Existing phase gates and dated evidence are in [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md); actual component status is in [docs/FEATURE_STATUS.md](docs/FEATURE_STATUS.md). Tasks marked **confirmed blocker** have a recorded failed or missing acceptance gate. **Proposed improvement** means value is plausible but not yet a demonstrated defect. None authorizes target execution by itself.

| Task and type | Description, motivation and current limit | Dependency; difficulty; suggested contributor | Acceptance criteria; source and tests |
|---|---|---|---|
| **1. Owned-app end-to-end assessment** — confirmed acceptance gap | Exercise setup → recon → candidate → bounded validation → evidence → readable report on an isolated app. Existing component/fixture checks do not prove the full sequence. | Owned lab, deterministic fixture and written local policy; advanced Python/security. | Save real request/response and policy records, reproduce one known weakness, report negative/unsupported categories. `autonomous.py`, `workflow.py`, `crawler.py`, `reports.py`; `tests/test_workflow.py`, `test_crawler.py`. |
| **2. Structured model reliability** — confirmed quality issue | Primary passed a three-case smoke; fallback/comparison often produced invalid or wrong structured outputs. Larger, independent cases and bounded error reporting are needed. | Licensed held-out corpus and local Ollama; AI engineer, intermediate. | Report per-model schema validity, citation accuracy, false positives, latency and failure states without treating timeouts as negatives. `analysis.py`, `ollama.py`; `tests/test_analysis.py`, `test_ollama.py`. |
| **3. Additional native validators** — confirmed coverage gap | Existing native contracts cover header observation, inert-marker XSS and bounded SQL syntax comparison; broader categories remain unsupported. Skill catalog breadth exceeds executable verification. | Deterministic policy/target mapping and owned test apps; advanced security/Python. | Add one non-destructive category with negative, blocked and positive fixture evidence and provenance. `autonomous.py`, `validators.py`, `policy.py`; `tests/test_execution_policy.py`, `test_workflow.py`. |
| **4. Caido tool-by-tool coverage** — confirmed capability gap | Local Replay subset is verified; other discovered Caido operations lack accepted mappings or active profile evidence. | Reviewed adapter, running local Caido/OAuth, isolated fixture; advanced MCP. | Per tool: pinned schema, side-effect map, allowed/denied policy tests and actual owned-localhost call. `config/mcp.yaml`, `mcp_gateway.py`, `caido_replay_cli.py`; `tests/test_mcp_gateway.py`, `test_caido_live_cli.py`. |
| **5. HexStrike tool-by-tool coverage** — confirmed capability gap | Eight monitoring tools have loopback evidence; 142 advertised schemas are not certified. Upstream binaries/backends vary by OS. | Pinned source, dependency/license review and isolated backend; advanced security/MCP. | Per tool: bounded args, installed executable, target mapping, rollback/stop plan if needed, audited owned-fixture call. `config/mcp.yaml`, `mcp_gateway.py`, `tools/qa/phase10_hexstrike_monitor.py`; `tests/test_mcp_gateway.py`. |
| **6. Kali/Debian platform gate and process cleanup** — confirmed verification gap | Kali/Debian is the declared primary target, but recorded evidence is Ubuntu WSL and Windows; macOS and other declared Python cells did not run. Descendant cleanup needs host evidence. | Kali/Debian host or CI runner; intermediate platform developer. | First record clean install, CLI, offline suite, native bundle startup and process cancellation on Kali and Debian; then secondary Windows/macOS compatibility. `platform_runtime.py`, `process_management.py`, `.github/workflows/*`; `tests/test_platform_runtime.py`. |
| **7. RAG citation/extraction quality** — proposed improvement with limited fixture coverage | Extraction, chunking and embeddings work, but broader multilingual citation and concurrent index behavior are unmeasured. | Licensed synthetic/redistributable corpus; intermediate AI/data developer. | Independent relevance and exact-citation metrics; no source/license loss or index corruption. `knowledge.py`, `knowledge_extraction.py`, `vector_store.py`; `tests/test_rag.py`, `test_knowledge_evaluation.py`. |
| **8. Translation quality repair** — confirmed blocker for training eligibility | Held-out Google Cloud translation evaluation failed. Translated text may be advisory but must not enter training yet. | Qualified human adjudication, service access, cost/transfer review; advanced multilingual evaluator. | Pass frozen quality gate and human-check exact source/translation pairs with source retained. `translation.py`, `translation_evaluation.py`; `tests/test_translation_evaluation.py`. |
| **9. Training corpus and isolated candidate pilot** — confirmed missing implementation | There is no train command, approved corpus, Unsloth environment or candidate weight. Need rights/privacy and unchanged baseline before any run. | Operator authorization for actual checkpoint and compute; advanced ML. | Versioned dataset manifest, held-out separation, isolated script and before/after evidence; no baseline overwrite. `evaluation/training/`, `docs/model-training-path.md`; `tests/test_phase12_corpus.py`. |
| **10. Report and CLI clarity** — proposed improvement | `results` avoids IDs, while advanced workflows still expose many IDs and required fields. Reports need user review and meaningful unsupported/negative sections. | Synthetic run/report fixtures; beginner–intermediate UX/Python. | A first-time operator can distinguish observation, candidate, test result and unsupported category without a database query. `cli.py`, `run_overview.py`, `reports.py`; `tests/test_run_overview.py`, `test_reports.py`. |
| **11. Release provenance and redistribution** — confirmed release gate | AGPL-3.0-only is the current project license; third-party binary/model/data redistribution and historical content still need owner review. | Maintainer and license expertise; intermediate documentation/release. | Complete notices, inspect bundles/history, remove or exclude unlicensed payloads through an approved release process, rerun audit. `LICENSE`, `.gitignore`, `tools/build_bundle.py`; `docs/PUBLIC_RELEASE_AUDIT.md`. |

For smaller first contributions, see [docs/CONTRIBUTOR_TASKS.md](docs/CONTRIBUTOR_TASKS.md). Track 10B and Phases 12–13 remain the authoritative larger work streams in the implementation plan. Future GUI or external report submission should be separately designed; they are not implied by existing CLI commands.


## Engagement/AI planning acceptance gate — 5 December 2026

Persistent normalized state, schema-bound local model proposals, canonical
choice validation, existing workflow/Gateway dispatch, feedback and conservative
restart handling are implemented. The mandatory real console + Ollama + owned
HTTP demonstration was blocked before a completed proposal/validation; it remains
an acceptance gap. Focused contract tests do not establish full autonomous
vulnerability discovery or reliable model selection.

Finish [the integration acceptance](docs/ENGAGEMENT_STATE_AND_AI_PLANNER.md)
after the normal review requirement is resolved. Then prioritize tool-specific
result parsers, explicit mappings for additional reviewed MCP/Caido operations,
large-inventory paging and independently blinded model evaluation. Keep the
historical benchmark/results, current model roles and assessment permissions.
The original stabilization full-suite gate remains independently unresolved.


## Phase 15 P0 runtime acceptance — verified 8 December 2026

**COMPLETE — VERIFIED** for the updated Windows runtime scope. The complete final
651-test suite passed in 275.38 s, with zero failures/skips/unexecuted/blocked
cases. All runtime fingerprints match the existing successful eight-scenario
real-model and owned-console/evidence/replan/restart acceptance. The earlier
interrupted 651-test attempt and 650-test checkpoint were retained separately.

The normal Windows runner is operational; no telemetry, firewall, sandbox
protection or assessment permission was changed during this final regression
resume. [Phase 15 evidence](docs/PHASE15_RUNTIME_ACCEPTANCE.md) and the
[final manifest](docs/evaluation/phase15-final-regression-2026-12-08.json)
record the exit gate. Native Linux/macOS, live RAG quality, larger inventories
and wider vulnerability/MCP effectiveness remain future verification boundaries.
No new capability milestone starts automatically.

## Phase 16 selected native reconnaissance — partial 8 December 2026

**PARTIALLY IMPLEMENTED.** Discovery, parser contracts, bounded process capture,
offline evidence/inventory import and planner readiness reporting exist. Five
upstream tools are unresolved in reviewed locations. No native operation or
native+AI end-to-end acceptance has completed. Do not report parser registration
as autonomous reconnaissance capability.

The remaining work belongs to Phase 16: reviewed installed-version contracts,
exact policy mapping without modifying prior frozen profiles, enforceable
external DNS/HTTP/provider scope and budgets, inherited-config isolation,
process-tree termination and genuine owned native+Ollama acceptance. The
[phase report](docs/PHASE16_NATIVE_TOOL_INTEGRATION.md) and
[developer guide](docs/NATIVE_TOOL_DEVELOPER_GUIDE.md) define removal tests.
No scanner is installed automatically; no existing permission is broadened.

Phase 16 regression checkpoint: final current combined tree passed 769 tests
in 300.55 s, with zero failures/errors/skips. The 193 recorded inputs remained
stable and a fresh collection matched every result. Other verification-subsystem
edits were preserved. This closes the regression check, not native acceptance.


## Historical Phase 16 container checkpoint (8 December 2026)

**PARTIALLY IMPLEMENTED.** The optional immutable, network-disabled HTTPx host,
scoped HTTP broker, exact frozen native allowlist, canonical dispatch and
journal/evidence/replanning integration are implemented. Empty new permissions
preserve historical scope/policy hashes and grant no new authority to existing
runs. Direct-host target execution and the other four live adapters remain
unavailable. Core still requires neither Docker nor WSL.

The normal runner cannot access Docker's named pipe; the normal escalation
request was rejected because this task disables sandbox approval. No ACL,
firewall, telemetry or sandbox settings were changed, and no alternative
executor was used. After explicit approval, all five pinned tools were provisioned separately and passed Windows version/help checks; no image was pulled. Real native/Ollama acceptance remains blocked by normally authorized Docker access, and the Python base image is still pending. The existing owned-console harness now supports an explicit
native test-host manifest; image preparation never pulls or installs inputs
automatically. Current evidence is in [PHASE16_NATIVE_TOOL_INTEGRATION.md](docs/PHASE16_NATIVE_TOOL_INTEGRATION.md).

Final completion-attempt regression: **791 collected/executed/passed**, zero
failures/errors/skips/blocked/unexecuted pytest cases, 297.31 s. Fresh collection
matched all XML identities; 197 runtime inputs stayed unchanged and all prior
769 identities remain present. The overall phase is still **PARTIALLY IMPLEMENTED**:
real Docker/native/Ollama acceptance was not completed because the working environment lacked normally authorized Docker access (an environment/approval gap, not a product-policy prohibition),
the base image remains pending, and other runtime mappings remain open. Five approved tool inputs are now local and version/help verified. See
[the completion manifest](docs/evaluation/phase16-execution-completion-2026-12-08.json) and
[the concrete provisioning request](docs/PHASE16_PROVISIONING_REQUEST.md).


## Phase 16 approved-input verification checkpoint

**PARTIALLY IMPLEMENTED.** All five approved tools are provisioned separately:
Subfinder 2.17.0, DNSx 1.3.1, ProjectDiscovery HTTPx 1.9.0, Katana 1.8.0 and
WAFW00F 2.4.2. Official hashes/licenses and Windows version/help checks passed.
WAFW00F uses a separate locked environment. Discovery of that environment and
version/help profile/secret isolation were corrected with regressions. No
production native integration was enabled or existing permission broadened.

The complete current tree passed **813 collected/executed/passed**, zero
failures/errors/skips/blocked or unexecuted pytest cases, 166.01 s. Fresh
collection matches XML; all previous 791 identities remain and 215 inputs stayed
stable. Compilation, core dependency consistency and diff checks passed.

After the operator confirmed reconnection, the normal Docker version query
still returned named-pipe permission denied. No alternate executor or settings
change was attempted. The approved Python base image is not pulled; genuine
container/native/Ollama acceptance and the other four live runtime mappings
remain open. Tool metadata verification is not target execution. See
[the current report](docs/PHASE16_NATIVE_TOOL_INTEGRATION.md) and [verification receipt](docs/evaluation/phase16-provisioning-verification-2026-12-08.json).


## Phase 16 system executable correction (9 December 2026)

Use tools already installed on the host. Resolution is explicit path, system
PATH (including Kali's httpx-toolkit), then approved managed fallback. Missing
tools receive platform-aware installation advice. `prometheus native install TOOL`
shows instructions and offers an operator recheck; no package manager or sudo is
executed. Every upstream tool need not work on Windows. Docker remains optional.

Native `executable` may be a bare command name resolved from the host `PATH`, and
MCP stdio launch uses only the operator-configured `command` (or its
`command_env` override) with no vendor-path fallback. Installation or discovery never grants execution
authority; the identity/schema pin, policy allowlist, activity class, scope,
budget and evidence checks still apply.

NativeSystemHost now runs the installed HTTPx binary with fixed reviewed argv
through the existing policy/broker/evidence/journal path on an authorised owned
loopback fixture. Genuine `prometheus.exe` + Qwen3.5:4b acceptance passed: one
native HTTP request, evidence, two schema-valid first-run decisions, stop,
restart without duplicate execution and readable summary. Finding-report drafting is not applicable: this observation created no finding.
The temporary native fixture profile and bounded planner projection were fixed
after retained failures; existing assessment profiles/permissions are unchanged.

This resolves the Docker dependency for that normal installed-executable path.
The phase remains PARTIALLY IMPLEMENTED: four other live tool mappings and their
network contracts/fixtures remain open. Native Linux/macOS runtime execution and
general public/HTTPS system-tool egress are not certified. Final full-tree regression: **834 collected/executed/passed**, zero failures/errors/skips/blocked or unexecuted pytest cases, 296.62 s. All previous 813 identities remain; fresh collection matches XML and 218 recorded inputs stayed stable. Compilation, dependency consistency and diff checks passed. See the current
Phase 16 integration report for retained evidence, timings and limitations.


## Phase 17 / 17.1 current status — 9 December 2026

**PARTIALLY IMPLEMENTED at that checkpoint.** The current operator-controlled Phase 17.2 work is recorded below. Earlier appended
checkpoints have been preserved byte-for-byte in the linked historical archive;
they are not additional unfinished requirements or current test totals.

| Area | Implementation | Integration / evidence |
| --- | --- | --- |
| Catalog/schema | Implemented | 48 audited; 10 improved; 45 manual-only flags preserved |
| Evidence-linked advisory review | Implemented/integrated | Existing inventory, CLI, normalization, history and restart checks |
| Local RAG/model advisory path | Implemented | DEMONSTRATED: real populated-index BGE retrieval plus Qwen advisory review; owned local-only service configuration and cleanup confirmed. |
| New skills into executable planner | Not implemented | Existing planner still excludes skill-review observations |
| New runtime capability matcher | Partial | Registry references checked; operational matching for new hypotheses absent |
| New hypothesis execution feedback | Not implemented | Annotation-based advisory dispositions exist; validator-to-hypothesis bridge absent |
| Full Phase 17.1 execution acceptance | Not demonstrated | Advisory acceptance is not the requested validator/replanning sequence |
| Focused evaluation | Package prepared | 12 authored draft cases; 12 selection checks match; 0 independently reviewed |
| Regression | PHASE 17.1 HISTORICAL REGRESSION: 900 passed in 321.12s (0:05:21); 900 collected and distinct executed, zero failures/errors/skips/blocked or unexecuted pytest cases; 241 inputs stable. | Independent verification categories are not summed into pytest counts |

Improving all 48 skills, a durable scheduler, the entire Benchmark V2 and Windows
ports of every optional tool are not Phase 17.1 exit requirements. No manual-only
restriction, assessment permission, model assignment or license was changed.
The unresolved planner/feedback work is missing implementation, not merely a
model-review interruption or a project authorization prohibition.

Checkpoint detail: [Phase 17.1 report](docs/PHASE17_INTEGRATION_COMPLETION.md). Checkpoint receipt: [verification receipt](docs/evaluation/phase17_1-verification-2026-12-09.json).
Historical checkpoints: [exact archived documents](docs/archive/history/phase17-checkpoints-before-17_1-2026-12-09/INDEX.md).


## Phase 17.2 operator-controlled integration — 9 December 2026

**COMPLETE — VERIFIED** for the operator-controlled Phase 17.2 scope. Eligible skill hypotheses enter an explicit
non-executable mode of the existing planner context. Compatibility uses existing
contracts, runtime previews, frozen policy, scope, lifecycle and budgets. Explicit
operator links allow saved workflow/evidence results to update hypothesis history
and subsequent recommendations without initiating validation. Manual-only flags,
original execution checks, schema 28, model roles and user profiles are preserved.

The owned deterministic and genuine Qwen review → operator-approved header observation → evidence reconciliation → stop demonstrations passed. Final Windows regression: **952 collected, 952 distinct executed, 952 passed**, zero failures/errors/skips/blocked or unexecuted cases, 360.25 seconds. All 900 baseline identities remain; 52 cases were added; 261 recorded inputs remained stable. Independent review: **0/12 completed**.
The original fully autonomous Phase 17/17.1 requirement remains separate and incomplete.

Details and verification: [Phase 17.2 integration report](docs/PHASE17_2_INTEGRATION.md).

---

## v2.0 real-world hunting & target intelligence track (PRD Appendix K — Planned)

The items below align `ROADMAP.md` with `PRD.md` v2.0 (Appendix K). None of these capabilities are implemented yet; each requires contracts, redaction/policy gates, and owned-fixture acceptance before target use:

| Priority | Track item | Problem solved | Key modules & acceptance goal |
|---|---|---|---|
| **1** | **Distilled Target Intelligence Store** | Current `analysis.py` only inspects ~800-token chunks in isolation; `EngagementView` truncates summaries. | Normalize endpoints, auth/role matrices, ID/token producer-consumer flows, multi-step workflows, and sibling diffs from crawl + JS + Caido HARs into structured local dossiers with provenance and secret redaction. |
| **2** | **Operator-Approved Tier 2 Payload Synthesis** | Current validators hardcode `SAFE_MARKER_` / `SAFE_SQLI_A'` and lock `proposal_response_schema` to `const` arguments. | Let reasoning/specialist models propose context-tailored payloads/mutations inside deterministic scope/method/budget/destructive-pattern preflight, presenting an exact `ActionPreview` for operator `[y/N]` selection before dispatch. |
| **3** | **Automated Cross-Identity / AuthZ Differential Tester** | IDOR/BOLA (`role_matrix_v1` / `idor_pairwise_v1`) currently blocks without manual context wiring and lacks automatic HAR-driven multi-account replay. | Replay captured User-A API requests with User-B and unauthenticated credentials through `ScopeAwareClient` or Caido Replay, structurally diffing status, headers, and JSON body fields. |
| **4** | **Authenticated Browser & Full Recon Pipeline** | Static `httpx` crawler misses SPAs/authenticated flows (`playwright: false`); 4 of 5 Phase 16 native recon tools (`subfinder`, `dnsx`, `katana`, `wafw00f`) lack live adapters. | Wire Playwright / live Caido traffic capture into the Target Intelligence Store and finish live execution contracts for `subfinder` → `dnsx` → `httpx` → `katana` + JS AST route extraction. |
| **5** | **8 GB VRAM Model Role & Specialist Evaluation** | `qwen2.5:3b-instruct` and `gemma3:4b` struggled on small JSON benchmarks; 4B ceiling limits cross-endpoint reasoning. | Benchmark 7B–8B Q4 coding/reasoning models (for JSON/correlation) and optional specialist models like WhiteRabbitNeo 7B/8B (for Tier 2 payload brainstorming) sequentially on the RTX 4060 8 GB reference rig using blinded cases. |
