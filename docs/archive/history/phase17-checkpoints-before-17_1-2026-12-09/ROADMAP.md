# Development roadmap

This roadmap lists **remaining work**, not a completion percentage. Existing phase gates and dated evidence are in [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md); actual component status is in [docs/FEATURE_STATUS.md](docs/FEATURE_STATUS.md). Tasks marked **confirmed blocker** have a recorded failed or missing acceptance gate. **Proposed improvement** means value is plausible but not yet a demonstrated defect. None authorizes target execution by itself.

| Task and type | Description, motivation and current limit | Dependency; difficulty; suggested contributor | Acceptance criteria; source and tests |
|---|---|---|---|
| **1. Owned-app end-to-end assessment** — confirmed acceptance gap | Exercise setup → recon → candidate → bounded validation → evidence → readable report on an isolated app. Existing component/fixture checks do not prove the full sequence. | Owned lab, deterministic fixture and written local policy; advanced Python/security. | Save real request/response and policy records, reproduce one known weakness, report negative/unsupported categories. `autonomous.py`, `workflow.py`, `crawler.py`, `reports.py`; `tests/test_workflow.py`, `test_crawler.py`. |
| **2. Structured model reliability** — confirmed quality issue | Primary passed a three-case smoke; fallback/comparison often produced invalid or wrong structured outputs. Larger, independent cases and bounded error reporting are needed. | Licensed held-out corpus and local Ollama; AI engineer, intermediate. | Report per-model schema validity, citation accuracy, false positives, latency and failure states without treating timeouts as negatives. `analysis.py`, `ollama.py`; `tests/test_analysis.py`, `test_ollama.py`. |
| **3. Additional native validators** — confirmed coverage gap | Existing native contracts cover header observation, inert-marker XSS and bounded SQL syntax comparison; broader categories remain unsupported. Skill catalog breadth exceeds executable verification. | Deterministic policy/target mapping and owned test apps; advanced security/Python. | Add one non-destructive category with negative, blocked and positive fixture evidence and provenance. `autonomous.py`, `validators.py`, `policy.py`; `tests/test_execution_policy.py`, `test_workflow.py`. |
| **4. Caido tool-by-tool coverage** — confirmed capability gap | Local Replay subset is verified; other discovered Caido operations lack accepted mappings or active profile evidence. | Reviewed adapter, running local Caido/OAuth, isolated fixture; advanced MCP. | Per tool: pinned schema, side-effect map, allowed/denied policy tests and actual owned-localhost call. `config/mcp.yaml`, `mcp_gateway.py`, `caido_replay_cli.py`; `tests/test_mcp_gateway.py`, `test_caido_live_cli.py`. |
| **5. HexStrike tool-by-tool coverage** — confirmed capability gap | Eight monitoring tools have loopback evidence; 142 advertised schemas are not certified. Upstream binaries/backends vary by OS. | Pinned source, dependency/license review and isolated backend; advanced security/MCP. | Per tool: bounded args, installed executable, target mapping, rollback/stop plan if needed, audited owned-fixture call. `config/mcp.yaml`, `mcp_gateway.py`, `tools/qa/phase10_hexstrike_monitor.py`; `tests/test_mcp_gateway.py`. |
| **6. Cross-platform matrix and process cleanup** — confirmed verification gap | Ubuntu WSL and Windows passed locally; macOS and other declared Python cells did not run. Descendant cleanup needs host evidence. | GitHub Actions runner or host; intermediate platform developer. | Record clean install, CLI, offline suite, native bundle startup and process cancellation on each claimed OS/architecture. `platform_runtime.py`, `process_management.py`, `.github/workflows/*`; `tests/test_platform_runtime.py`. |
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
real Docker/native/Ollama acceptance is denied by the current execution policy,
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


## Phase 17 advisory skill intelligence (9 December 2026)

Status: PARTIALLY IMPLEMENTED against the complete Phase 17 specification. A
backward-compatible analysis metadata schema, 48-file structural/catalog audit,
10 author-reviewed analysis extensions, bounded evidence-linked recommendations,
existing-inventory persistence, public assessment skill-review CLI and optional
non-executable local-model explanations are implemented. All 45 manual-only flags
remain unchanged; the other 38 files are unchanged. Registry references are not
execution permissions. Advisory records are excluded from executable planning.

Eight author-defined development cases matched their expected outputs. Real
owned passive HTTP capture plus actual CLI/local Qwen advisory acceptance passed,
with no vulnerability operation, duplicate review record or verified finding.
Final Windows regression: **871 collected/executed/passed**, zero failures, errors, skips, blocked or unexecuted pytest cases; 261.38 s. Fresh collection matches XML, all previous 834 test identities remain, and 235 recorded inputs stayed stable. See docs/PHASE17_SKILLFILE_INTELLIGENCE.md and docs/evaluation/phase17-analysis-verification-2026-12-09.json. This does not establish full PDF acceptance.

The full PDF's automatic investigation/dispatch workflow, independent editorial
adjudication/held-out evaluation, new RAG review integration and broader feedback
remain open. See docs/PHASE17_SKILLFILE_INTELLIGENCE.md and
docs/SKILLFILE_DEVELOPER_GUIDE.md (relative to repository root). No dependencies,
model assignments, existing assessment permissions or license were changed.


### Phase 17 advisory follow-up checkpoint (9 December 2026)

Implemented optional cited local BGE retrieval before review chat, bounded
per-endpoint match caching, selected-skill guidance, saved explanation history and
`prometheus assessment skill-history`. `skill-review --refresh-inventory --save`
uses existing captured-record normalization without target requests. Configuration,
permissions, model roles and manual-only restrictions are preserved. The intermediate 891-test regression passed before a newly discovered capture-evidence association correction. The corrected final Windows regression passed **894/894** in 307.05 s, zero failures/errors/skips/blocked or unexecuted pytest cases. All prior 871 identities remain and 240 recorded inputs stayed stable. See docs/evaluation/phase17-followup-verification-2026-12-09.json. New real RAG+chat acceptance is blocked by normal
execution review after Ollama startup attempted cloud metadata refresh; it is not
reported as passed. See docs/PHASE17_SKILLFILE_INTELLIGENCE.md and the concrete
local-only proposal in docs/PHASE17_LOCAL_MODEL_REVIEW_REQUEST.md. The full PDF
phase remains PARTIALLY IMPLEMENTED; independent expected-outcome review and
executable planner/feedback acceptance remain open. No automatic vulnerability-
testing orchestration was added.

The follow-up also fixes canonical capture evidence association through existing
artifact/request provenance. Three regressions reproduced and now cover this gap.
The corrected model-free owned normalizer/public-CLI acceptance passed with two
passive responses, saved review history, no duplicate requests/questions and
stopped-save denial. The new real RAG/model acceptance remains blocked; this
model-free result does not replace it.
