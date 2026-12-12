# Feature status and restrictions register

Updated 5 December 2026. See [stabilization evidence and validation blockers](STABILISATION_REVIEW.md). Status describes evidence, not ambition. **COMPLETE — VERIFIED** means implementation plus recorded functional or relevant automated evidence; **IMPLEMENTED — NOT FULLY VERIFIED** lacks cross-platform or realistic acceptance evidence; **PARTIALLY IMPLEMENTED** is missing a required path; **EXPERIMENTAL** is research-use only; **RESTRICTED** exists but depends on a policy, platform, or external prerequisite; **PLANNED** has no working implementation; **UNSUPPORTED** cannot currently be used. See [phase evidence](../IMPLEMENTATION_PLAN.md) and [release readiness](release-readiness.md). A passed unit test is not proof of target effectiveness.

| Feature and intended behavior | Status and implementation | Verification and limitation | Restriction/prerequisite | Next task and acceptance |
|---|---|---|---|---|
| CLI/install: start on supported OS | **IMPLEMENTED — NOT FULLY VERIFIED.** `cli.py`, `pyproject.toml`, native bundle builder. | Windows and Ubuntu WSL Python installs, 402-test suites, and native bundle starts; macOS/other Python cells unrun. | Python 3.11–3.14 declared; native bundles built per host. | Run GitHub matrix and macOS bundle smoke; record exact results. |
| Guided scope and assessment: freeze authorization | **COMPLETE — VERIFIED** for local contracts. `program_setup.py`, `config.py`, `scope.py`, `database.py`. | Profile validation and lifecycle tests; only operator-reviewed written rules authorize a real target. | Exact scope, written source, hashes and active run required. | Improve user guidance without widening permissions; confirm first-use flow on each OS. |
| Passive recon: bounded collection | **COMPLETE — VERIFIED** on fixtures. `crawler.py`, `network.py`, `storage.py`, `extraction.py`. | Mock/owned local tests; an external demo-site attempt fetched zero pages due connectivity. | Target must be in active scope; budgets, DNS and redirects enforced. | Repeat acceptance on an owned isolated app; require real captured evidence. |
| Passive search/GitHub: external research | **RESTRICTED.** `providers.py` adapters exist. | Offline provider tests; live provider availability depends on credentials/service. | SearXNG disabled by default; GitHub token optional; results are references, not target authorization. | Verify configured provider with redacted provenance and error handling. |
| Ollama inference: structured local analysis | **IMPLEMENTED — NOT FULLY VERIFIED.** `ollama.py`, `analysis.py`, `models.py`. | Real three-case synthetic benchmark: primary valid 3/3; fallback 1/3, comparison 2/3. Answer-bearing comments/identifiers invalidate an independent quality claim; retained as historical smoke results. | Running Ollama and installed role models; timeouts/schema failures remain failures. | Expand independent positive/negative/ambiguous cases and measure model reliability. |
| Markdown vulnerability skillfiles: reusable references | **IMPLEMENTED — EXECUTABLE CONTRACTS.** `skills.py` and cataloged `skills/*.md` (version 0.2.0). | Parsing/selection, synthetic checks, and the per-skill verification procedure pass. Each file states one bounded test, vulnerable/not-vulnerable/inconclusive observations, evidence to capture, and one registered validator id. All 48 map to `src/prometheus/verification/contracts.py`; 67 `tests/test_verification.py` cases cover registry completeness, planner ceilings, evaluator families and engine safety gating. A probe that lacks an authorized identity, callback, source, owned object or explicit switch returns `BLOCKED` with the missing input, never a guessed verdict. | Only selected, licensed references; no skillfile can override policy. Identity and callback values come from environment variables and are redacted. | Keep each skill's contract name synchronized with the registry; add an evaluator test for any new contract. |
| RAG: cited knowledge retrieval | **IMPLEMENTED — NOT FULLY VERIFIED.** `knowledge.py`, `vector_store.py`, extraction modules. | Local BGE-M3/Qdrant and synthetic evaluation recorded; concurrency and wider source quality unverified. | Ollama embedding tag, optional `.[rag]`, source rights, local index. | Test extraction/citation quality and index integrity on supported OSs. |
| Translation: multilingual knowledge | **EXPERIMENTAL.** `translation.py`, evaluation modules. | Google Cloud quality gate failed on held-out corpus; training eligibility blocked. | Provider account, explicit cloud-transfer confirmation and human source/translation review. | Correct errors and pass independent quality gate before training use. |
| Video transcription: subtitle-less media | **RESTRICTED.** `video_transcription.py`. | Optional Whisper path has tests; no general media-quality acceptance. | Optional dependency and source rights; `video` extra currently limited to Python <3.12. | Verify timestamps and language fidelity on licensed fixtures. |
| Autonomous workflow: select and execute candidates | **IMPLEMENTED — NARROW POLICY-SELECTED FLOW.** `autonomous.py`, `workflow.py`, `validators.py`, `assessment_sequence.py`. | Synthetic and owned-loopback fixtures cover policy-derived planning, crawl, candidate, inert-marker XSS, header observation, bounded SQL syntax fixtures and report-draft provenance. The URL-first and sequence workflows select the next supported step automatically after analysis. | Active policy must permit the exact check; current native contracts cover header observation, inert-marker XSS and bounded SQL syntax comparison. SQL differences require review and do not prove impact. No broad coverage is implied. | Add dedicated safe contracts and acceptance evidence for additional vulnerability classes and reviewed MCP tools. |
| Persistent engagement and AI feedback | **COMPLETE — VERIFIED** for Windows owned-runtime acceptance. Existing state/planner/journal/loop/CLI, schema 28. | Eight real-model scenarios and owned console/HTTP/evidence/replan/restart acceptance passed; final current-tree suite: 651 passed, no failures/skips. | Active frozen policy and narrow registered contracts remain mandatory; broad vulnerability discovery is not claimed. | Native Linux/macOS and wider effectiveness remain unverified. See [Phase 15 evidence](PHASE15_RUNTIME_ACCEPTANCE.md). |
| MCP Gateway: discover, pin and policy-route tools | **COMPLETE — VERIFIED** for gateway contracts. `mcp_gateway.py`. | Offline schema/policy tests and selected loopback integrations. | Disabled parent servers in general profile; exact schema and frozen policy. | Add reviewed tool mappings and owned-fixture acceptance per capability. |
| Caido: inspect traffic and Replay | **RESTRICTED.** HAR import/preview plus selected MCP read and bounded Replay route. | Actual owned-localhost Replay 404→200 with saved evidence; wider tools/public-program use not certified. | Running Caido/OAuth, reviewed adapter and enabled scoped profile; general MCP Replay disabled; app HAR preview enabled (offline). | Verify each additional tool and installed OS separately. |
| HexStrike: selected monitoring | **RESTRICTED.** Reviewed pinned adapter advertised 150; eight loopback monitoring reads verified. | Remaining 142 are inventory only; populated process-list behavior untested. | Separate backend/dependencies, selected tool registration and active policy. | Map side effects/arguments, install prerequisites and test one tool at a time. |
| Evidence/finding lifecycle | **COMPLETE — VERIFIED** for local contracts. `evidence.py`, `findings.py`, SQLite. | Hash/range/transition tests; human confirmation still necessary for verification. | Raw bytes remain local; model claim cannot set verified state. | Add realistic evidence fixtures and peer-review provenance. |
| Reports: draft, check, sign off, local export | **COMPLETE — VERIFIED** for local path. `reports.py`. | Synthetic report checks and local exports; no external submission. | Operator must review and sign off; stale drafts blocked. | Improve readability and format tests without weakening provenance. |
| Assessment backup/restore/deletion | **COMPLETE — VERIFIED** for local fixtures. `release_management.py`. | Integrity tests; no automatic retention or external deletion. | Explicit local command/confirmation for deletion. | Document recovery practice and platform paths. |
| Model fine-tuning/weight export | **PLANNED.** No `train` CLI, Unsloth environment, approved corpus or candidate weights. | No training run. | Per-run operator authorization, dataset rights, unchanged baseline and evaluation gate. | Phase 12 corpus/rights gate, then Phase 13 isolated pilot. |
| General GUI and broad validator/MCP ecosystem | **PARTIALLY IMPLEMENTED.** Standalone HTML workspace prototypes exist; the application remains CLI-based and broad paths are not mapped. | No acceptance evidence for these categories. | Each new execution path needs separate policy and fixture review. | Scope separate proposals with contracts and evidence. |
| Automatic bounty-platform submission | **UNSUPPORTED.** No external submission workflow. | No implementation or acceptance evidence. | External write workflow would need explicit operator authorization. | Design a separate reviewed export/submission proposal if requested. |

## Restriction categories

### A. Technical limitations

MacOS and most Python-version cells have not been executed; Linux evidence is Ubuntu WSL2 x86_64, not every distribution. Optional Caido/HexStrike binaries and backends are not bundled or verified on Linux/macOS. Ollama model loading depends on local RAM/VRAM; an 8 GB GPU is not assumed adequate for Qwen3.5 training. Resolve by running the CI matrix, native smoke checks and role-specific memory measurements.

### B. Incomplete implementations

The simple URL route defaults to passive collection; it can also run only the explicitly selected, policy-enabled header-observation, inert-marker XSS and bounded SQL syntax contracts after successful analysis. The separate `prometheus verify run` command exercises all 48 registered native contracts with the same scope, policy, budget and audit boundary. Neither path can find or verify every skillfile category automatically; a probe that lacks its authorized input fails closed. MCP capability inventory is much larger than mapped, tested tools. No general provider/validator plugin loader, GUI, fine-tuning pipeline or report submission exists. Each new path needs an explicit contract, local fixture, policy map and evidence acceptance.

### C. Assessment policy restrictions

The product requires exact written scope, frozen hashes, permitted activity/tool/method, DNS and redirect checks, budgets, and stop conditions. The general MCP profile disables both parent servers and active Replay. An operator can activate only the operations actually allowed by a reviewed program. A discovered executable, skillfile, or model suggestion grants no target authorization. These are execution boundaries, not installation bans.

### D. External service restrictions

Ollama, Google Cloud Translation, GitHub search, SearXNG, Caido OAuth/backend, and HexStrike backend have independent availability and account requirements. Provider authentication and data-transfer consent are separate from application capability. The project cannot bypass a third party's access control.

### E. Experimental functionality

Translation evaluation has a failed quality gate. Video transcription and broad skill catalog quality have limited fixtures. Treat outputs as review material; preserve original sources and timestamps.

### F. Planned functionality

Phase 13 model candidates, broad Caido/HexStrike tool execution, more validators, a GUI, and external report submission are future tracks. [ROADMAP.md](../ROADMAP.md) gives acceptance tasks. A zero-finding run or failed model call never proves a target safe.


## Stabilization checkpoint — 5 December 2026

Confirmed corrections cover ISO date/phone classification, SQLi-only dispatch,
explicit custom evidence roots, and bounded RAG model residency. The finding
review handler already had the required evidence import and delegated CLI;
subprocess checks use a temporary database. Historical benchmark fixtures/results
are preserved; [BENCHMARK_V2_SPEC.md](BENCHMARK_V2_SPEC.md) defines a blinded successor.
The isolated owned-loopback acceptance fixture passes. Full-suite validation is
blocked by automatic review of an unattributed telemetry attempt, so this
stabilization milestone is **not complete**. Exact executed tests, intermediate
failures and final limitations are in [STABILISATION_REVIEW.md](STABILISATION_REVIEW.md).


## Engagement integration checkpoint — 5 December 2026

New CLI: `assessment investigate`, `assessment state`, and explicit paused
`assessment recover-planning`. Existing run/sequence accept `--ai-planner` and
retain their default paths. The state reuses the run lifecycle and finding/
evidence ledgers. Model output cannot verify a vulnerability, invent a tool or
change arguments/permissions. Manual-only skill references remain manual-only.

The real acceptance attempt retained only activation, three localhost recon
requests, one input hypothesis and one planned cycle; there was no completed
model proposal or validation before automatic review stopped execution. This
milestone is **not complete**, and does not resolve the separate stabilization
full-suite blocker. [The detailed record](ENGAGEMENT_STATE_AND_AI_PLANNER.md)
separates verified contracts, implementation, blocked acceptance and future work.

Final completed checks: 126 distinct tests passed (50 engagement, 19 database,
57 existing CLI/URL-scope/knowledge). Compilation and whitespace checks passed.
The full 630-test suite has not completed after integration; 504 tests remain
unverified in completed runs. Source-analysis negatives and model failures are
visible as unverified observations, never a safe-target or verified-finding claim.


## Phase 15 runtime checkpoint — 8 December 2026

**COMPLETE — VERIFIED** for the updated Windows runtime tree. The complete final
suite passed all 651 tests in 275.38 s, with zero failures, skips, unexecuted or
blocked cases. All 202 runtime inputs matched the retained passing real-model
and owned-console acceptance before and after execution. The eight genuine
Ollama scenarios, policy-controlled validator/evidence/replan, restart recovery
and local unverified report draft remain applicable to this tree.

The normal Windows runner is working. No telemetry, firewall, sandbox protection,
assessment permission, model, dependency or application code was changed during
this final regression resume. Earlier incomplete/failed evaluations and all
source/skill edits were preserved. Linux/macOS and wider effectiveness remain
unverified. See [the runtime report](PHASE15_RUNTIME_ACCEPTANCE.md) and
[final manifest](evaluation/phase15-final-regression-2026-12-08.json).

## Phase 16 native reconnaissance — 8 December 2026

**PARTIALLY IMPLEMENTED.** Five optional metadata/parser adapters, SHA-256-aware
local discovery, bounded process capture and explicit offline imports integrate
with existing evidence, inventory and planner readiness. None of the selected
upstream tools was resolved in reviewed locations; versions/dependencies and
real-native operation remain unverified. The Python HTTPX console launcher is
not ProjectDiscovery HTTPx. All native execution availability remains false.

No policy switch, permission default, frozen hash field or schema-28 migration
was changed by the Phase 16 native patches; separately arriving verification/
policy/configuration changes were preserved and are not attributed to this phase.
Exact native permission mappings, enforceable outbound controls, inherited
configuration isolation, process-tree management and real native+AI owned
acceptance are **Class B/C gaps owned by Phase 16**, not completed functionality.
83 focused tests passed. The final combined-tree suite collected/executed/passed
769 tests with zero failures/errors/skips/blocked cases in 300.55 s; all 651
historical test identities remain present. See the
[integration report](PHASE16_NATIVE_TOOL_INTEGRATION.md). No native functional
or Linux/macOS execution claim follows from synthetic parser tests.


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
automatically. Current evidence is in [PHASE16_NATIVE_TOOL_INTEGRATION.md](PHASE16_NATIVE_TOOL_INTEGRATION.md).

Final completion-attempt regression: **791 collected/executed/passed**, zero
failures/errors/skips/blocked/unexecuted pytest cases, 297.31 s. Fresh collection
matched all XML identities; 197 runtime inputs stayed unchanged and all prior
769 identities remain present. The overall phase is still **PARTIALLY IMPLEMENTED**:
real Docker/native/Ollama acceptance is denied by the current execution policy,
the base image remains pending, and other runtime mappings remain open. Five approved tool inputs are now local and version/help verified. See
[the completion manifest](evaluation/phase16-execution-completion-2026-12-08.json) and
[the concrete provisioning request](PHASE16_PROVISIONING_REQUEST.md).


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
[the current report](PHASE16_NATIVE_TOOL_INTEGRATION.md) and [verification receipt](evaluation/phase16-provisioning-verification-2026-12-08.json).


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
