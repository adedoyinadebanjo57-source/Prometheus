# Post-Phase 18 source, documentation, and forward-phase alignment

Review date: 9 December 2026. Repository: local checkout.
Starting branch: main; HEAD observed: 46301717 (2026-12-09).
This is an evidence-based planning review, **not** a fresh full-suite pass or a certification of live target effectiveness. The working tree contains substantial tracked changes and untracked source, tests, and evaluation materials. No original changes were reset, and nothing was committed or pushed in this review.

## Source-of-truth precedence

1. PRD.md, including normative Appendix K (v2.0), defines intended product behavior. AGENTS.md contains the implementation and policy rules.
2. Actual source and current configuration determine whether a path exists and is enabled.
3. Dated completed acceptance records (especially docs/PHASE18_AI_BENCHMARK_V2.md) establish only the operations that actually ran.
4. docs/FEATURE_STATUS.md records current boundaries. ROADMAP.md and IMPLEMENTATION_PLAN.md describe proposed next work, not proof of implementation.
5. Older dated checklists, historical test totals, README examples and TIMELINE.md estimates are historical where superseded.

## What changed in code since earlier phase assumptions

| Area | Inspected implementation | Observed status and gap |
| --- | --- | --- |
| CLI/database/MCP/report split | cli.py and new assessment_cli.py, recon_cli.py, action_report_cli.py, knowledge_cli.py, database_schema.py, database_recon.py, mcp_adapters.py, mcp_models.py, report_models.py and report_render.py | Refactor is present in the working tree. Do not plan to redo this split; compatibility of all entry points needs regression evidence. |
| Phase 18 Benchmark V2 | src/prometheus/benchmark_v2/, tools/qa/benchmark_v2_e2e.py, evaluation/benchmark_v2/, Phase 18 report | Separate offline analysis runner and 60-case author-draft corpus are implemented; 1,024/1,024 Windows tests and 87 model attempts were recorded at the frozen checkpoint. **Independent review: 0/60 new and 0/12 historical.** |
| Real AI quality | Phase 18 result tables and confusion matrix | Qwen integrated draft-label outcome accuracy 22/60; **0/20 positive cases predicted positive**. Skill F1 0.7731; capability readiness accuracy 11.7%; prior-result interpretation 13.3%; review/stop accuracy 33.3%. These metrics are provisional, not independently adjudicated. |
| Reference RAG quality | Populated BGE ablation with one source/chunk | All six model contexts included the retrieved passage but **0/6 output responses cited the chunk ID** and no outcome gain was observed on that small set. Indexing success is not evidence-grounding quality. |
| Legacy approval provenance | workflow_models.py ActionPreview body_text/body_content_type and Phase 18 replay root cause | Confirmed compatibility defect: new default null fields alter historical action hashes. Older saved operator results fail closed during reconciliation. Needs a **versioned, golden-record compatibility correction**, never overwriting historical hashes or bypassing approval checks. |
| Target Intelligence Store | target_intelligence.py; recon dossier command; engagement_loop.py imports builder and includes bounded dossier context | A bounded, redacted dossier builder, identifier-flow heuristics, anomaly hints and optional file save **exist**. This is more than a plan, but full authenticated role matrices, workflow reconstruction, JS AST extraction and independent live accuracy are **not demonstrated**. |
| Tier 2 custom probes | payload_synthesis.py; action synthesize command; workflow_models.py custom_operator_probe_v1; validators.py; config tools.custom_payload_validation | Opt-in implementation with deterministic candidate preflight, persisted ActionPreview and explicit operator confirmation exists. Default switch is false. Tests cover mock-model proposal rejection, approval gating and mocked HTTP dispatch. **Real-model, real owned-app Tier 2 acceptance is not shown**; preserve the explicit per-proposal approval requirement in PRD Appendix K. |
| AuthZ identity diff | authz_diff.py; recon authz-diff; assessment auth-check | Identity-variable readiness, scoped comparative GET and synthetic candidate findings exist. Tests use httpx.MockTransport and synthetic credentials. **Real controlled multi-identity HTTP acceptance and broad request coverage are unverified.** No inference of actual BOLA exploitability is warranted. |
| Phase 16 native reconnaissance | docs/PHASE16_NATIVE_TOOL_INTEGRATION.md and tool adapters | Five executables have detection/parsers or reviewed profiles. **Only HTTPx has reported real native owned-loopback/Qwen execution**; the other four live policy-gated mappings remain open. Phase 16 as a whole is **partially implemented** in its own dated report despite an earlier broad completion statement. |
| Skillfiles/verification | Phase 17 reports; 48 Markdown skillfiles and verification registry | 48 catalogued, ten editorially improved; 45 manual-only for automatic skill guidance in the earlier phase. Separate registered verification contracts do not imply automatic execution or independent vulnerability detection for 48 categories. Phase 17.2 operator-controlled planning/reconciliation was verified. |
| GitHub release | .gitignore, .gitattributes, release audits, existing main HEAD and dirty tree | Operator reports repository pushed. No inference here about public/private visibility or which uncommitted changes are on GitHub. Before release, review history/author email, third-party redistribution, tracked sensitive material and source/test artifact boundaries. |

## Immediate work and non-negotiable distinctions

**First:** Repair the retained ActionPreview compatibility failure before further operator-action replay or provenance-dependent integration. Use old-byte golden fixtures and versioned canonicalization, with explicit mismatch rejection. Never rewrite or reapprove stored actions to make tests pass.

**Second:** Obtain independent review of all 60 Benchmark V2 draft cases (two reviewers per case as specified) and the 12 historical focused cases. Freeze and separately version corrected labels. Treat the already-seen holdout as exposed; do not tune against it while calling it blind. This review track can proceed while other application work continues.

**Third:** Diagnose model outcome semantics before any model substitution or training. In particular, distinguish strength of source evidence from availability/authorization of a validator, measure real evidence citation use, and compare on independent revised datasets rather than recycling the existing holdout.

**Fourth:** Classify new v2.0 code separately as **implemented contracts**, **mock-fixture tested**, **operator-approved live accepted**, and **general effectiveness verified**. Existence of a CLI command is not acceptance. Do not treat Tier 2, cross-identity testing, or native discovery as fully live-verified merely because tests pass.

## Forward milestones (new plan; historical Phases 0-18 retain their numbers)

| Phase | Goal, aligned to PRD v2.0 | Required evidence / exit gate |
| --- | --- | --- |
| **19 — Integrity & independent evaluation gates** | Fix legacy ActionPreview hash compatibility; coordinate two-reviewer adjudication of V2 author labels; document holdout exposure and the real positive-class failure. | Byte-preserving legacy golden records, no weakened policy/approval checks, focused and applicable full regression; genuine signed-off reviewer decisions or explicitly pending review. A compatibility patch and an independently certified benchmark are separately reportable gates. |
| **20 — Target intelligence fidelity** | Extend the existing dossier rather than rebuilding it: richer provenance-linked endpoint/auth contexts, identifier flows, multi-step workflow evidence, safe redacted Caido/JS and operator-owned authenticated/browser observations where permitted. | Owned-fixture cross-artifact correlation, no inferred authorization, correct secret redaction, bounded context, no unreviewed external browser/network scope expansion. |
| **21 — Tier 2 and AuthZ acceptance** | Harden the already implemented operator-approved custom-probe and cross-identity comparator paths; verify preflight, genuine consent, legacy provenance compatibility and human review. | Owned-localhost real-model proposal/explicit approval where applicable, permitted request/evidence replay, two identity contexts and unauthenticated control, blocked/negative/inconclusive fixtures; no general autonomous bypass of Tier 2 approval. |
| **22 — Native recon & reviewed MCP completeness** | Finish the four unverified live Phase 16 mappings (Subfinder, DNSx, Katana, WAFW00F), and selected reviewed Caido/HexStrike actions. | Tool-by-tool executable identity, egress/scope controls including redirects/provider calls, owned-fixture results and correct failure states. Inventory or parser tests alone are insufficient. |
| **23 — Intelligence-quality improvement** | After independent labels, improve outcome interpretation and explicit RAG citation grounding; evaluate prompt/skill/context changes on a new held-out set; compare hardware-feasible configurable model roles. | Positive/negative/inconclusive confusion and capability readiness improve in validated comparisons, abstention stays calibrated, no post-hoc leakage, one-model-at-a-time on RTX 4060 8 GB. No fine-tuning without a separate approved data/rights/training gate. |
| **24 — Cross-platform and release validation** | Validate Windows/Linux/macOS paths and native subprocess behavior, report/result portability, clean install, dependency/license rights and GitHub release history. | Exact per-platform test/fixture records, safe bundle/source disclosures, secrets/history audit, clear alpha limitations and no unapproved publication. |
| **Future opt-in training / broad coverage** | Maintain historical Phase 12/13 training-readiness tracks, other native validators and MCP expansion as separate explicitly selected work. | Approved rights, clean held-out evaluation and explicit operator authorization. Not automatically implied by Phase 18 completion. |

Phases 20-23 are planning slices, not automatic approval to test public targets. The independent-review work of Phase 19 does not prohibit parallel engineering where the operator explicitly chooses it. PRD Appendix K keeps Tier 1 policy-enabled fixed checks distinct from **Tier 2 exact operator-confirmed synthesized mutations**.

## Verification and caveats

- Read-only code/document review inspected actual new module entry points, relevant tests, PRD Appendix K, current milestone reports and working-tree status. No new vulnerability test or external contact was initiated.
- Phase 18's recorded **1,024 passing Windows tests** remains its historical unchanged-runtime checkpoint; this document does not claim a fresh suite or certify the current dirty tree.
- Benchmarks have author-draft labels; source hashes and valid JSON do not establish correctness. No independent reviewer has yet adjudicated the 60 new or 12 historical cases.
- A full proof of user-facing workflow correctness needs owned-fixture acceptance in each future phase. The current known legacy hash failure is not repaired by this documentation review.
