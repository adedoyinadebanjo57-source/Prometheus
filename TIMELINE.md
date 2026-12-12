# Project Timeline — Prometheus

> **Historical effort model:** the Phase 0–13 hour estimates below predate
> Phases 15–18 and normative PRD v2.0 Appendix K. They are not current delivery
> forecasts. For future scope, sequencing and acceptance gates see
> [ROADMAP.md](ROADMAP.md) and the
> [post-Phase 18 alignment review](docs/POST_PHASE18_ALIGNMENT_REVIEW_2026-12-09.md).
> No calendar estimate for future phases is currently validated.

**Planning date:** 13 November 2026; updated to PRD v1.5 direction on 22 November 2026\
**Estimate type:** engineering effort, not a guaranteed calendar delivery date\
**Working assumption:** one developer, Codex-assisted implementation, 5 invested days per week, **Kali Linux (or a Debian-based workstation)** with Python and Ollama already installed, and Qwen3.5:4B, Qwen2.5:3B-Instruct, Gemma3:4B, and BGE-M3 available. Windows 11 is a secondary development host. Chat and embedding models are loaded sequentially on the 8 GB VRAM workstation.

## Delivery targets

| Milestone | Included phases | Effort | What is usable at the end |
|---|---:|---:|---|
| Foundation | 0 | 6 h | Repository skeleton, config samples, test harness, CLI shell, Codex instructions. |
| Safe recon core | 1–2 | 42 h cumulative (6 + 14 + 22) | Immutable program scope, scope-aware network layer, SQLite baseline, target/search/GitHub ingestion with artifact provenance. |
| Local analysis | 3–4 | 82 h cumulative | HTML/JS parsing, endpoint extraction, chunking, Ollama analysis, JSON validation, initial IDOR/BOLA, SSRF and XSS skillfiles, evidence ledger. |
| **MVP** | **0–6** | **112 h** | Scope-safe recon, local analysis, operator-approved validation framework, evidence-backed findings and Bugcrowd/HackerOne draft reports. |
| RAG extension | 7 | 128 h cumulative baseline; expanded estimate TBD | Structured cybersecurity knowledge library, local PDF/Markdown/TXT/code/HTML and permitted transcript ingestion, BGE-M3 retrieval, and traceable page/offset/time citations. |
| MCP Gateway | 8 | 140 h cumulative baseline | Schema discovery, tool registry, Ollama adapter and deterministic policy routing. |
| Caido integration | 9 | 152 h cumulative baseline | Read-only traffic inspection and policy-controlled Replay with evidence. |
| HexStrike integration | 10 | 168 h cumulative baseline | Selected, reviewed tool groups through the Gateway; discovered tools are not automatically executable. |
| **Full v1** | **0–11** | **188 h baseline; expanded estimate TBD** | MVP + RAG + MCP Gateway + Caido + HexStrike + model/knowledge evaluation, regression suite, release packaging and documentation. |
| Full MCP coverage | Track 10B | Estimate TBD | Complete pinned Caido/HexStrike inventory mapping; each runnable capability has owned-fixture and policy evidence. |
| Training readiness | 12 | Estimate TBD | Skill catalog, human-adjudicated behavior corpus, frozen baseline and isolated environment smoke check. |
| Model candidates | 13 | Estimate TBD | Operator-authorized LoRA/QLoRA training, export and unchanged regression evaluation; optional separate embedding experiment. |

## Phase-by-phase effort

| Phase | Work package | Hours |
|---:|---|---:|
| 0 | Repository and environment foundation | 6 |
| 1 | Scope, policy guards, immutable run snapshot and persistence | 14 |
| 2 | Recon ingestion: target crawl, search provider, GitHub API, raw artifact storage | 22 |
| 3 | Parsing, endpoint normalization, chunking, Ollama chat and structured output validation | 22 |
| 4 | Skillfiles, findings, source-to-sink review, evidence ledger | 18 |
| 5 | Autonomous frozen-policy workflow and bounded validators | 18 |
| 6 | Bugcrowd/HackerOne draft reports and readiness checks | 12 |
| **MVP total** | **Phases 0–6** | **112** |
| 7 | Structured cybersecurity knowledge library, BGE-M3 RAG, documents and permitted video transcripts | 16 h baseline; expanded estimate TBD |
| 8 | MCP Gateway, registry, schema validation and Ollama adapter | 12 |
| 9 | Caido MCP traffic inspection and policy-controlled Replay | 12 |
| 10 | HexStrike MCP connection and selected-tool integration | 16 |
| 11 | End-to-end QA, model/knowledge benchmark and release packaging | 20 h baseline; expanded estimate TBD |
| **Full v1 total** | **Phases 0–11** | **188** |
| 10B | Full pinned Caido/HexStrike capability mapping and live-program readiness | TBD; post-v1 |
| 12 | Skill catalog, corpus adjudication and training-environment readiness | TBD; post-v1 |
| 13 | Operator-authorized model candidate training and regression evaluation | TBD; post-v1 |

## Calendar estimate by daily investment

The table below assumes the stated hours are invested on **each of five working days per week**. It is the base schedule before contingency and excludes public holidays or external blockers.

| Focused hours per working day | MVP: 112 h | Full v1: 188 h |
|---:|---:|---:|
| 1 h/day | 22.4 work-weeks | 37.6 work-weeks |
| 2 h/day | 11.2 work-weeks | 18.8 work-weeks |
| 3 h/day | 7.5 work-weeks | 12.6 work-weeks |
| 4 h/day | 5.6 work-weeks | 9.4 work-weeks |
| 5 h/day | 4.5 work-weeks | 7.6 work-weeks |
| 6 h/day | 3.8 work-weeks | 6.3 work-weeks |

For a seven-day-per-week schedule, multiply the work-week figures by approximately `5/7`. For example, investing 4 hours every day (including weekends) gives a base estimate of about 4.0 calendar weeks for MVP and 6.7 calendar weeks for full v1.

## Recommended planning range

Add **15–25% contingency** to the base schedule for debugging, model prompt tuning, API onboarding, program-specific scope interpretation, and integration friction. The contingency is a planning buffer, not additional committed scope.

| Daily investment (weekdays) | MVP planning range incl. buffer | Full v1 planning range incl. buffer |
|---:|---:|---:|
| 2 h/day | 12.9–14.0 work-weeks | 21.6–23.5 work-weeks |
| 3 h/day | 8.6–9.4 work-weeks | 14.4–15.7 work-weeks |
| 4 h/day | 6.4–7.0 work-weeks | 10.8–11.8 work-weeks |
| 5 h/day | 5.2–5.6 work-weeks | 8.6–9.4 work-weeks |
| 6 h/day | 4.3–4.7 work-weeks | 7.2–7.8 work-weeks |

**Suggested cadence:** 3–4 focused hours per weekday gives approximately **6.5–9.5 work-weeks for the MVP** and **11–16 work-weeks for the full-v1 baseline**, depending on integration and testing load. These are historical effort estimates; the implementation plan records completed gates and remaining capability limits.

## Milestone checkpoints

1. **M0 — Foundation:** Codex has inspected the repository; project skeleton and local tests pass.
2. **M1 — Scope controls:** out-of-scope hosts, unsafe redirects, disallowed IP classes, invalid scope and stale frozen policies fail closed.
3. **M2 — Recon:** mock-based tests demonstrate target parsing, search/GitHub ingestion, deduplication, request budgets, and provenance.
4. **M3 — Analyzer:** Ollama responses are schema-validated; code offsets map to source artifacts; model output cannot mark a vulnerability verified.
5. **M4 — Skills/evidence:** positive, negative and ambiguous fixture tests pass for IDOR/BOLA, SSRF and XSS.
6. **M5 — Frozen policy:** the operator confirms scope and policy at assessment start; permitted operations execute without routine per-action prompts, while exceptions fail closed.
7. **M6 — MVP reports:** sanitized, evidence-referenced drafts have completeness checks and require operator sign-off.
8. **M7 — RAG:** user notes and permitted learning sources are indexed locally with source/page/offset/time citations using BGE-M3.
9. **M8 — MCP Gateway:** actual schemas, policy routing, timeouts, audit records and Ollama tool-call conversion pass local tests.
10. **M9 — Caido:** read-only traffic retrieval and policy-controlled Replay pass owned-local-fixture checks.
11. **M10 — HexStrike:** selected tool categories connect through the Gateway with schema pins, policy checks and evidence.
12. **M11 — Release:** end-to-end, safety, clean-install, and cybersecurity knowledge evaluations pass; limitations and usage docs are complete.
13. **M10B — Full MCP coverage (post-v1):** each pinned Caido/HexStrike tool has a specific status, and each selected target-executable tool passes owned-fixture, scope, and policy checks.
14. **M12 — Training readiness (post-v1):** the corpus, license/privacy review, evaluation separation and isolated environment gate pass without changing model weights.
15. **M13 — Model candidates (post-v1):** each opt-in candidate passes the unchanged pre/post knowledge and safety evaluation before configuration selection.

## Assumptions and exclusions

- Estimates assume the user already has Python, Ollama, and the three configured chat models plus BGE-M3 installed; model downloads and GPU troubleshooting are excluded.
- The original 156-hour full-v1 estimate predates the expanded knowledge-domain, video-ingestion, MCP Gateway, HexStrike, and recurring evaluation requirements. The current PRD baseline is 188 hours; actual work may exceed it.
- API registration, account approval, paid provider selection, API quota waits, and target program clarification may add elapsed time.
- This is a solo-developer estimate aided by Codex. Codex reduces boilerplate but does not remove code review, test, or integration work.
- The schedule does not authorize any testing. Real target access must separately satisfy the target program's current scope and rules.
- Full v1 includes selected Caido and HexStrike integrations through the Gateway. Automatic report submission remains outside v1. The verified HexStrike selection is eight monitoring reads; broader tool execution is Track 10B and is not counted as finished. Training is a separate Phase 13 candidate workflow after Phase 12 readiness.
