# Project status

> **Historical snapshot (30 November 2026).** The table below is retained for
> provenance and does **not** describe the latest code. Current source review:
> [Post-Phase 18 alignment](POST_PHASE18_ALIGNMENT_REVIEW_2026-12-09.md),
> [platform alignment](PLATFORM_ALIGNMENT_2026-12-09.md),
> [feature register](FEATURE_STATUS.md), [Phase 18 receipt](PHASE18_AI_BENCHMARK_V2.md),
> and [forward roadmap](../ROADMAP.md). Phase 18 engineering passed 1,024/1,024
> Windows tests but its 60 synthetic labels remain unreviewed. **Kali/Debian is now
> the primary target; the Windows-heavy evidence below is compatibility evidence,
> not platform priority.** The code now
> contains partial PRD v2.0 target dossier, Tier 2 and AuthZ differential
> implementations; older “not implemented” statements below are dated.
> The operator has reported a GitHub push; no current repository visibility,
> old author metadata or binary-release compliance is assumed verified.

Updated 30 November 2026. Historical phase checkboxes in [IMPLEMENTATION_PLAN.md](../IMPLEMENTATION_PLAN.md) record narrow exit gates; they do not certify every advertised capability. Full reasons and next acceptance tests are in [FEATURE_STATUS.md](FEATURE_STATUS.md).

| Component | Current state | Completion evidence | Remaining work | Priority |
|---|---|---|---|---|
| CLI and Python packaging | Implemented; Kali/Debian native gate pending | Windows/Ubuntu installs, native bundle starts, and guided examples for every command | Record clean Kali/Debian install, suite and bundle start; macOS is secondary | High |
| Scope, policy, lifecycle | Verified local contracts | Frozen-hash and denial tests | First-use clarity across OSs; remove contract-less policy friction | High |
| Passive recon | Verified with fixtures | Bounded client/crawler tests | Owned-app end-to-end acceptance | High |
| Ollama analysis | Implemented; model reliability uneven | Three-case real Ollama synthetic benchmark | Larger independent evaluation | High |
| Skills and evidence | Implemented; category coverage varies | Parser, citation and transition checks | Review catalog and actual validators | High |
| RAG and translation | RAG implemented; translation experimental | Local retrieval evaluation, bounded URL import and name-based source removal; translation gate failed | Citation/language quality, source rights and real-model URL-to-answer acceptance | Medium |
| Autonomous validation | Partial | Narrow XSS marker contract and offline tests | More supported validators and real owned-app path | High |
| Caido | Restricted verified subset | Owned-localhost Replay with saved exchange | Per-tool/OS checks | High |
| HexStrike | Restricted verified subset | Eight loopback monitoring calls | 142 inventoried capabilities need review and fixtures | High |
| Reports | Verified local path | Draft/check/signoff/export tests | Usability and richer formats | Medium |
| Model training | Planned | No training command or candidate | Dataset rights, isolated pilot, baseline evaluation | Medium |
| Public release | History-free source snapshot prepared; native bundles blocked | See [audit](PUBLIC_RELEASE_AUDIT.md) | Publish from a new repository with a verified no-reply author identity; audit third-party binary redistribution separately | High |

Suggested starting points: [user guide](USER_GUIDE.md), [architecture](ARCHITECTURE.md), [codebase guide](CODEBASE_GUIDE.md), [contributor tasks](CONTRIBUTOR_TASKS.md).
