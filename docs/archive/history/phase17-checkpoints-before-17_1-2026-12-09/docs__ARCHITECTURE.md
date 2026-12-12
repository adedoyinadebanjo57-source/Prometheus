# Prometheus architecture

Prometheus is a Python CLI (`prometheus`) for local, operator-controlled assessment work. This guide describes the code that exists, not every capability requested in [PRD.md](../PRD.md). The concise [feature register](FEATURE_STATUS.md) marks the boundary between working, restricted, and planned features.

```mermaid
flowchart LR
    Operator --> CLI[Typer CLI]
    CLI --> Config[Pydantic app and program config]
    Config --> Snapshot[Frozen scope and policy hashes]
    CLI --> DB[(SQLite metadata)]
    CLI --> Crawl[ReconCrawler]
    Crawl --> Client[ScopeAwareClient]
    Client --> Target[Authorized target]
    Crawl --> Store[ArtifactStore]
    Store --> DB
    CLI --> Analysis[AnalysisEngine]
    Analysis --> Skills[Markdown skillfiles]
    Analysis --> Knowledge[KnowledgeService and Qdrant]
    Analysis --> Ollama[Ollama HTTP API]
    Analysis --> Findings[Finding and evidence ledgers]
    CLI --> Workflow[ApprovalWorkflow and PolicyEngine]
    Workflow --> Client
    Workflow --> Gateway[MCPGateway]
    Gateway --> Caido[Caido MCP]
    Gateway --> HexStrike[HexStrike MCP]
    Findings --> Reports[ReportService]
    DB --> Reports
```

The arrows indicate code paths, not permission to contact a target. Every target action needs an active assessment and deterministic checks. Ollama output and retrieved documents are advisory data: retrieved documents cannot call the network client or a tool, and model-proposed calls are dispatched only after the Policy Engine authorizes them.

## Entry points and configuration

`pyproject.toml` maps the sole command to `prometheus.cli:run`; `src/prometheus/__main__.py` supports `python -m prometheus`. `cli.py` groups commands for program profiles, assessments, recon, analysis, knowledge, MCP, evidence, findings, workflow, and reports. `config.py` validates app and program YAML into Pydantic contracts; duplicate YAML keys and inconsistent scope or policy values fail validation. `platform_runtime.py` locates optional executables and the writable application root. The packaged defaults under `src/prometheus/defaults/` allow installed/bundled use outside the repository. Secrets come from environment variables or an ignored local `.env`, never sample YAML.

## Assessment lifecycle

`program_setup.py` can create a passive, URL-derived profile after the operator cites a written source. Complex programs use an explicit YAML profile. `scope.py` normalizes the URL and freezes the program and policy hashes in a `RunScopeSnapshot`; `database.py` records the run and its state. The operator confirms the displayed hashes before activation. Pause, resume, and stop are explicit database transitions. Editing the profile does not expand an existing frozen run.

`crawler.py` queues bounded URLs, extracts endpoints with `extraction.py`, and writes raw bytes through `storage.py` while recording SQLite metadata. `network.py` checks DNS, host, scheme, port, path, redirects, rate, request budget, response size, content type, and stop conditions. `providers.py` holds configured search/GitHub adapters; search results are references, not in-scope assets by themselves.

`analysis.py` verifies artifact hashes, selects source chunks, loads matching `skills/*.md` through `skills.py`, optionally retrieves cited RAG context, and calls `ollama.py`. It validates the model's structured response against `models.py`; a failure is recorded as a model failure, never a negative test. `evidence.py` binds claims to exact source ranges and artifact hashes. `findings.py` persists candidates and controlled lifecycle transitions. A candidate is not a verified vulnerability.

`autonomous.py` currently selects only source-grounded XSS candidates with a query parameter and a policy-enabled inert-marker validator. `workflow.py` proposes and executes through `policy.py` and `validators.py`; the scope-aware client remains the network boundary. `mcp_gateway.py` discovers server schemas, pins approved tool contracts, checks the active policy and records dispatch outcomes. Caido Replay was demonstrated on owned localhost; eight selected HexStrike monitoring reads were demonstrated on loopback. Broad advertised tool coverage is not implemented. `reports.py` drafts evidence-linked Markdown and JSON, checks freshness, requires operator sign-off, and exports locally. No bounty-platform submission exists.

## Actual data flow

```mermaid
sequenceDiagram
    actor User
    participant CLI
    participant DB as SQLite
    participant Net as ScopeAwareClient
    participant Store as Raw artifact store
    participant AI as AnalysisEngine/Ollama
    participant Policy as PolicyEngine
    participant Report as ReportService
    User->>CLI: Review program and confirm hashes
    CLI->>DB: Activate frozen assessment
    CLI->>Net: Bounded in-scope recon request
    Net->>DB: Request and scope decision
    Net-->>Store: Response bytes
    Store->>DB: Artifact hash and reference
    CLI->>AI: Analyze saved artifact
    AI->>DB: Candidate, model status, cited evidence
    CLI->>Policy: Propose supported validation
    Policy-->>CLI: Allow or block with reason
    opt Allowed and supported
        CLI->>Net: Bounded validation request
        Net->>DB: Decision, request and result
    end
    User->>Report: Review finding and sign off
    Report->>DB: Local report state and provenance
```

This is a supported path, not a guarantee of finding a vulnerability. The simple `recon run --target` route defaults to passive collection, and can run only the explicitly selected, policy-enabled native header-observation and inert-marker XSS checks after successful analysis. It does not enable MCP tools. The full vision includes more validators, tool mappings, formats, and model training; those are tracked in [ROADMAP.md](../ROADMAP.md).

## Persistence and boundaries

`database.py` owns SQLite migrations and transactions. `ArtifactStore` keeps raw response bytes immutable; transformed copies use separate paths. The knowledge library uses a separate local Qdrant index and provenance metadata. `run_overview.py` reads metadata for the human-readable `results` command without loading raw responses. `release_management.py` handles local backup, restore, export, and deletion. Redaction precedes prompts and report output; the operator still must review external-provider data transfer and final exports. See [privacy](PRIVACY_AND_DATA.md) and [assessment workflow](ASSESSMENT_WORKFLOW.md).


## Persistent engagement and AI planning checkpoint — 5 December 2026

The opt-in `assessment investigate` workflow and `--ai-planner` on existing
assessment run/sequence commands connect scoped observations, local model
proposals, deterministic validation and result-driven replanning.
`engagement_state.py` projects existing records; schema 28 adds only
`engagement_inventory` and `ai_planning_cycles`. Existing runs, findings,
evidence, workflows and Gateway executions remain canonical.

A model can select only an exact reviewed choice. `AutonomousRunner` executes
selected native findings through the existing workflow; selected fixed-argument
monitoring operations use `MCPGateway`. A proposal is journaled before dispatch,
and semantic fingerprints plus existing execution ledgers prevent automatic
replay after interruption. Existing lifecycle and frozen policy checks remain
authoritative. Source analysis still uses the existing AnalysisEngine/RAG path;
no arbitrary tool, shell or filesystem access was introduced.

The 5 December acceptance interruption below was subsequently resolved by the
[verified Phase 15 Windows runtime milestone](PHASE15_RUNTIME_ACCEPTANCE.md).
This does not certify wider autonomous vulnerability discovery. See also
[the state/AI integration record](ENGAGEMENT_STATE_AND_AI_PLANNER.md)
for schemas, bounds, CLI use, recovery, test results and outstanding blockers.

## Phase 16 optional native reconnaissance contracts

`native_config.py` extends existing app configuration without changing frozen
assessment policy. `native_tools.py` supplies tool/parser metadata and approved
identity inspection to the existing planner capability path. It creates no
second authorization registry. `native_parsers.py` normalizes bounded JSONL/JSON;
`native_inventory.py` imports explicit operator-supplied bytes through existing
ArtifactStore/EvidenceLedger and EngagementStore. Provenance clearly says
`not_executed_by_prometheus`; external observations confer no target authority.

`native_cli.py` registers diagnostics and offline import commands. The existing
process runner now bounds combined output as well as time/cancellation. This
runner is not a native-network sandbox. No approved external egress host or
exact native frozen-policy mapping exists, so no native executable action is
exposed to the model or target dispatcher. Independent existing actions remain
available. See the [audit](PHASE16_ARCHITECTURE_AUDIT.md) and
[actual scope/status](PHASE16_NATIVE_TOOL_INTEGRATION.md).

## Native verification subsystem

`prometheus.verification` gives every skillfile one deterministic presence/absence
contract without opening a second, unbounded request path:

- `contracts.py` maps each skill id to one validator id, action class, request
  planner kind and the authorized inputs the class needs.
- `planner.py` emits bounded `ProbeRequest` values only. It never sends traffic.
- `evaluators.py` turns observations into `vulnerable`, `not_vulnerable`,
  `inconclusive` or `blocked`. It never calls the network and never promotes
  model output into a verdict.
- `engine.py` resolves identities and the callback from environment variables,
  checks the class switches, calls `PolicyEngine` for every request, dispatches
  through `ScopeAwareClient.probe_request`, polls the operator-owned callback,
  and then evaluates.
- `probe_contracts.py` is the hard ceiling: permitted methods per validator,
  allowlisted headers, bounded bodies and sensitive-header redaction.

The frozen `ExecutionPolicyConfig` model is unchanged, so existing scope and
policy hashes remain valid. Native verification is enabled by the existing
`tools.low_impact_validation` switch (or a class-specific vulnerability switch)
plus the per-skill app configuration. Identity and callback credentials come
from environment variables and are redacted from audit events. State-changing,
metacharacter, destructive and active-XSS probes each require a separate
explicit switch; destructive probes additionally require an owned private-lab
host. A missing input returns `blocked` with the exact requirement.

`verification/cli.py` registers `prometheus verify list` and
`prometheus verify run`. The CLI never auto-creates a finding: a verdict is
advisory evidence for the existing human review path.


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


Native input preparation is explicitly operator-approved QA work, separate from
assessment networking. It retrieves fixed official releases with bounded
hash/license verification and stages optional tools under ignored `tools/native`.
WAFW00F uses a separate wheel-locked environment; core dependencies are unchanged.
Metadata probes use temporary empty profiles/minimal environments; managed
WAFW00F discovery checks known Scripts/bin layouts. These do not replace outbound
containment or frozen authorization. Current 813-test regression passed, but
real Docker/native/Ollama acceptance remains blocked by normal runner permission
denial. No production native switch is enabled. See the current Phase 16 report.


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
