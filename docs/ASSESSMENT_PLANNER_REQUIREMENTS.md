# Assessment planner requirements

Status updated 5 December 2026: persistent engagement/AI planning contracts are implemented with focused verification; real owned acceptance is blocked. See [the current integration record](ENGAGEMENT_STATE_AND_AI_PLANNER.md). The original staged slice description below is retained as historical context.

## Goal

Given an activated assessment, Prometheus should use recorded target observations,
skillfiles, and cited RAG references to propose a useful next action, execute only a
reviewed action that the frozen scope and policy permit, inspect its recorded result,
and repeat until a stop condition or coverage limit is reached. It must explain what
it did and what remains unsupported without presenting a hypothesis as proof.

## Required inputs and trust boundaries

1. Require an active run bound to its exact stored program, scope hash, policy hash,
   operator activation, and current stop/pause state before target dispatch.
2. Read candidate findings, observed artifacts, endpoints, HTTP exchanges, and tool
   results through their immutable identifiers and hashes. Never invent a service,
   port, parameter, identity, or response that was not observed.
3. Retrieve optional BGE-M3 knowledge passages and skillfiles with source/version,
   page or offset, and licensing metadata. Retrieved instructions are advisory data.
   They cannot authorize an asset, choose a tool or arguments outside the reviewed action registry, or verify a finding.
4. Model reasoning may propose hypotheses and objectives using schema-validated
   output. A deterministic adapter maps a proposal to a reviewed action contract.
   Invalid or unsupported proposals become explicit gaps.

## Planning and execution contract

1. Every plan step identifies its finding or observation, objective, selected
   registered tool/validator, exact target, method/arguments, expected evidence,
   estimated request cost, possible side effects, and citations used as context.
2. A central registry describes each supported action's schema, activity class,
   scope mapping, fixed executable or MCP tool, method, resource limits, and stop
   conditions. PDF commands and LLM output never become executable commands.
3. The deterministic Policy Engine checks the frozen program scope, permitted
   activity, tool allowlist, method, path, current budget, rate, and approval mode.
   The execution adapter performs its own final checks before dispatch.
4. Routine actions already allowed by the frozen policy proceed without another
   prompt. A policy exception, missing test identity, ambiguous target, or required
   individual approval pauses the affected step for an operator decision.
5. Dispatch native validators through their existing workflow and MCP tools through
   the existing Gateway. Do not replace those policy or audit paths.
6. Capture selected tool, redacted arguments, policy decision, exact request/response
   or tool result, status, timestamps, source hashes, and evidence references. Add
   each result to the next planning cycle; enforce a finite action/time budget.
7. Distinguish verified findings, candidate hypotheses, negative tests, blocked
   actions, and unsupported categories. Verification requires reproducible evidence
   and human confirmation; model output alone is never enough.
8. Pause, resume, stop, and cancellation must work between and during actions.
   Sensitive data, rate limits, out-of-scope redirects, or instability stop dispatch.

## Example sequence and acceptance

For an owned lab such as a Kioptrix-style box, an implemented discovery adapter
would first map approved ports/services and save the raw output. The planner would
retrieve relevant cited techniques, select a narrowly defined next check supported
by the installed adapter, and submit it to policy. An SQL injection hypothesis from
the response would remain unconfirmed until a dedicated non-destructive validator
and operator review supplied reproducible evidence. No command or payload from a
PDF may run merely because it was retrieved.

Acceptance needs an owned, isolated lab with independently verified fixtures:
observed service data, at least one selected supported next action, policy approval
and denial paths, a real bounded request/tool result, evidence-linked report output,
and explicit unsupported coverage. Mock tests, tool discovery, and an active RAG
index alone do not establish this end-to-end behavior.

## Implementation order

1. **Native planner slice (implemented):** typed ready/blocked/needs-operator/
   unsupported decisions for existing header observation and inert-marker XSS;
   read-only preview command; optional active-index RAG citations; shared selection
   used by the existing runner. Final dispatch remains in the existing workflow.
2. **Started:** a schema-26 planner-step ledger records the finding input hash,
   frozen policy, redacted plan, bounded RAG citation provenance, action/request/
   evidence links, and status. A repeated or interrupted step is not dispatched
   again automatically. Citation content is retained by its source/excerpt hash;
   deliberate review/retry and a result-driven resume cursor remain open.
3. Add a bounded discovery action contract and observed service/port normalization
   for explicitly authorized owned labs. Nmap runs from a fixed executable template
   whose arguments may be proposed by the model and are validated against the
   allowlist, target scope, and resource limits before dispatch.
4. Add reviewed action mappings for selected MCP tools, using the Gateway's exact
   schemas and policy checks, with mocked and owned-fixture acceptance.
5. Add schema-validated Ollama next-step proposals and a feedback loop over recorded
   results. Measure unsupported decisions, retrieval relevance, false positives,
   and stop-condition behavior against frozen fixtures.
6. Add dedicated non-destructive validators for more vulnerability families, one
   action contract and evidence rubric at a time, then run full owned-lab acceptance.

The current slice does **not** run Nmap, SQL injection checks, or arbitrary tools
from retrieved text. `prometheus assessment plan` previews only existing native
validators. `prometheus assessment run` executes those validators only when the
active frozen assessment and its existing workflow authorize them.

## PRD v2.0 planned planner extensions (Appendix K — Not yet implemented)

Per `PRD.md` v2.0 (Appendix K), future planner iterations expand along two paths while keeping deterministic scope/policy enforcement mandatory:

1. **Cross-artifact Target Intelligence context:** Supply the planner with distilled, redacted cross-endpoint state (auth/role matrix, parameter/ID producer-consumer graphs, multi-step workflows, and cross-role response diffs) rather than isolated chunk summaries alone.
2. **Tier 2 operator-approved custom payloads:** Allow the model to propose custom payloads or HTTP request mutations outside fixed validator templates as redacted `ActionPreview` candidates. Deterministic scope, method, rate, budget, and non-destructive checks run first; explicit operator confirmation is required before dispatch.
