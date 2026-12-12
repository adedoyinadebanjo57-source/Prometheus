# Phase 15 — planner runtime acceptance

Checkpoint: 8 December 2026. **IMPLEMENTED — NOT FULLY VERIFIED.**
Five confirmed runtime/diagnostic defects were corrected with focused regression
coverage. Mandatory real-model/owned-application acceptance and broader regression
verification remain blocked by automatic execution review. Mock results do not
close those gates.

## Starting implementation and recovery

The existing schema-28 engagement inventory, strict proposals, cycle journal,
native workflow, Gateway and CLI were retained. The starting tree already had
operator edits in AGENTS, PRD, plan, README and MCP/architecture documentation.
Those edits were preserved. The starting checkpoint and hashes are in
`tmp/phase15-2026-12-08/starting-tree.json`.

Reviewed components: `engagement_state`, `engagement_schema`, `engagement_planner`,
`engagement_journal`, `engagement_loop`, `engagement_cli`, `autonomous`,
`autonomous_planner`, `analysis`, `ollama`, `mcp_gateway`, `policy`, `scope`,
`workflow`, `database`, `evidence`, and `tools/qa/engagement_e2e.py`, together with
the requested product, plan, feature, benchmark and stabilization records.

Read-only inspection of the retained 5 December synthetic acceptance database
found one run, three requests, one candidate, one evidence record, one `planned`
cycle, no model-response metadata/proposal and zero native planner steps. The
reason was still `Awaiting local model proposal`. This establishes where the
durable record stops; it does not prove that an API call never began or that a
validator failed. No historical database was migrated, recovered or replayed.

## Confirmed defects and corrections

| Defect | Reproduction and correction | Regression |
| --- | --- | --- |
| Invalid structured output copied into diagnostics | An extra response field appeared in Pydantic's exception text and cycle reason. Schema failures now retain a generic diagnostic and response hash, without copying invalid response fields. | `test_invalid_model_output_is_not_copied_into_diagnostic_reason` |
| Failed MCP execution lost its planning-cycle link | Gateway timeout/failure rows existed, but the cycle's execution link was empty and failed dispatched calls were not counted. Gateway errors now carry the exact execution ID; the journal validates and binds it. Dispatched failures count as attempts and remain non-replayable. | `test_gateway_failure_keeps_exact_execution_link_and_prevents_replay` (timeout/failure) |
| Private tool error text copied into the Gateway error summary | The controlled exception included a synthetic private output marker. The persisted failure summary now contains the exception category and a fixed message. | Same failure regression |
| Model cleanup failure absent from persistent operator status | A failed unload raised an error but left no engagement gap. The existing model session is still authoritative; the loop additionally records an explicit `model_cleanup` gap and propagates the failure. | `test_model_cleanup_failure_is_a_persistent_operator_gap` |
| Acceptance output could overwrite historical results | Existing result paths were overwritten at completion. The harness now reserves a fresh output with exclusive creation before model/server operations. It also checkpoints stage start/PID/duration and streams console output to its retained local log. | `test_acceptance_refuses_to_overwrite_historical_output_before_starting_server` |

The first four regression cases failed before corrections; the output-preservation
case also failed before its correction. Their XML/log artifacts are retained.
No evidence establishes that these defects caused the review interruptions.

Changed source: `engagement_loop.py`, `engagement_journal.py`,
`engagement_cli.py`, `mcp_gateway.py`, and the existing acceptance harness.
New tests: `tests/test_phase15_runtime.py`. No dependencies, model assignments,
assessment permissions, schema version or license were changed.

## Workflow visibility and state

```mermaid
flowchart TD
    A["Observe saved engagement"] --> B["Analyse bounded context"]
    B --> C["Propose with local model"]
    C --> D["Validate canonical choice and policy"]
    D --> E["Execute existing contract"]
    E --> F["Record outcome and evidence"]
    F --> G["Refresh and replan"]
    G --> B
```

Bounded local events identify run, cycle, stage, capability, status, error category,
duration and evidence references in the existing response-metadata JSON column.
At most 32 events are retained per cycle. Diagnostic events do not contain prompts,
arguments or response bodies, and no network exporter was introduced. Response
timings/token counts are merged with these events rather than overwriting them.
Actual recorded executions and policy decisions remain in the existing ledgers.

`assessment investigate` reports discovery and planning progress. `assessment state`
now lists action capabilities, completion/block/review/pending counts, result
reasons, cycle decisions and open hypotheses. A completed request is explicitly
distinguished from a safe target or a verified finding. No internal ID is required
for the latest assessment view.

Existing focused engagement tests cover persistence/reopening, stable identities,
idempotency, normalization, policy/scope binding, evidence, semantic duplicates,
paused recovery, stopped assessments, missing evidence and unsupported categories.
Additional Phase 15 tests cover database-lock rollback, rejection of foreign-run
evidence, model read timeout with session cleanup, and private-content-free local
stage events. Temporary databases and mock transports were used; real assessment
evidence was not modified. There is no additional database or migration.

## Native validators and MCP

| Contract | Completed deterministic verification | Remaining boundary |
| --- | --- | --- |
| Header observation | Canonical selection, one HEAD, evidence/cycle/step persistence and no duplicate dispatch | New real-console/model-driven owned acceptance unverified |
| Inert-marker XSS | Existing actual runner over controlled HTTP transport; feedback, evidence and non-replay; local stage events | No new real-model proposal or demonstrated vulnerability impact |
| SQL syntax comparison | Three fixed requests, negative differential recorded with other techniques explicitly untested, evidence and duplicate prevention | New public CLI SQLi-only policy combination verification was in the blocked compatibility group; historical fix is not newly certified |
| Eight existing monitoring tools | Each mapped through actual Gateway checks, fixed arguments, pinned synthetic schemas, result parser, evidence, feedback and duplicate prevention | Connectors were simulated; no fresh live HexStrike backend verification or new tool activation |

The eight monitoring names remain `server_health`, `get_cache_stats`,
`get_telemetry`, `display_system_metrics`, `error_handling_statistics`,
`get_live_dashboard`, `get_process_dashboard`, and `list_active_processes`.
No other MCP or vulnerability category was made executable.

## Real Ollama observations and acceptance boundary

Permitted read-only API checks reached the configured
`http://localhost:11434`; the service reported version `0.40.21`.
`qwen3.5:4b` and `bge-m3:latest` were both installed. `/api/ps` reported no
resident models at that check. These observations establish service/model
availability, not successful inference or measured GPU inference memory.

The existing acceptance script now also prepares eight synthetic real-model
scenarios via `--planner-scenarios`: registered opportunity, unavailable
capability, insufficient context, no supported action, completed action,
negative observation, inconclusive observation and untrusted source instructions.
This mode has no target dispatch and cannot substitute for the console acceptance.
Its execution was rejected by automatic review. The retained result is only an
incomplete checkpoint; **zero completed proposals, schema-compliance scores or
scenario-behavior conclusions are established**. Do not classify the unexecuted
scenarios as model failures. The new scenario mode itself remains live-unverified.

The full owned-console acceptance was not retried after that rejection. Its
mandatory sequence—real proposal, permitted validator, HTTP evidence, refresh,
subsequent real model decision, restart non-replay and report draft—remains
unverified as one integrated execution. No completed Phase 15 report draft or
end-to-end performance result is claimed.

The existing single-model sessions, foreign-residency checks, finite keep-alive,
explicit unload, context limits and bounded retrieval remain. No model download,
replacement, cloud inference, foreign-model eviction or new GPU requirement was
introduced. A dedicated idle Ollama instance is still required.

## Execution-review and telemetry investigation

**The established event is an automatic tool-execution review rejection.** It is
not an HTTP rejection from Microsoft, and it is not independently captured proof
of a socket attempt, completed connection, packet-level block or successful data
transmission. Review reported a potential/unexpected external transfer whose
payload was unknown. A false positive or host-origin event cannot be ruled in or
out from the accessible evidence.

Microsoft lists `dc.services.visualstudio.com` as an Application Insights
telemetry ingestion host on port 443 in its
[network endpoint documentation](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/azure-monitor-network-access).
That service identity does not identify the initiating executable or consent.
The current Phase 15 rejections did not name an exact endpoint and cannot be
assumed to concern the same host as the historical stabilization error.

| Diagnostic | Result and limit |
| --- | --- |
| Prometheus/source search | No endpoint or Application Insights exporter reference in inspected application source. The exact hostname appears in the guard's synthetic negative test. |
| Dependency declarations | `pyproject.toml` declares no Application Insights exporter. Installed `opentelemetry-api` 1.45.2 alone establishes no exporter configuration or responsible process. Native/transitive/host components were not fully traced. |
| Journal diagnostics | SQLite writes and bounded local metadata; no Microsoft/network export in that module. This does not prove the entire process/environment cannot emit telemetry. |
| Guard test | Calls `_local_only(event, args)` with synthetic arguments. The hostname case performs no DNS resolution or network connection. The later loopback exchange is a separate owned fixture. |
| Host process/network diagnostics | Selected process listing gave no attributable process; TCP diagnostics raised `MethodInvocationException`. Neither supplies historical attribution. |
| Available logs | Exact-host search found no match in 416 VS Code logs or six Ollama logs. Absence does not exclude those components. No sensitive log payloads are included here. |
| Transmission | No process-attributed socket trace, request payload, completed HTTP result or server receipt available; unknown. |

Exact current rejection reasons:

```text
The user authorized local regression testing, but this execution unexpectedly triggers HTTPS telemetry to an untrusted Microsoft endpoint with unknown repository/environment payload; disclosure was not explicitly authorized.

The requested local planner-scenario run is authorized, but it again triggers unexpected HTTPS telemetry to an untrusted endpoint with unknown payload; the added diagnostics do not establish what data would be disclosed or authorize that disclosure.
```

Both occurred while retrieving results through `write_stdin`, whose error was
`Unified exec process failed: This action was rejected due to unacceptable risk.`
Neither operation was retried. The full suite and owned acceptance were not
redirected through another tool, shell or environment. Automatic review, system
firewall and telemetry settings were not disabled or changed. QA isolation remains
opt-in Python test hygiene; it does not contain native/host networking or clear
an approval requirement. No repository/evidence export was authorized here.

## Runtime performance

No complete Phase 15 real-model workflow measurement exists. Assessment/recon
duration, inference/load time, GPU memory, real planning iterations, successful
structured proposals and real duplicate-prevention counts remain unmeasured.
New stage checkpoints and Ollama timing fields prepare those measurements; test
wall times and mock model behavior are not production performance results.

For historical context only, the preserved two-case stabilization experiment
reported 13.668 seconds for alternating release and 5.892 seconds for batched
single-model residency with different, 32-token smoke prompts. Those are not
Phase 15 before/after planner results and do not establish a new improvement.

## Regression accounting and compatibility

[The validation manifest](evaluation/phase15-validation-2026-12-08.json) retains
per-run counts and every unexecuted case; artifacts are under
`tmp/phase15-2026-12-08/`. No historical evaluation was overwritten.

| Run | Passed | Failed | Skipped | Interpretation |
| --- | ---: | ---: | ---: | --- |
| Engagement starting baseline | 50 | 0 | 0 | Completed |
| New defect reproductions | 0 | 4 | 0 | Confirmed pre-correction failures |
| First corrected engagement/runtime group | 54 | 0 | 0 | Completed; overlaps baseline |
| Output-preservation reproduction | 0 | 1 | 0 | Confirmed pre-correction failure |
| Focused runtime expansion | 14 | 0 | 0 | Completed; overlaps later run |
| Native-contract expansion | 16 | 2 | 0 | New test fixture used a nonexistent column; corrected to canonical JSON storage |
| Final resumed runtime checks | 18 | 0 | 0 | Completed after final source correction |
| Broader compatibility | — | — | — | Review rejected; no final XML/result |
| Combined runtime check interrupted by operator | — | — | — | No completed result; not counted |
| Real synthetic model scenarios | — | — | — | Review rejected; no inference result |

Current collection: **648 tests**. Completed Phase 15 runs executed **68 distinct
tests**: their latest observed outcomes are **68 passed, zero failed, zero
skipped**. **580 cases have no completed Phase 15 execution result.** The 50
existing engagement cases last passed before the final diagnostic-event change;
only the final 18-test run verifies the final source tree directly. A full-tree
regression pass is not established. Do not sum overlapping group totals.

Compilation and `git diff --check` passed. No configured linter/type-checker gate
was found in `pyproject.toml`; none was installed. Protected-file comparison
found zero changes among 29 selected config/policy/model/schema/evidence/license/
historical evaluation files. Existing scope and execution controls were retained.

Execution evidence is Windows/Python 3.14 only. Static review retained native
`Path` operations and platform-specific console suffix selection without WSL;
Linux/macOS execution and their subprocess/temp-directory behavior were not
verified. No cross-platform acceptance claim is made.

## Exit gate and authorized next step

Status remains **IMPLEMENTED — NOT FULLY VERIFIED**. No confirmed defect remains
failing in the completed final focused checks, but the broader regression gate,
real schema/proposal behavior, live cleanup/performance and actual console-driven
owned acceptance remain open. No autonomous vulnerability-discovery claim is made.

Resolve the reported transfer/review requirement through the normal review
process using process-attributed diagnostics and explicit, understood data flow.
Do not authorize an unspecified payload or disable review merely to run tests.
After clearance, use fresh result paths with the existing harness and configured
models; complete the required owned acceptance and applicable/full regressions.
Preserve these partial records and all historical evidence.


## Identified shell telemetry and approved remediation — 8 December 2026

Follow-up investigation found an active Application Insights client in the
command runner's bundled PowerShell 7.7.0, targeting
`https://dc.services.visualstudio.com/v2/track`. Read-only inspection showed
`CanSendTelemetry=true`, a present telemetry client and startup-event flag 1,
with `POWERSHELL_TELEMETRY_OPTOUT` unset. This identifies a current configured
emitter matching the historical endpoint; it does not prove successful
transmission or attribute every historical rejection to that process.

Microsoft documents that PowerShell's telemetry opt-out must be set before
process startup. A controlled diagnostic child with the flag already set
reported `CanSendTelemetry=false` and no telemetry client. This probe performed
no assessment or blocked test.

With explicit operator approval, the single setting
`shell_environment_policy.set.POWERSHELL_TELEMETRY_OPTOUT = "1"` was added to
the Codex user configuration file. A full parsed-config comparison confirmed
that this was the only semantic change. The setting targets Codex-launched
shells; no Windows-wide/user-wide telemetry, firewall, assessment permission or
automatic review setting was changed. It does not belong in Prometheus runtime
code or its finding/evidence database.

**Activation remains pending:** the current normal command runner still showed
the flag unset and its client enabled after editing the file. Restart Codex to
reload its shell configuration; verify the flag and disabled telemetry in that
normal runner before requesting normal review of the rejected tests. Do not
substitute a different shell/tool or inject an opt-out only inside an
already-started PowerShell process and claim the runner is fixed.

No rejected test or real-model acceptance was retried during this remediation.
The milestone remains **IMPLEMENTED — NOT FULLY VERIFIED**. Evidence:
[approved remediation record](evaluation/phase15-powershell-telemetry-remediation-2026-12-08.json).
