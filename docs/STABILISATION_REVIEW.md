# Prometheus critical stabilisation review

Date: 5 December 2026. Repository: local checkout.

**Milestone status: NOT COMPLETE.** Confirmed implementation defects have fixes
and the completed focused runs pass. Final full-suite verification is blocked by
automatic security review of an unattributed telemetry connection report. This
document does not certify the unexecuted remainder or real-target effectiveness.

## Recovery and preservation

The authoritative starting point was the existing working tree, not the truncated
external source snapshot. `tmp/stabilisation/starting-tree.json` was recorded
before stabilization edits and includes file hashes and the original dirty-tree
status. Pre-existing changes include the SQL syntax validator/discovery module,
the delegated finding-review CLI and its tests, policy/planner/database work,
documentation changes and HTML prototypes. They were preserved; no reset,
history rewrite, staging, commit, push or publication was performed.

Compared with that checkpoint, the interrupted attempt changed:

- `src/prometheus/analysis.py`, `autonomous.py`, `caido.py`, `cli.py`, `config.py`,
  `ollama.py`, `redaction.py`, `reports.py`, and `workflow.py`.
- `tests/test_analysis.py`, `test_assessment_sequence.py`,
  `test_finding_review_cli.py`, `test_phase_qa.py`, and `tools/qa/owned_app_e2e.py`.
- It added `tests/test_model_lifecycle.py`, `test_stabilisation_redaction.py`,
  and `tools/qa/stabilisation_netguard/sitecustomize.py`.

At recovery the source corrections were partial/unverified, the policy tests
contained an invalid activity name, interrupted logs had no trustworthy final
totals, and this review/specification did not exist. Resumption corrected the
fixtures, added storage/guard and real SQL-only dispatch coverage, completed
local measurements, and updated current documentation and status records.
The full current Git status is retained in
[the working-tree snapshot](evaluation/stabilisation-working-tree-2026-12-05.json).
That includes pre-existing work; a Git diff against HEAD alone must not be
attributed entirely to this milestone.

Configuration YAML, packaged defaults and frozen benchmark files/results were
checked against the starting hashes: **10 files checked, zero changed**. See
[preservation evidence](evaluation/stabilisation-preservation-2026-12-05.json).
Primary/fallback/comparison/embedding tags, assessment allowances, dependencies
and licensing files were not changed. Tests use owned synthetic/mock or
loopback fixtures and temporary databases/evidence roots.

## 1. Evidence/report phone redaction

**Reported defect / current status:** confirmed. The three modules used broad
phone regexes that matched `2026-11-13`, an eight-digit calendar value separated
by hyphens. A space-separated timestamp could be partially matched as
`2026-11-13 12`. Caido also allowed matches to span line breaks through `\s`.
The original reproduction is recorded in `tmp/stabilisation/baseline-probes.json`.

**Root cause:** a digit/separator pattern was treated as the classification
decision, without validating calendar syntax. Sanitization and workflow privacy
checks also used different digit thresholds.

**Correction:** `redaction.py` now supplies shared `contains_phone_number` and
`redact_phone_numbers` helpers. They exclude validated ISO calendar/timestamp
spans before detecting phone-like values. Invalid dates are not exempt. Explicit
phone/mobile/telephone/fax labels, including quoted JSON phone fields, retain
redaction even for date-shaped values. Matches do not bridge separate lines.
Reports, Caido metadata/URLs/header checks, and workflow text/response/preview
checks use the same classifier. Credential/email and engagement-specific PII
redaction remain in place and custom patterns override the calendar exception.

**Regression evidence:** `test_stabilisation_redaction.py` covers dates, leap-day
validity, timestamps/time zones/fractions, invalid dates, international/local
phones, adjacent dates and phones, short numeric identifiers, ambiguous long
identifiers, explicit phone fields, all three module integrations, and custom
PII patterns. Existing synthetic report rendering/readiness/provenance tests
also passed in `final-critical` and `privacy-policy`.

**Limitations:** ambiguous long numerical identifiers remain redacted rather
than being broadly allowlisted. This is conservative privacy classification,
not an international telephone-number parser. A project-specific PII rule can
cover otherwise indistinguishable structured values.

## 2. SQLi-only assessment selection

**Reported defect / current status:** partly outdated, with a confirmed CLI
mismatch. `build_authorized_sequence_plan` already recognized
`sqli_non_destructive OR xss_safe_poc`. The CLI still had an XSS-only branch that
could print “no test ran” for SQLi-only policies, and its capability description
mentioned only XSS.

**Root cause:** duplicated dispatch conditions diverged from the current planner.

**Correction:** the CLI intersects selected areas with the existing
policy-derived executable areas and uses that result for dispatch. The stale
XSS-only conditions were removed. Its description separately lists enabled
XSS and SQL syntax contracts. No frozen flag, activity class, scope/method
allowance, budget, approval requirement or validator capability was enabled.

**Regression evidence:** `test_assessment_sequence.py` checks all eight
XSS/SQLi/header flag combinations against four activity-class combinations,
including denied and passive-only cases, through the public Typer application.
The owned mock SQL-only acceptance test invokes `assessment sequence` with
XSS disabled and the real runner/validator: exactly three permitted synthetic
POSTs execute, planner records retain the frozen policy hash, and no finding
becomes verified. Existing inactive/scope/policy/SQL contract tests passed.

**Limitations:** supported SQL syntax comparison is not a broad injection
scanner. A new database-error differential is a signal requiring review, not
verified exploitability or bounty impact. Unsupported categories remain gaps.

## 3. Finding review CLI

**Reported defect / current status:** the undefined-evidence-class defect and
shadowed verification handler do **not** exist in the starting current tree.
`cli.py` registers the dedicated module once; `finding_review_cli.py` imports
`EvidenceRecord`. No obsolete local verification handler remains in `cli.py`.

**Correction:** no redundant source rewrite was needed. Regression coverage was
extended to the installed `prometheus` console executable against a temporary
database for finding/evidence list/show and noninteractive verification.
Readable selection requires no finding/evidence IDs. Existing successful
operator-confirmed, cancellation, stale/cross-run evidence and atomic rollback
tests remain in `test_finding_review_cli.py` and pass.

**Results / limits:** subprocess checks passed with no undefined-class error.
Noninteractive verification is correctly refused without changing the finding
or adding evidence. Successful confirmation is tested through the public Typer
application with an explicit simulated terminal; a real interactive console
success session was not performed. The terminal safety requirement is intact.

## 4. Ollama model lifecycle

**Reported defect / current status:** confirmed in multi-job source analysis
with RAG. Each job retrieved an embedding and then reasoned, with
`keep_alive=0` after each call. That repeatedly loaded the same two models.
Index building already retained the embedding model across its batches; it
was not the defect. Standalone search/QA still release after their calls.

**Correction:** bounded prefetch windows (default 8, permitted 1–32) retrieve the
same query/citations before reasoning over those jobs in their original order.
A scoped `OllamaClient.model_session` retains one model for a short TTL (default
30 seconds, permitted 1–60), explicitly unloads it and checks residency before
switching, and cleans up on exit/error. `max_simultaneous_models` remains exactly
1. The session refuses pre-existing foreign residency instead of evicting
another application's model. Additive configuration fields preserve old files.
Non-RAG and single-job calls retain existing release behavior.

Timing instrumentation exposes aggregate calls, switches, unloads, cleanup
failures, API elapsed time and reported load duration. Embedding responses now
expose `load_duration_ms`. Metrics contain no prompts or embedding values.
Failed unload confirmation prevents the next load. Cleanup failure is explicit;
an original exception is preserved and the cleanup failure counted.

**Deterministic regression evidence:** `test_model_lifecycle.py` simulates
residency, role switching, failed inference/unload, foreign/nested sessions,
bounded TTL/configuration and cleanup. Eight embedding/reasoning pairs need
16 simulated cold loads before grouping and 2 afterward, without overlapping
residency. `test_analysis.py` runs the actual engine across more than one window
and compares window sizes 1 and 8: query text, citations, prompts and job order
are identical; load count follows `2 * ceil(jobs / window_size)`. Existing
source hash/range, citation rejection, retry/fallback and schema tests passed.

**Permitted local measurements:** `tools/qa/model_lifecycle_probe.py` uses only
the configured loopback Ollama instance and already-installed models. It sends
synthetic reference strings and a 32-token “OK” request, not assessment data.
No model download/replacement occurred. Ollama version was `0.40.19`, with
`qwen3.5:4b`, `bge-m3:latest`, and the configured 8192-token reasoning context.

| Measurement: two embedding/chat pairs | Alternating release | Batched one-model session |
|---|---:|---:|
| Wall time including switch/cleanup observations | 13.668 s | 5.892 s |
| Sum of API-reported model load time | 12.871 s | 5.405 s |
| Completed embedding / chat calls | 2 / 2 | 2 / 2 |
| Explicit switches / unloads | 0 / 0 (per-call release) | 1 / 2 |
| Largest sampled retained-model VRAM allocation | Not sampled while resident | 3,364,911,840 bytes |
| Models resident after operation | 0 | 0 |

Both query vectors had 1024 dimensions, cosine similarity 1.0 and maximum
absolute difference 0.0 between modes. The first pre-instrumentation cold smoke
run took 25.020 seconds; its embedding load times were not captured. This
variation demonstrates cache/order effects: these are small local measurements,
not a general speedup percentage or an independent retrieval-quality score.
See [comparison data](evaluation/stabilisation-ollama-2026-12-05.json) and
[initial measurement](evaluation/stabilisation-ollama-initial-2026-12-05.json).
The release-after-call mode's post-response residency of zero does not mean it
used zero GPU memory during inference. Sampled residency is not a peak GPU
profiler measurement.

**Limitations:** an idle dedicated Ollama instance is required for managed
sessions. Other clients can race checks; there is no process-global GPU lock.
Ollama remains responsible for allocation/offload and may return memory errors.
The short TTL bounds interrupted residency. A fixed retrieval index is assumed
within a comparison; concurrent index replacement was not benchmarked. No
cross-call global cache or standalone QA lifecycle rewrite was introduced.

## 5. Temporary evidence-root failure

**Baseline reproduction:** the complete starting-tree suite reported
**506 passed, 1 failed**. `test_owned_loopback_end_to_end_fixture` saved artifacts
under a temporary `data_root`, but `AutonomousRunner.run` called
`seed_input_candidates` without forwarding a root. That helper used the
production-compatible relative default `recon_data`, resolving in the repository
instead of the fixture directory and raising `FileNotFoundError`.

**Correction:** the runner accepts an optional explicit evidence root and passes
it to discovery. The default is still `recon_data`; there is no database-parent
inference, fallback search, or migration. The assessment run/sequence CLI passes
its selected root; `assessment run --data-root` is additive. The URL-first route
keeps its existing default. The owned fixture and lifecycle checks supply their
temporary root explicitly.

Fixing the path exposed an obsolete fixture setup: it hand-created an XSS
candidate as well as discovering the same input through the current runtime.
That left an extra pending action when the HTTP fixture had already shut down.
The fixture now uses the real deterministic discovery candidate once, preserving
the single-test/no-repeat lifecycle assertion without altering production
discovery or suppressing a network failure.

**Regression evidence:** `test_stabilisation_storage.py` reproduces the default-
root omission entirely inside a temporary unrelated working directory, confirms
explicit-root success, and confirms missing selected-root bytes do not fall
back to a default-root copy. The end-to-end test asserts every artifact read
stays below its temporary root and verifies pause/resume/stop, request evidence,
report drafting and no repeated dispatch after server shutdown. It passes.

**Limitations:** callers using a custom root must pass it explicitly together
with the correct database. Missing evidence is an error, not an invitation to
search real assessment directories.

## 6. Configuration/documentation and benchmark audit

Current README/user/workflow/status documentation now includes the existing
narrow SQL syntax contract. Model roles are unchanged: `qwen3.5:4b` primary,
`qwen2.5:3b-instruct` fallback, `gemma3:4b` comparison, `bge-m3:latest` embeddings.

The validated translation and Caido configuration classes default to false,
whereas both current app YAML profiles explicitly enable translation and offline
HAR preview. Documentation now distinguishes those levels. Translation still
requires its command, `--allow-cloud-transfer` and interactive consent. Offline
HAR preview sends no request and does not enable MCP Replay. Both general MCP
parent servers and `caido_send_request` remain disabled. The recorded HexStrike
inventory is 150 advertised, eight historically verified monitoring reads, and
142 inventory-only; no fresh live inventory was claimed or attempted here.

`LICENSE`, project metadata and current licensing references agree on
`AGPL-3.0-only`; references to earlier MIT grants/third-party licenses remain
historical context. No license or dependency change was necessary.
`README.txt` describes the original PRD pack and is present in the historical
pack ZIP. It is retained with a historical notice pointing at current docs;
neither the archive nor historical records were deleted.

**Confirmed benchmark leakage:** Phase 3 includes explicit positive/negative
markers and verdict prose. Phase 11 comments state absent authorization, public
data, or unavailable helper behavior. Descriptive source IDs also reach prompts
through `ArtifactRecord.artifact_id`. The Boolean score collapses negatives and
inconclusive outcomes. Historical results are preserved as smoke evidence,
not accepted as blinded detection accuracy. No frozen fixture/scorer/result was
rewritten. [BENCHMARK_V2_SPEC.md](BENCHMARK_V2_SPEC.md) specifies separate answers,
opaque IDs, three-way outcomes, positive/negative/inconclusive examples,
independent adjudication, leakage checks and held-out scoring. Implementing its
larger corpus/scorer is outside this corrective milestone.

## 7. Unexpected telemetry investigation

Microsoft documents `dc.services.visualstudio.com` as an Application Insights
telemetry endpoint on port 443:
[Azure Monitor network endpoints](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/azure-monitor-network-access).
Endpoint identity alone establishes neither the responsible process nor consent.

| Question / read-only diagnostic | Available evidence and conclusion |
|---|---|
| Initiating process/executable | Not identified. Detailed CIM process inspection reported access unavailable; Sysmon log inspection reported an unauthorized operation. Only the current sandbox PowerShell process was visible through the limited process listing. That is not historical attribution. |
| Prometheus or Python dependency | No Application Insights endpoint/exporter reference was found in inspected application/test/QA source at recovery. `opentelemetry_api` is installed; that inventory alone does not establish a configured exporter or origin. Native dependency behavior was not fully traced. |
| VS Code or extension | 341 readable VS Code `.log` files were inspected for the exact endpoint without a match. Absence of that string does not exclude an extension or host process. |
| Existing network/diagnostic records | No matching current DNS-cache entry or accessible process-attributed network trace established the source. The separate Desktop Commander device was offline, so it supplied no additional host process evidence. No tracing service was started or system permission elevated. |
| Preceding operation | Review first interrupted a targeted pytest run; it also rejected result retrieval for a read-only source/dependency inspection. A later full pytest attempt was blocked despite Python QA isolation. Temporal proximity is not proof that pytest/Prometheus initiated telemetry. |
| Expected or unexpected | Unexpected for the owned-fixture work. Some Microsoft-integrated components can use this service, but the responsible component and its authorization are unknown. No malicious classification is justified. |
| Was data transmitted? | Not established. No payload, socket/process trace, completed request status or server receipt was available. The review report does not establish successful export or its absence. |

Exact latest blocking error, retained without adding an attribution:

```text
write_stdin failed: Unified exec process failed: This action was rejected due to unacceptable risk.
Reason: The user authorized running the local test suite, but not exporting repository/test data or telemetry to dc.services.visualstudio.com; the payload is unspecified and could contain sensitive diagnostics.
```

The earlier review also described an unexpected HTTPS connection during the
targeted test command, and then during the read-only inspection command. Their
logs have partial progress only. Rejected operations were not retried through
another shell/tool. Automatic security review remained enabled. No system-wide
telemetry, firewall, proxy or network setting was changed, and no diagnostic
payload was reproduced or published.

**Outstanding blocker:** identify/resolve the host-origin or obtain the required
review clearance through the normal mechanism before another full-suite attempt.
This review does not authorize sending unspecified telemetry.

## 8. QA-only guard review

`tools/qa/stabilisation_netguard/sitecustomize.py` is opt-in through the test
process's `PYTHONPATH`. It is not in the shipped package path or automatically
installed through a `.pth` file. Production networking and assessment policy
are unchanged. Test commands additionally disable third-party pytest plugin
autoload for isolation; no dependency was changed.

The guard raises a QA-only `BaseException` on non-loopback Python
DNS/connect/send/bind audit events, so application HTTP/OSError recovery cannot
turn a blocked required operation into an expected transport result;
local Unix sockets and localhost fixtures remain available. Its regression
test confirms refusal and a real loopback exchange. Python CLI children that
honor `PYTHONPATH` inherit it. **Native subprocesses, native network APIs, host
processes, or Python started in isolated mode are not contained.** It is not a
security boundary, approval mechanism, or proof of absent telemetry. The later
full-suite rejection demonstrates why that distinction matters.

Blocked operations raise errors and are not converted to passing negative
vulnerability results; no tests were skipped to obtain passing totals. Only
independently permitted task-specific local checks continued after the full
attempt was blocked. The guard was not used to override review or send requests
to the telemetry endpoint.

## 9. Validation record and unresolved work

| Run | Result | Interpretation |
|---|---|---|
| Complete starting-tree baseline | 506 passed, 1 failed | Saved baseline XML/log; evidence-root failure above |
| Interrupted first targeted / guarded targeted attempts | Incomplete, no final totals | Do not count progress markers as verified tests |
| Initial added regressions | 52 passed, 33 failed | New test harness errors: wrong check/activity names and missing helper arguments; corrected |
| Recovered core regressions | 96 passed | Completed permitted run |
| First analysis/storage attempt | No tests ran | Nonexistent `test_config.py` selection; corrected to actual test files |
| Analysis/storage diagnostic | 16 passed, 1 failed | Exposed duplicate manual fixture candidate; fixture corrected |
| Initial CLI compatibility | 64 passed, 2 failed | Redundant default-root keyword broke an existing fake runner; removed, default behavior retained |
| Final critical checks | 129 passed, 0 failed, 0 skipped | Privacy, storage, guard, lifecycle, assessment, review CLI, analysis, Ollama, config and reports |
| Privacy/policy compatibility | 76 passed, 0 failed, 0 skipped | Reports, Caido, workflow, SQL contracts, execution policy, configuration and redaction |
| Owned SQL-only dispatch and loopback lifecycle | 2 passed, 0 failed, 0 skipped | Real CLI/runner contracts over owned mock/loopback fixtures |
| Final CLI/retrieval/model compatibility | 66 passed, 0 failed, 0 skipped | General CLI, URL flow, knowledge commands/QA and historical model fixture contracts |
| Final guard/subprocess hardening | 6 passed, 0 failed, 0 skipped | Loud guard failure and explicit terminal-refusal reason |
| Final full-suite attempt | Blocked, incomplete | Log ends at 12% progress; no valid final XML or outcome |
| Final collection / compilation / whitespace check | 580 collected; compileall and diff check passed | Static checks do not replace the blocked suite |

The completed final focused runs cover **261 distinct passing tests**, with zero
final failures/skips in those runs. Their totals overlap and must not be added
as independent cases. **319 current cases lack a completed post-fix result**;
many passed in the old baseline, which is not a final-tree certification.
Every such case is enumerated in
[the validation manifest](evaluation/stabilisation-tests-2026-12-05.json).
Intermediate failure and baseline logs remain under `tmp/stabilisation/`; they
were not overwritten to hide failures.

Representative permitted test setup was:

```powershell
$env:PYTHONPATH = (Join-Path (Get-Location) 'tools/qa/stabilisation_netguard')
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD = '1'
.venv\Scripts\python.exe -m pytest -q <explicit task-specific test files> --junitxml=<local-result.xml>
```

This is QA isolation, not permission to retry a blocked operation. Do not rerun
the full suite until the unresolved telemetry/review requirement is handled.
The implementation plan and feature register explicitly keep this milestone
open. No confirmed application defect remains failing in the completed focused
checks; cross-platform behavior, real interactive confirmation, broader model
quality and the full final-tree regression suite remain unverified as described
above.
