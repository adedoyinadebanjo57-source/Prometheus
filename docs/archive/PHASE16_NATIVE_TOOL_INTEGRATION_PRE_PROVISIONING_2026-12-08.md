# Phase 16 — native reconnaissance integration

Updated 8 December 2026. **PARTIALLY IMPLEMENTED — real native acceptance blocked.**

The operator requested completion after the initial 769-test checkpoint. The
remaining HTTPx dispatcher, exact policy permission and optional isolated host
are now implemented and deterministically tested. Genuine container/tool/Ollama
acceptance has not run, and the other four native tools remain parser/metadata
integrations without reviewed live execution mappings. This is not a complete
Phase 16 or a live reconnaissance certification.

## A. Implementation and reused components

New completion modules are `native_broker.py` (strict HTTP relay), `native_host.py`
(local immutable Docker host), and `native_host_entry.py` (standalone Linux
worker). Existing `native_inventory.py`, `native_config.py`, `native_cli.py`,
`process_management.py`, `config.py`, `policy.py`, `engagement_planner.py`,
`engagement_loop.py` and `engagement_cli.py` connect them to the current app.
`tools/qa/prepare_native_image.py` prepares an image from approved local inputs;
`tools/qa/engagement_e2e.py` has an explicit `--native-manifest` mode. New safety
coverage is in `tests/test_native_execution.py`.

The existing CapabilityChoice/PlannerProposal contracts, PolicyEngine,
RunScopeSnapshot, ScopeAwareClient, database request observer, ArtifactStore,
EvidenceLedger, EngagementStore and PlanningJournal remain authoritative.
There is no secondary policy system, database, evidence ledger or AI engine.
SQLite remains schema 28. No Python dependency, license or model assignment changed.

## B. Native tool inventory

| Tool | Direct-host discovery | Implemented adapter | Live verification |
| --- | --- | --- | --- |
| Subfinder | Not found in reviewed locations | JSONL hosts/sources, identity inspection | Provider execution unavailable; no live provider calls |
| DNSx | Not found in reviewed locations | JSONL A/AAAA/CNAME/status, identity inspection | UDP/resolver execution unavailable |
| ProjectDiscovery HTTPx | Not found in reviewed locations | JSONL HTTP observations plus isolated-host dispatcher | Installed image/version and genuine execution unverified |
| Katana | Not found in reviewed locations | JSONL endpoints/method/source relationships | Live crawler execution unavailable |
| WAFW00F | Not found in reviewed locations | Selected JSON WAF observations | Live detector/probe contract unavailable |

Python HTTPX launchers are a different product and were not used as the native
HTTPx binary. No missing native tool was installed. Docker CLI is installed;
the operator reported the engine running, but this Codex task cannot access its
local named pipe. Its image inventory is therefore unknown, not proven empty.

Candidate upstream releases reviewed from official release pages: HTTPx 1.9.0,
DNSx 1.3.1, Katana 1.8.0, Subfinder 2.17.0, WAFW00F 2.4.2. These are candidate
provisioning versions, not observed installed versions. Runtime requires actual
hash/version/help checks. No archive checksum or image digest was invented.

## C. AI and policy integration

Native policy is an additive exact `execution_policy.native_tool_allowlist`.
When empty it is omitted from serialization. The saved pre-change default
policy/program bytes and hashes still match; historical policies gain no native
permission. Unknown/duplicate IDs, wrong activity classes, missing targets and
zero-cost native operations are rejected. Broad passive/validator switches do
not authorize native tools. No production profile was enabled or rewritten.

HTTPx choices require explicit app enablement, a pinned local image, Docker CLI
and tool binary pins, successful version/help inspection, an observed HTTP
literal-address endpoint, the exact frozen capability permission and remaining
budgets. Canonical arguments contain only target plus execution-context hash.
The context binds image, executable, reviewed worker and frozen scope identities.
The model cannot select executables, flags, files or transport settings.

Existing proposal validation, freshness, semantic fingerprints, journal claim,
interruption recovery and lifecycle checks precede dispatch. Deterministic
feedback/restart tests passed; genuine model selection/execution/replan remains
blocked. Other native capabilities remain unavailable, rather than being
silently mapped to unrelated permissions.

## D. Execution and scope architecture

The optional tool container uses an explicitly local Docker transport and an
immutable preinstalled image ID. Runtime never pulls images or starts services.
It uses network none, no ports, no Docker socket, no host namespaces, a read-only
root, a non-root UID, dropped capabilities, no-new-privileges, bounded memory,
CPU/processes and a private bounded temporary filesystem. Only a snapshot of the
reviewed entry script is mounted read-only; no repository data, database,
credentials or assessment directory is mounted. Private IPC is not sent to
container log drivers.

A loopback proxy inside that otherwise disconnected container exchanges bounded
stdin/stdout frames with the parent. The parent permits only HTTP GET/HEAD to
the exact selected canonical URL, validates it against frozen scope, and uses the
existing ScopeAwareClient for DNS pinning, redirects, rate/byte/request limits,
stop conditions and actual request logging. CONNECT, HTTPS, changed origins,
credentials, bodies, arbitrary headers and out-of-scope paths are rejected.
This is a narrow HTTP literal-address contract. It does not implement general
HTTPS reconnaissance, provider discovery, UDP DNS or arbitrary crawling.

The shared process runner now has bounded protocol input/output, explicit
callback failures, deadlines and cancellation. Container cleanup is checked
separately by generated job identity; uncertain cleanup is a failed outcome.
A pause/stop cancels further native requests. Already captured output may still
be preserved after interruption without granting another dispatch.

These are implemented controls with deterministic tests. Their genuine Docker
behavior, native invocation and negative-network acceptance remain unverified
because normal Docker access was denied. A flag or mock is not a containment
certificate. Direct-host target execution remains unavailable.

## E. Persistence and provenance

Original output and brokered HTTP bodies use the immutable artifact/evidence
systems. Actual native receipts identify binary/version/image/context, cycle,
duration, status, cleanup and request count and link the HTTP response evidence.
An imported file cannot supply execution metadata or relabel itself as a live
execution. Offline imports retain their explicit unverified provenance.

Only selected redacted fields enter normalized assets/endpoints/observations.
Excluded discoveries never seed executable targets. DNS history is preserved;
addresses/CNAMEs are observations, not additional authorization. Native failures,
timeouts, malformed output and empty observations are distinct and never prove
that an asset is absent or secure. No native observation creates a verified
finding. Equivalent hostname spelling now shares one canonical import identity.

## F. Verification and performance

The earlier checkpoint passed 769 tests in 300.55 s and remains preserved in
[the initial report](PHASE16_NATIVE_TOOL_INTEGRATION_INITIAL_2026-12-08.md) and
[its manifest](evaluation/phase16-native-tool-integration-2026-12-08.json).
The first completion focused run passed 132 tests in 29.81 s; the later safety
checkpoint passed 134 in 58.12 s. These include real harmless
Python child processes, mocked Docker protocol/identity checks, actual application
loop tests with mocked transport, policy and negative broker cases. These are
not upstream native-tool executions and overlapping totals are not added.

The complete current suite passed **791 tests in 297.31 s** with zero failures,
errors, skips, unexecuted or blocked pytest cases. Fresh collection measured
791 tests in 0.66 s and matched every unique XML test identity. All prior 769
test identities remain present. The new native completion module contributes
22 cases; native-related tests total 72, not overlapping-group sums.
The 197 recorded runtime inputs remained unchanged throughout the final run
and collection. Exact-URL target enforcement and cleanup checks are included
in that final suite. [Final manifest](evaluation/phase16-execution-completion-2026-12-08.json)
records inputs, model settings, host denial and evidence hashes; detailed logs
and XML remain under `tmp/phase16-completion-2026-12-08/`. No native inference/assessment speedup or cross-platform runtime result
is claimed. Windows/Python 3.14.6 is the exercised host; native Linux/macOS and
the Linux worker inside a genuine Docker container have not been executed here.
The native bundle builder explicitly includes the standalone worker as data;
that packaging declaration was syntax-checked, but no new bundle was built.

## G. Exact execution-review blocker and required next step

After the operator reported Docker running, the normal runner returned:

```text
permission denied while trying to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine
```

The normal read-only escalation request was rejected before execution:

```text
approval policy is Granular(GranularApprovalConfig { sandbox_approval: false, rules: false, skill_approval: false, request_permissions: false, mcp_elicitations: true }); reject command — you cannot ask for escalated permissions if the approval policy is Granular(GranularApprovalConfig { sandbox_approval: false, rules: false, skill_approval: false, request_permissions: false, mcp_elicitations: true })
```

An earlier read-only WSL inventory returned `Wsl/E_ACCESSDENIED`. It was not
retried through another mechanism. No ACL, firewall, telemetry or sandbox
protection was changed. No remote agent or alternate executor was used for the
denied Docker operation. Independently permitted code/tests continued.

To run genuine acceptance, reopen/reconnect this task in an environment whose
normal execution permissions authorize the local Docker engine. The original
instructions prohibit automatic tool installation: approval is also needed for
provisioning the official HTTPx archive/checksums and official Python base image,
unless reviewed local copies are supplied. The preparation helper takes only
approved local inputs, checks archive SHA-256 and license, constructs a minimal
image from a local immutable base without pulls, and writes a separate test
manifest. It changes no production config. Then run the existing harness:

```text
python tools/qa/engagement_e2e.py --native-manifest APPROVED_MANIFEST.json --output NEW_ACCEPTANCE.json
```

No completed native/Ollama acceptance exists yet. DNSx, provider discovery and
Katana/WAFW00F also require their own reviewed runtime mappings and fixtures;
these remain Phase 16 gaps. Do not report the overall phase complete.

## H. Operator and contributor documentation

`prometheus native status` performs local discovery; `native host-status`
inspects explicitly pinned host inputs without target traffic; `native
import-output` retains offline import behavior. See
[developer guidance](NATIVE_TOOL_DEVELOPER_GUIDE.md),
[architecture audit](PHASE16_ARCHITECTURE_AUDIT.md), and
[the execution completion plan](PHASE16_EXECUTION_COMPLETION_PLAN.md).


## Final completion checkpoint

**PARTIALLY IMPLEMENTED.** HTTPx's candidate isolated execution path, exact
native permissions, scope broker, canonical dispatch, actual HTTP/output/stderr
evidence capture and feedback/recovery integration are implemented and covered
by deterministic tests. The normal runner completed the full 791-test suite.
This does not close the denied real-container/native/Ollama acceptance or the
other four runtime adapter gaps.

No production assessment permission/configuration was changed. Default frozen
policy/program serialization and hashes were checked against saved pre-change
values; current model roles remain Qwen/BGE. No native binary/image was
downloaded, installed or executed. No host ACL/firewall/telemetry/sandbox setting,
license or dependency changed. No source was staged, committed, pushed or
published. Optional future native binaries are ignored by Git.

[Provisioning/access request](PHASE16_PROVISIONING_REQUEST.md) identifies the
concrete missing inputs and normal authorization prerequisite. Source is ready
for that next verification step; chat approval cannot override disabled sandbox
escalation. Do not replace the mandatory genuine run with mocked results or
claim the overall phase complete.
