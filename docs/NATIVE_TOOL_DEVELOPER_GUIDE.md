# Native reconnaissance integration developer guide

Current status: **partial phase; genuine owned system-HTTPx acceptance passed**. Installed system executables are the standard approach; Docker is optional. This guide supersedes the [initial parser/import guide](archive/NATIVE_TOOL_DEVELOPER_GUIDE_INITIAL_2026-12-08.md).
See [actual evidence and limitations](PHASE16_NATIVE_TOOL_INTEGRATION.md).

## Extend existing interfaces

Use existing `CapabilityChoice`, `PlannerProposal`, `choices_for`, `PolicyEngine`,
`PlanningJournal`, `EngagementLoop`, ScopeAwareClient, database request observer,
ArtifactStore, EvidenceLedger and EngagementStore. Native metadata/parsers live
in `native_tools.py` / `native_parsers.py`; this is not another permission registry.
`native_inventory.py` connects output, evidence and choices to the existing loop.
No second database or evidence source of truth is permitted.

## Two execution contexts

Direct-host discovery and pinned help/version inspection remain separate from
network authority. `process_management.run_process` is bounded process management,
not a native network sandbox. The direct HTTPx owned-loopback contract is implemented in native_system.py; other system network contracts still require review.

The optional `native_host.py` path uses a local Docker engine and an immutable
preinstalled image. Its reviewed worker `native_host_entry.py` is mounted alone;
no repository/database/evidence/credential directory or Docker socket is mounted.
Runtime uses `--pull never`, network none, no ports/host namespaces, read-only
root, non-root UID, dropped capabilities, no-new-privileges, CPU/memory/process
limits and a private temporary filesystem. Cleanup must be confirmed by the
exact generated container identity, including timeout/cancel/protocol failures.
No tool, image or service is installed/started by production runtime.

The isolated worker's local HTTP proxy relays bounded stdin/stdout messages to
`NativeHTTPBroker`. The parent independently validates sequence, method, original
origin/exact HTTPx URL, frozen scope, active lifecycle, exact policy, request budget and limits,
then uses the production scope-aware client. Only HTTP GET/HEAD on observed
literal-address targets is implemented initially. HTTPS/CONNECT, credentials,
request bodies, arbitrary headers, other origins, providers and DNS are denied.
Native output is observed data; it never verifies a vulnerability.

This host has only deterministic verification in the current environment.
Do not claim genuine Docker/native acceptance or enable general live targets
until the required owned containment and actual-executable tests pass.

## Application and frozen policy configuration

`native_tools` is an optional app section. Each tool remains disabled by default;
settings include executable/SHA-256 for direct inspection, time/output limits,
and an independent `container_sha256` pin and request cap. The optional `host`
section has disabled-by-default enablement, immutable `image_id`, exact installed
Docker CLI path/hash and a reviewed local named-pipe/Unix-socket endpoint. Remote
Docker contexts, inherited proxies/credential helpers and implicit pulls are
not supported. Matching filenames/version banners alone never establish trust.

Live candidate choices additionally require the exact capability in the frozen
`execution_policy.native_tool_allowlist`. Its empty default serializes away to
preserve old scope/policy bytes and hashes. Do not borrow scanner, MCP or broad
passive permissions. Creating a new permitted test profile does not modify an
existing frozen run. Wrong activity classes, no target and zero-cost native
operations are rejected by the existing Policy Engine.

Example structure (replace every placeholder with reviewed identities; this is
not a usable authorization profile):

```yaml
native_tools:
  host:
    enabled: false
    image_id: null
    docker_sha256: null
  httpx:
    enabled: false
    container_sha256: null
    maximum_requests: 1
    timeout_seconds: 30
    maximum_output_bytes: 1000000
```

Executable resolution is an explicit operator path or system PATH (including Kali httpx-toolkit); no repository-managed `tools/native/<tool>/` fallback is shipped, and a bad explicit path never silently falls back. An `executable` setting may be an explicit path (authoritative) or a bare command name resolved from the host PATH, so an installed `nmap`-style tool is invoked directly rather than requiring a bundled copy. MCP stdio launchers likewise come from PATH or an operator-configured path/override. Direct status does not execute anything. `native host-status` explicitly inspects approved image/tool pins without target traffic. Core startup needs no Docker, WSL or scanner. Unsupported/missing integrations must leave independent work operational and expose a useful processing gap.

## Argument, parser and evidence contracts

Models select canonical targets plus an execution-context hash, not commands,
flags, output files or provider settings. That hash binds image, binary, worker
and frozen scope; recheck it against a claimed journal cycle at dispatch. Reuse
existing semantic fingerprints/recovery so an uncertain or completed operation
cannot be automatically replayed. No indefinite retries.

Parsers accept bounded JSONL/JSON and selected typed fields. Retain record-number
errors, empty and explicit failed/inconclusive observations; do not echo rejected
private payloads. Unknown output stays unsupported rather than invented. DNS
history is append-only; CNAME/address discovery never grants target permission.
Katana method/form observations do not authorize submissions. WAF fingerprints
are uncertain observations, not vulnerabilities or proof of security.

Original output and HTTP bodies are immutable, hashed and evidence-linked.
Offline imports cannot supply trusted execution metadata. Actual native results
record binary/version/image/context, cycle, status/duration, cleanup, request
count, HTTP evidence and parser receipts. Preserve already captured output after
pause/stop while deferring new projection/execution for review. Keep secrets,
query values and configured PII out of model projections and general logs.

## Provisioning and acceptance

`tools/qa/prepare_native_image.py` accepts already approved official HTTPx 1.9.0
Linux-amd64 ZIP, upstream checksum file and a local immutable official Python
base image ID. It validates archive hash, binary shape and retained license and
creates a minimal separate context. Its explicit `--build` uses local container
create with pull never, fixed installation setup, commit and scoped cleanup;
it never downloads, pulls, starts a daemon or edits production settings. Obtain
operator approval for missing inputs; do not install them automatically.

The existing `tools/qa/engagement_e2e.py --native-manifest ... --output NEW.json`
mode creates a temporary app/profile/database/evidence root, uses the actual
console and local Ollama, and requires native execution, actual HTTP evidence,
replan/stop, restart non-replay and scope denial. Mocked Docker/protocol tests do
not substitute for this run. Record excluded-target zero-traffic and direct
network-denial evidence before certifying containment.

Add positive, negative and failure tests for discovery/pins, installed version,
argv/frame validation, remote-daemon rejection, activity/policy scope, budgets,
output/timeouts, cancellation/cleanup, parsing, foreign evidence, pause/stop,
recovery and real owned execution. Preserve the full existing suite, historical
results, current model roles, schema history and AGPL licensing. Update the
feature register and phase evidence with the actual supported subset. DNSx,
Subfinder, Katana and WAFW00F still need their own reviewed runtime mappings;
never infer support from the HTTPx path.

## Approved local input preparation

The optional QA helper `tools/qa/provision_native_inputs.py` requires explicit
operator approval and fixed official release metadata. It is not called by core
startup or the planner. Keep hashes/licenses/provenance and separate WAFW00F
wheels from the core environment. Installed inputs stay disabled until an exact
frozen policy, reviewed runtime mapping and functional acceptance exist.

Managed WAFW00F discovery also checks the known isolated-environment
`Scripts/wafw00f.exe` (Windows) or `bin/wafw00f` layout. A bad explicit path still
never falls back. Pinned version/help probes use an empty temporary working/profile
directory and a minimal environment, excluding provider credentials and proxies.
This does not isolate target networking; retain the network-disabled host and
scoped broker requirements. For Python tools, a launcher hash alone does not pin
all executable code: review the wheel environment before enabling live dispatch.


## System executable integration (9 December 2026)

Use the host's installed executable through process_management.run_process with
shell=False, fixed reviewed argument arrays, bounded output/time and explicit
cancellation. NativeSystemHost demonstrates the owned HTTPx contract and feeds
the existing broker, policy, journal, evidence and engagement update path. Keep
binary/context pins and recheck identity; never infer authority from installation.
NativeReconService selects an explicitly enabled optional container only when
configured, otherwise its system mapping. Do not require Docker or port every
upstream tool to Windows. Unsupported platform/tool combinations stay optional.

Missing-tool advice belongs in native_installation.py. On Kali use verified apt
package names; HTTPx is httpx-toolkit. Other Debian derivatives must confirm
repository availability. Never invoke sudo, install automatically or fetch tool
weights from the planner. The native install command asks the operator to install
and optionally recheck; it does not run the displayed command.

A normal system subprocess does not inherit OS-level egress restrictions from
Python. Do not enable unreviewed unattended public modes. The current system
mapping is restricted to explicitly scoped literal loopback HTTP fixtures;
review provider/resolver/crawl/probe contracts independently for other mappings.
Keep observed outcomes, evidence references and canonical choices in model
context; audit hashes/receipt internals stay in SQLite. Bound terminal-decision
samples so replanning fits the existing model context without increasing VRAM.
