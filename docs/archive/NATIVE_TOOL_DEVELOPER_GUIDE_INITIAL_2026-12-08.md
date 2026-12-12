# Native reconnaissance integration developer guide

> **Historical snapshot (8 December 2026).** Superseded for resolution order by
> [NATIVE_TOOL_DEVELOPER_GUIDE.md](NATIVE_TOOL_DEVELOPER_GUIDE.md). Current runtime
> prefers a host-installed tool on `PATH` over a managed `tools/native/<tool>/`
> copy; see [installed system tools](POLICY_AS_ENABLER.md#installed-system-tools-are-the-default).

Phase 16 currently implements **discovery, parser and offline-import contracts**.
It does not implement authorized live native reconnaissance. See
[runtime integration status](PHASE16_NATIVE_TOOL_INTEGRATION.md) and the
[architecture audit](PHASE16_ARCHITECTURE_AUDIT.md).

## Existing interfaces to extend

| Concern | Interface |
| --- | --- |
| Application settings | `native_config.NativeToolSettings`, `NativeToolsConfig`, existing `AppConfig` |
| Metadata and identity | `native_tools.NativeContract`, `inspect_tool`, `binary_digest` |
| Proposed bounded argv | `native_tools.build_arguments` (offline previews only) |
| Process lifecycle | Existing `process_management.run_process` / `ProcessResult` |
| Structured parsing | `native_parsers.parse_output` / `ParseResult` |
| Offline provenance | `native_inventory.import_native_output` / `NativeImportResult` |
| Inventory | Existing `EngagementStore.admit_native_observation` |
| Planner availability | Existing `choices_for(..., native_service=...)` |
| Policy | Existing `PolicyEngine`; no native policy aliases have been added |
| Action reservation/recovery | Existing `operation_fingerprint`, `PlanningJournal` |
| Evidence | Existing `ArtifactStore`, `EvidenceRecord`, `EvidenceLedger` |

`CONTRACTS` is adapter metadata consumed by the existing planner path. It is not
another authorization registry. A registered parser is not a runnable action.
`NativeReconService.execute` currently records the existing policy decision and
refuses execution; do not remove that refusal without fulfilling the contracts below.

## Configuration

The optional `native_tools` section belongs to existing application YAML, not a
second policy file. Existing configurations work without it:

```yaml
native_tools:
  httpx:
    enabled: false
    executable: null
    sha256: null
    timeout_seconds: 30
    maximum_output_bytes: 1000000
```

The same fields apply independently to `subfinder`, `dnsx`, `katana`, `wafw00f`.
Unknown fields/extra arguments are rejected. Application enablement never grants
assessment permission. Frozen policy serialization and historical hashes are
unchanged. In particular, do not borrow `nmap`, MCP, validator or broad passive
switches to authorize new native capabilities implicitly.

Resolution precedence is explicit configured path (relative to application root
or absolute), `tools/native/<tool>/<tool>` (also `.exe` on Windows), then PATH.
A broken explicit setting does not fall back. Hash the resolved file; compare
an operator-reviewed SHA-256 before version/help probing. Do not infer trust
from a filename/version banner. A pin records identity, not proof of benign code.
`native status` does not execute anything; `native inspect TOOL --probe` may
execute version/help only after matching a pin. No dependencies or weights are
installed. Dependency and upstream-platform functional checks remain unverified.

## Invocation and scope acceptance

Never use a shell, concatenated command, model-provided executable, arbitrary
flag, plugin/config path, proxy, header, output path or provider secret. Build
argv from reviewed constants and strictly validated typed values. Temp files
must be adapter-owned and cleaned up; models must never select their paths.
DNSx preview requires a caller-owned absolute input file, but its resolver
is deliberately not claimed safe: live resolver configuration is still pending.
Subfinder provider invocation and WAFW00F probe/output invocation remain pending.
HTTPx/Katana arrays are unexecuted candidate previews, not supported installed
version claims. Do not call `run_process` with these previews against targets.

Before adding a live dispatcher, prove all of:

- Exact existing policy authorization and frozen scope, active lifecycle,
  proposal freshness, cancellation and remaining request/time budgets.
- Enforced outbound destinations including DNS, redirects, paths, ports,
  resolved-address changes, provider calls and child processes. Discovered
  output filtering, a pre-launch URL check, an argv scope expression and Python
  socket monkeypatches are insufficient.
- Isolation from inherited home/config files, proxy variables, credential stores,
  plugins, automatic updates and unreviewed upstream modes.
- Bounded capture, exit checking, explicit timeout/overflow/cancel statuses,
  process-tree termination and no unattended retry of an uncertain operation.
- Pin revalidation at dispatch, exact schema/version compatibility and same-run
  journal/evidence bindings. Changing executable identity must invalidate a choice.
- Owned fixtures with packet/request observations proving excluded destinations
  receive no traffic, and genuine executable + local Ollama selection/replan.

Windows direct-process termination in the shared runner is not a process-tree
sandbox. POSIX group handling does not certify every descendant/daemon behavior.
Do not claim that a caller-supplied boolean or new policy permission solves
these environment requirements. No WSL/Docker dependency may be imposed on core.

## Parser and evidence contract

Parsers accept at most 2 MB / 1,000 records by default. They normalize selected
fields and report malformed record numbers without echoing rejected payloads.
Empty output, explicit failure, uncertainty and malformed output are distinct.
Unknown missing metadata stays unknown. DNS history is append-only; addresses
and CNAMEs are independently classified and do not become authorized targets.
Katana's observed POST is discovery metadata, not permission to submit a form.
WAF fingerprints never become vulnerabilities or proof of target safety.

Original import bytes are immutable artifacts; evidence is marked
`restricted_unredacted`. Do not publish them. Only selected redacted fields
enter engagement/model projections; query values and configured PII patterns
are redacted. Imports have parser/input/content identities, same-assessment
evidence and an explicit `not_executed_by_prometheus` receipt. Re-importing exact
bytes is idempotent. Never relabel an offline import as a native execution.

Add tests for every contract, including malformed/nested output, bounds,
unsupported flags/version/platform, changed/missing binaries, independent
planning, scoped imports, historical DNS changes, foreign evidence, stopped
assessments and real harmless process timeout/cancellation. Genuine native-tool
acceptance is separate from mocked version responses and synthetic JSON.
Update the feature register and phase report with precise evidence and gaps.
