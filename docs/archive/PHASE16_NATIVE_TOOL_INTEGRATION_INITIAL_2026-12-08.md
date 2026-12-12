# Phase 16 — native reconnaissance integration

Date: 8 December 2026. Status: **PARTIALLY IMPLEMENTED**.

Phase 15's Windows 651-test checkpoint is preserved. This phase adds optional
tool identity inspection, reviewed parser metadata, bounded process capture,
offline evidence ingestion, inventory projection and unavailable-capability
reporting through the existing planner. **No native target operation has been
executed, enabled or certified.** Mandatory real-native/AI acceptance and
enforceable outbound scope remain open.

## Architecture and components

The [audit](PHASE16_ARCHITECTURE_AUDIT.md) lists reused interfaces and missing
contracts. `native_config.py`, `native_tools.py`, `native_parsers.py`,
`native_inventory.py` and `native_cli.py` separate settings, identity/contracts,
parsing, persistence and user interface. The existing process manager, config,
CLI registration, EngagementStore and planning choice builder are extended.
SQLite schema remains 28. No secondary policy, execution database, evidence
ledger, AI engine or MCP replacement exists. No dependency was introduced.

Offline input → bounded parser → immutable artifact + restricted evidence →
scope classification → existing asset/endpoint/observation projection. Invalid
records create processing gaps. This is not an executed assessment action.

## Tool inventory and capability dispositions

Checked normal PATH, application-managed `tools/native/`, standard current-user
Go `bin`, project virtual-environment scripts and known vendor environment
scripts. This is a resolution inventory, not a scan of every disk directory.
No selected upstream tool was found. No version was invented or binary installed.

| Tool / stable descriptor | Installed / version | Adapter and registration | Live verification |
| --- | --- | --- | --- |
| Subfinder / `subfinder_discovery_v1` | Not resolved / unknown | JSONL hostname/source parser registered; provider invocation pending | Unverified; provider authorization and egress pending |
| DNSx / `dnsx_records_v1` | Not resolved / unknown | JSONL A/AAAA/CNAME/status parser registered; argv preview only | Unverified; controlled resolver and request accounting pending |
| ProjectDiscovery HTTPx / `httpx_metadata_v1` | Not resolved / unknown | JSONL service parser registered; argv preview only | Unverified; independent HTTP/DNS containment pending |
| Katana / `katana_endpoints_v1` | Not resolved / unknown | JSONL request/endpoint/source parser registered; argv preview only | Unverified; crawler request and destination controls pending |
| WAFW00F / `wafw00f_observation_v1` | Not resolved / unknown | Selected JSON array parser registered; live probe contract pending | Unverified; probe behavior and egress pending |

The Python HTTPX 0.28.1 console entry point (`httpx:main`) exists in the project
environment; it is not ProjectDiscovery HTTPx. It was not used as a native
reconnaissance executable. Missing tools do not prevent core startup.

`adapter_available` means these metadata/parser interfaces exist; `registered`
means their descriptors are known to the existing choice path. Neither means
executable or verified. Installation, identity/version, settings validity,
adapter platform targeting, invocation support, dependencies, temporary failure,
policy permission and functional verification are reported separately.
All `execution_available` / `functionally_verified` values are false.

## Official sources and supported formats

- [Subfinder](https://github.com/projectdiscovery/subfinder): JSONL hosts and sources;
  providers can disclose the queried domain to third parties.
- [DNSx](https://docs.projectdiscovery.io/opensource/dnsx/usage): JSONL A/AAAA/CNAME,
  resolver and response status; upstream defaults include public resolvers.
- [HTTPx](https://docs.projectdiscovery.io/opensource/httpx/usage): selected JSONL
  URL/input/status/type/title/server/technology/redirect metadata.
- [Katana](https://github.com/projectdiscovery/katana): selected JSONL
  `request.endpoint`, method, source and tag; links/parameters are observations.
- [WAFW00F](https://github.com/EnableSecurity/wafw00f): selected JSON array
  URL/detected/firewall fields. Unknown fingerprint does not confirm a vendor.

These are synthetic parser contracts based on official documentation, not
claims of full output compatibility with a currently installed release. Extra
upstream fields are not copied indiscriminately. Unsupported/malformed records
create explicit gaps. Actual invocation/output samples must be pinned before
live support; this phase has no installed-version compatibility certificate.

## Configuration, execution and scope

`native_tools` is optional in existing app YAML. Each tool has independent
disabled-by-default settings, executable, SHA-256, timeout and capture limits.
The Phase 16 changes do not alter existing assessment permission/default/hash fields.
Separately arriving verification-subsystem, policy, network, configuration and
skill edits were detected and preserved; they are not attributed to this native-tool work. New identifiers have
no policy switch: the existing Policy Engine denies them. `enabled: true` does
not make them runnable. No aliases borrow existing scanner/validator permissions.

Version/help probes require an explicitly reviewed matching binary pin. Identity
is recorded before and after the bounded probe. No target probe occurs during
status or reasoning. PATH substitution cannot silently become an approved
binary; installed matching filenames are untrusted until pinned. Hash pinning
does not establish binary safety, interpreter/dependency identity or complete
TOCTOU prevention; those are dispatch review requirements.

Shared process execution uses explicit argv, shell=False, DEVNULL stdin,
timeout/cancellation, bounded combined stdout/stderr and explicit overflow/
incomplete capture flags. Windows only terminates the direct process today;
it is not an outbound or descendant sandbox. No tool invocation contract is
accepted on that basis. Output filtering does not enforce outbound scope.

Class B removal criteria owned by Phase 16: exact backwards-compatible frozen
policy mapping, installed-version pins, inherited config isolation, enforced
DNS/IP/port/host/path/redirect/provider boundaries, request budget accounting,
and verified process-tree termination. Class C: genuine owned native executable
plus Ollama selection/evidence/replan/restart acceptance, observed excluded
destinations receiving zero traffic, and platform-specific executions.
No false isolation certificate or operator flag bypasses these gaps.

## Persistence, privacy and error handling

Offline imports require a matching active frozen assessment and in-scope
originating input. The exact bounded bytes are immutable artifacts, hashed and
linked to the existing EvidenceLedger as restricted/unredacted operator-supplied
output. The ledger does not assert the originating tool actually ran. Receipts
record parser version, policy identity, input/content hashes, accepted/excluded/
malformed/duplicate counts and `not_executed_by_prometheus`.

In-scope URLs may enter existing endpoint projections; out-of-scope discoveries
remain excluded metadata and never seed endpoints. Query values and configured
PII patterns are redacted before model-visible projection. DNS answers are
historical observations, not pinned connections or new authority; address/CNAME
checks retain explicit excluded/unverified destination labels. There is no
automatic finding creation or verification. WAF absence is not a vulnerability.
Re-import uses stable evidence identities and does not duplicate observations;
partial import recovery is an idempotent re-import, not uncertain tool replay.

Parser errors, empty results and connection-failure metadata remain distinct.
Diagnostics omit raw rejected content and arbitrary private exception payloads.
Import failures return a nonzero CLI exit. No failure is interpreted as target
security or asset absence. Existing native/MCP actions remain independent.

## Planner and CLI

Existing `PlannerProposal`, canonical choice validation, policy, lifecycle,
semantic fingerprints, journal and loop remain authoritative. Native readiness
adds processing gaps when explicitly configured; it emits **no** native choices
until execution requirements are met. A model cannot select a missing tool or
invent its arguments. Import observations are available to normal planning
context but confer no new execution authority. Genuine native selection and
post-native replanning remain unverified.

```text
prometheus native status
prometheus native status --json
prometheus native inspect httpx
prometheus native inspect httpx --probe
prometheus native import-output --tool katana --input OUTPUT.jsonl --target https://app.example.test/ --database TEMP_ASSESSMENT.sqlite3 --data-root TEMP_EVIDENCE
```

`--probe` is version/help only after provenance review/pinning. The last command
is an explicit offline import into an already active assessment, not permission
to contact the sample hostname. No new native target-execution command exists.

## Verification and performance

The complete normal-runner regression finished successfully; final accounting
and retained evidence are recorded below. A pre-canonical-fix full run passed 700 tests
in 267.98 s. It is retained as a checkpoint, not substituted for the final tree. Early focused run: 37 passed; integration run:
69 passed; expanded focused checkpoint: 82 passed in 25.99 s. After fixing canonical
hostname identity, 83 focused cases passed in 15.44 s. These overlap and must
not be summed. A prior expanded run had 81 passes/1 failure: its CLI fixture
used inconsistent copied program/policy request limits; the fixture was corrected
without weakening production validation. A later test-first regression exposed
case/trailing-dot differences producing duplicate import evidence IDs; identity
now hashes the canonical input and that regression passes. Initial test-first missing-module
failures and a command naming nonexistent `tests/test_config.py` are retained.

Real executions in this phase are harmless local Python child-process tests
for argv, cancellation, timeout, exit codes and output bounds. Tool version/help
success, wrong-package and failure paths use deterministic mock responses.
Native reconnaissance executions: **zero**. Native+AI acceptance: **not run**
because no reviewed tool and no enforceable native outbound host were available.
No fresh Ollama benchmark or native inference/assessment speedup is claimed.

Windows/Python 3.14 is the actual host test target. The code uses pathlib and
portable argument arrays and targets Windows/Linux/macOS; no native Linux/macOS
execution occurred. Other Unix hosts remain unverified/unavailable as appropriate.
WSL/Docker are not required for core. See the [developer guide](NATIVE_TOOL_DEVELOPER_GUIDE.md)
for exact extension and acceptance requirements. Stop at this partial exit gate;
do not expand validators, install scanners or begin an unrelated milestone.


## Final engineering evidence — current combined working tree

| Final Windows regression | Actual result |
| --- | ---: |
| Collected (fresh post-run inventory) | 769 |
| Distinct executed / passed | 769 / 769 |
| Failed / errors / skipped | 0 / 0 / 0 |
| Pytest cases not executed / blocked | 0 / 0 |
| Duration | 300.55 s |
| Historical Phase 15 test identities present | 651 / 651 |
| New Phase 16 test cases | 50 |
| Other separately added test cases | 68 |
| Genuine selected native recon executions | 0 |
| Native + Ollama end-to-end demonstration | Not executed: dependency/contract blocked |

The latter acceptance blocker is not a skipped/passing pytest case. Native
execution is missing implementation, not merely a missing test certificate.
The final run's 769 unique XML identities exactly match a fresh post-run
collection. The 193 recorded source/test/configuration/skill inputs were
unchanged from the in-run snapshot through that collection. All their recorded
modification times predate creation of the final run log; timing is supporting
diagnostic evidence, not a substitute for the hash checks.

Separately arriving edits added a verification subsystem and changed
policy/network code, application configuration, tests and skillfiles between
phase start and the final runner. These were preserved; this report does not
attribute that development to Phase 16 or expand this phase's native permissions.
The current full-suite outcome includes those tests. Earlier 700-test and
focused runs are retained, with no overlapping totals summed as distinct tests.

Exact normal-runner command:

```powershell
$env:PYTHONPATH = (Join-Path (Get-Location) 'tools/qa/stabilisation_netguard')
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD = '1'
.venv\Scripts\python.exe -m pytest -q --junitxml=tmp/phase16-2026-12-08/full-suite-final.xml
```

This uses the existing test-only guard/plugin isolation; it changes no firewall,
telemetry, sandbox protection or production networking. No rejected operation
was rerouted. A fresh `--collect-only -q` measured 769 tests in 0.68 s. AST syntax
and document-link checks passed. No lint/type checker is configured in the
project gate; none was installed or claimed to pass. `git diff --check` passed
(after fixing extra final blank lines in edited documentation). No files were
staged or committed by this work.

[Machine-readable manifest](evaluation/phase16-native-tool-integration-2026-12-08.json)
contains test counts, input hashes, tool inventory, scope limitations and evidence
hashes. XML, logs, initial expected failures, intermediate corrected failures,
collection and integrity snapshots are under `tmp/phase16-2026-12-08/`.

**Exit status: PARTIALLY IMPLEMENTED.** Discovery, parsers, offline provenance,
readiness and regression verification are present. The reviewed native binaries,
authorized live dispatcher, enforceable external scope/request/process controls
and genuine native+AI owned acceptance remain Phase 16 work. Do not represent
this checkpoint as live native reconnaissance or a completed Phase 16 milestone.
