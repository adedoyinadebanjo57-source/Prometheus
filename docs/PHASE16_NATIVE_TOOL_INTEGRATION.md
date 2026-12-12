# Phase 16 native tool integration — system executable approach

Updated 9 December 2026. Overall status: **PARTIALLY IMPLEMENTED**.

**Source-only delivery update (10 December 2026):** The previously staged
`tools/native` binaries and `tools/vendor/hexstrike` toolchain/environments have
been removed from this checkout. Native commands now resolve from the host `PATH`
or an explicit operator path; no repository-managed binary fallback is used.
The installation and test records below document historical Windows staging and
do not imply those files are still present or required on Kali.

Prometheus now prefers tools already installed on the host and invokes reviewed
operations with ordinary subprocess calls. It does not require every tool on
Windows or require Docker/WSL for native integration. Missing tools receive
platform-aware installation advice and an optional operator prompt. No installer,
privilege escalation or package download runs automatically.

The real owned HTTPx + local Qwen demonstration completed through `prometheus.exe`
using the installed Windows executable, with no Docker image or container. Its
machine-local acceptance log is not included in the public source archive.
The final full suite passed **834 of 834 tests** in 296.62 s, with zero failures, errors or skips. Fresh collection matched every XML identity; 218 recorded inputs remained stable. [Verification manifest](evaluation/phase16-system-tools-2026-12-09.json).

## A. Implementation and components reused

New modules: `native_system.py` (installed executable runner using the shared
bounded process interface), `native_installation.py` (installation advice only).
New tests: `test_native_system.py`. Updated discovery/CLI, NativeReconService,
execution provenance, planner context projection and the existing acceptance
harness. The existing optional container path is retained for explicit use.

The Capability Registry, PlannerProposal, PolicyEngine, frozen scope snapshots,
ScopeAwareClient, request accounting, PlanningJournal, semantic fingerprints,
EvidenceLedger, ArtifactStore and schema-28 EngagementStore remain authoritative.
No replacement engine, database, shell-command generator or permission system.
No production profile, configured model assignment or core dependency changed.

## B. System tool inventory and installation

| Tool | Previously verified Windows version | Native integration now | Remaining execution coverage |
| --- | --- | --- | --- |
| Subfinder | 2.17.0 | System discovery, pinned help/version, JSONL parser | Reviewed provider mapping/privacy/egress contract |
| DNSx | 1.3.1 | System discovery, pinned help/version, DNS record parser | Reviewed resolver/budget/execution mapping |
| ProjectDiscovery HTTPx | 1.9.0 | System discovery and genuine owned-loopback subprocess execution | General public/HTTPS system execution unverified |
| Katana | 1.8.0 | System discovery, pinned help/version, endpoint parser | Bounded crawler mapping and owned fixtures |
| WAFW00F | 2.4.2 | System discovery, pinned help/version, WAF observation parser | Detector mapping and probe-contract fixtures |

Resolution order is explicit operator path or system PATH. Invalid explicit
paths never fall back. Kali's `httpx-toolkit` name is tried before `httpx` to
avoid the unrelated Python package. Tool updates or PATH changes cannot silently
substitute a different approved hash.
MCP stdio launchers use the operator-supplied generic `command` from `PATH` or
an explicit operator path. An operator may configure a platform-specific path;
shipped profiles do not contain repository-managed fallbacks.

Kali package guidance, verified against official Kali tool pages:

| Capability tool | Suggested operator installation |
| --- | --- |
| Subfinder | `sudo apt install subfinder` |
| DNSx | `sudo apt install dnsx` |
| HTTPx | `sudo apt install httpx-toolkit` |
| Katana | `sudo apt install katana` |
| WAFW00F | `sudo apt install wafw00f` |

`prometheus native status` explains missing tools. `prometheus native install TOOL`
shows host-appropriate instructions and asks whether to recheck after the operator
installs it. `--no-prompt` only prints guidance. No apt/sudo invocation is executed.
Debian/Ubuntu advice checks package availability rather than assuming Kali's
repositories. Other systems receive official upstream links and executable-path
configuration guidance. A tool may remain unavailable on an unsupported OS
without blocking other integrations or core startup.

Official references: [Subfinder](https://www.kali.org/tools/subfinder/),
[DNSx](https://www.kali.org/tools/dnsx/),
[HTTPx](https://www.kali.org/tools/httpx-toolkit/),
[Katana](https://www.kali.org/tools/katana/),
[WAFW00F](https://www.kali.org/tools/wafw00f/).

## C. AI selection and execution

The first direct contract invokes pinned HTTPx on an explicitly scoped literal
loopback HTTP fixture. Arguments come from the reviewed template, with no shell,
extra model flags, configuration-file loading or arbitrary output path. A local
proxy passes the actual request to NativeHTTPBroker and the production scoped
transport. Existing policy, lifecycle, request/rate/size limits and evidence
callbacks apply. The chosen binary, adapter context and frozen scope are bound
to the claimed journal action. Executable changes, timeouts, cancellation,
unsupported output and denied proxy requests fail explicitly.

The available choice reached the real configured `qwen3.5:4b` model. It produced
an execute proposal, HTTPx completed one observed request, and Qwen produced a
subsequent stop proposal. Both first-run proposals were schema valid. Restart
performed no duplicate target operation. This is routine HTTP observation on an
owned fixture, not autonomous vulnerability discovery.

## D. Scope and system-call limitations

Normal subprocess calls do not create OS-wide egress isolation. The implemented
system execution mapping is consequently limited to the owned loopback fixture
contract; it is not offered for unattended public targets. Exact frozen native
permissions and explicit private-lab scope are still required. Other tool modes
remain unavailable until their provider, DNS, crawl or detector boundaries are
reviewed. Output filtering is not claimed as outbound scope enforcement.

The optional container implementation remains available only when explicitly
enabled. The earlier Docker named-pipe and escalation denials remain preserved
as historical diagnostics; no Docker operation was retried or rerouted here.
Those denials no longer block the normal installed-executable acceptance path.
No firewall, ACL, telemetry or sandbox setting was changed.

## E. Persistence, results and recovery

Actual HTTP response, bounded stdout/stderr and execution receipts enter the
existing immutable artifact/evidence pipeline. System captures are labelled
`system_native_scoped_http`, not network-disabled container evidence. Receipts
record `execution_host: system`, actual executable/version/hash, duration,
request count, exit status and a null image ID. Parsed observations refresh the
existing inventory. No finding was automatically verified.

The successful application run retained four total HTTP requests (three discovery
requests plus one native observation), two initial planning cycles and evidence
provenance. Restart did not add a native request. Scope-denial checks, a readable
state summary succeeded. Finding-report drafting was not applicable because no finding was created. Original synthetic databases and all
failed/successful attempt artifacts remain preserved separately.

## F. Confirmed runtime defects and measured results

1. System tools were secondary to managed copies and Kali's HTTPx binary name
   was missing. System-first resolution and `httpx-toolkit` support correct this.
2. The native QA mode reused an active-validation-only profile for a low-impact
   metadata capability. The Policy Engine correctly denied it. The harness now
   creates a separate owned native profile with the exact activity class and
   capability, excluding active validators; no existing profile is modified.
3. The first successful native observation expanded inventory enough to exceed
   Ollama's configured context on replanning. Repeated audit hashes/receipt data
   are now omitted from the model projection, while remaining in SQLite. Terminal
   decisions use a bounded recent sample and full inventory counts. Retained
   evidence references, outcomes and canonical executable choices are unchanged.
   Model assignments, context settings and memory protections were not increased.

Failed attempts are retained: initial policy denial (zero native target calls),
then two attempts with successful native calls but HTTP 400 on replanning. The
final bounded-context run passed. These were fresh owned assessments after
corrections, not automatic replay of uncertain actions.

Final owned acceptance elapsed 60.441 s; reconnaissance 2.06 s rounded; native
execution 1,381 ms. First-run model calls took 19,468 ms and 8,814 ms, with
6,406 and 3,026 prompt tokens. Reported load durations were 4,264 ms and 13 ms.
Two first-run schema-valid proposals, zero schema failures. No overall speedup or
GPU-memory reduction is claimed from these separate local observations.

## G. Regression and platform accounting

Focused coverage passed for system discovery, Kali aliases, missing-tool advice,
operator prompts, canonical argv, profile/secret isolation, proxy rejection,
changed executable identity, cancellation/timeouts/output limits, the owned
native profile and bounded replanning context. One Rich line-wrap assertion was
corrected by putting the core-availability message on its own line. No package
manager ran. The final full suite collected/executed/passed **834 distinct tests** in 296.62 s:
zero failures, errors, skips, blocked pytest cases or unexecuted collected cases.
Fresh collection found 834 in 1.47 s, matching all XML identities. Every earlier
813-test identity remains present; 21 new cases comprise 20 system-tool cases
and one planner-projection case. The 114 native-module tests are included in
834, not added to it. All 218 recorded source/test/config/skill/QA inputs were
unchanged during the final run. An earlier overlapping 834-test run (290.40 s)
started before the last terminal-context correction and is not final evidence.

Exact commands:

```text
.venv\Scripts\python.exe -m pytest -q --junitxml=tmp/phase16-system-2026-12-09/final-full-suite.xml
.venv\Scripts\python.exe -m pytest --collect-only -q
.venv\Scripts\python.exe -m compileall -q src tests tools/qa
.venv\Scripts\python.exe -m pip check
git diff --check
```

Compilation, core dependency consistency and final diff checks passed (CRLF
notices only). No linter/type-checker is configured. Default policy and example
scope hashes still match historical values; every production native enablement
switch remains false. The successful real-model fixture uses temporary explicit
permissions only. Source and historical artifacts remain unstaged and unpushed.

Only Windows native execution is verified here. Simulated Linux path/distribution
fixtures are deterministic tests, not real Kali/Linux/macOS execution. Tools run
where installed; no requirement to port every upstream binary to Windows.
Historical 651/769/791/813-test checkpoints and their reports remain preserved.

## H. Remaining phase work

Overall Phase 16 remains **PARTIALLY IMPLEMENTED**: Subfinder provider execution,
DNSx resolution, Katana crawling and WAFW00F probing still need their reviewed
runtime mappings and genuine local acceptance where supported. Public/HTTPS
system-tool network enforcement is not certified. No unavailable tool is offered
to the model, and failed operations do not create vulnerability findings.

The installed-system approach and the owned HTTPx integration are now operational.
Docker setup and building Windows copies of every tool are not prerequisites for
continuing those integrations. No tools were installed or enabled in production
as part of this correction, and no source was committed, pushed or published.


Current evidence: [manifest](evaluation/phase16-system-tools-2026-12-09.json).
Machine-local acceptance logs and test XML are not included in the public source
archive.
Pre-system documentation is retained in
[the previous report](archive/PHASE16_NATIVE_TOOL_INTEGRATION_PRE_SYSTEM_2026-12-09.md).
