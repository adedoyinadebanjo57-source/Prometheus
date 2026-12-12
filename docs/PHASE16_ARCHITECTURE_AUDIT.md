# Phase 16 architecture audit — 8 December 2026

Starting point: Phase 15 Windows acceptance and all 651 regression tests passed.
The existing dirty tree is authoritative; its source/configuration/test/skill
hashes were retained in `tmp/phase16-2026-12-08/starting-tree.json` before edits.

| Interface | Existing implementation | Integration decision |
| --- | --- | --- |
| Executable resolution | `platform_runtime.discover_executable` | Reuse explicit path and PATH resolution; add approved managed locations, SHA-256 identity and no fallback for invalid explicit paths. |
| Process execution | `process_management.run_process` | Already argument arrays, shell=False, deadlines, cancellation, POSIX process groups. Add bounded stdout/stderr and explicit overflow status. Windows currently terminates the direct process, not a certified descendant containment boundary. |
| Capability presentation | `engagement_planner.CapabilityChoice`, `choices_for` | Extend this existing choice-building path with native readiness gaps. Do not create another authorization registry. |
| Policy | `PolicyEngine.evaluate`, frozen snapshots | Leave policy fields, hashes and current permissions unchanged. New native capability identifiers currently have no exact policy switch; report denial rather than borrowing an unrelated switch. |
| Network scope | `ScopeAwareClient` | DNS pinning, redirects and budgets cover Python transport only. No approved native egress containment exists. External target execution must remain unavailable, irrespective of installation. |
| Inventory | `EngagementStore`, schema 28 | Reuse asset/endpoint/observation/gap projection. Imported output is explicitly operator-supplied, unverified observation data, never proof of actual execution or ownership. |
| Evidence | `ArtifactStore`, `Database.save_artifact`, `EvidenceLedger` | Retain immutable bounded bytes, hashes, parser version and provenance; sensitive output stays out of general diagnostics and prompts. |
| Replay protection | `operation_fingerprint`, `PlanningJournal.claim` | Reuse canonical fingerprints; readiness checks must not manufacture actions or completed cycles. |
| CLI | Typer registration modules | Add a small dedicated `native` command group for local inventory/inspection and explicit offline imports. No shell, arbitrary flags or target execution command. |
| Tests | pytest, owned fixtures, process-local QA guard | Synthetic parser/discovery/policy tests and real harmless Python child processes. Python socket interception does not protect external tools. |

## Inventory and official contract review

No selected tool was resolved on PATH or in the standard Go binary directory.
Managed vendor roots currently contain Caido and HexStrike, not reviewed native
recon installations. The application virtual environment contains Python HTTPX
launchers; these are not ProjectDiscovery HTTPx and are not accepted by identity.
No missing binary will be installed or downloaded.

Official sources reviewed: [Subfinder](https://github.com/projectdiscovery/subfinder),
[DNSx](https://docs.projectdiscovery.io/opensource/dnsx/usage),
[HTTPx](https://docs.projectdiscovery.io/opensource/httpx/usage),
[Katana](https://github.com/projectdiscovery/katana),
[WAFW00F](https://github.com/EnableSecurity/wafw00f).
Upstream help is not proof of compatibility with a missing installed version.

Subfinder may disclose the root domain to third-party providers. DNSx defaults
to public resolvers. HTTPx can expand schemes/ports, resolve independently and
follow redirects when configured. Katana can crawl discovered hosts and has
headless/form modes. WAFW00F sends detection probes, not only a passive HEAD.
Output filtering does not constrain any of these outbound effects.

## Required remaining acceptance contracts

Phase 16 owns these temporary Class B/C gaps: a reviewed exact native policy
mapping that preserves historical frozen snapshots; restricted outbound DNS,
IP, port, host, path and redirect enforcement with request-budget accounting;
provider authorization/configuration; inherited configuration isolation; pinned
installed-version contracts; descendant termination; and real owned local
tool + Ollama acceptance. The removal test must prove excluded destinations
receive no traffic, not merely that their output is filtered. There is no
operator boolean that certifies these missing controls. Absence of binaries
and unavailable egress enforcement prevent full Phase 16 completion here.

Final audit note: additional verification-subsystem, policy/network, configuration
and skill edits arrived independently after this phase-start snapshot. They were
preserved. The final combined tree passed 769 regression tests; those edits are
not part of the native integration permission design in this audit. See the
[final evidence report](PHASE16_NATIVE_TOOL_INTEGRATION.md).


## Completion follow-up

The optional network-disabled HTTPx container host, scoped HTTP broker, exact
native frozen allowlist, canonical dispatcher and journal/evidence feedback are
now implemented with deterministic tests. Empty allowlists preserve historical
serialization/hashes; existing policies gain no permission. The normal runner
was denied Docker named-pipe access, and its normal escalation request was
rejected because sandbox approval is disabled. No alternate executor or ACL
change was used. Real native containment/acceptance and other tool runtime
mappings remain open. See the current report and completion plan for details.


## Approved provisioning checkpoint

The initial missing-input finding is resolved for the five tool inputs: official
release hashes/licenses and actual Windows version/help were verified after
explicit approval. Managed WAFW00F environment discovery and fixed-probe profile
isolation are corrected. The normal local Docker query after confirmed task
reconnection still returned permission denied. No image was pulled or built;
genuine containment/target acceptance and four non-HTTPx runtime mappings remain
unverified/unavailable. Current regression: 813 passed with all 215 recorded
inputs stable. See the current report and provisioning manifest; initial audit
statements about absent tools describe the historical starting environment.


## Operator-directed system executable correction (9 December 2026)

Installed system tools are the standard integration source: explicit path,
system PATH (including Kali's httpx-toolkit name), then existing managed fallback.
NativeSystemHost reuses the shared bounded subprocess runner and NativeHostResult;
NativeReconService reuses the existing policy, journal, scope-aware broker,
evidence and inventory interfaces. It does not introduce a second execution
policy or require Docker/WSL. Optional container configuration remains explicit.
Missing-tool prompts show approved platform-specific installation guidance and
ask the operator to install/recheck; the application never invokes apt or sudo.

Real owned HTTPx + Qwen + actual console acceptance passed without Docker,
including HTTP response evidence, stop/replan, restart without native replay,
readable status. Finding-report drafting was skipped because the native observation created no finding. The temporary native fixture's activity-class
mismatch and a retained HTTP 400 on oversized replanning context were corrected.
Only the new local native fixture profile changes; existing frozen permissions,
model roles and memory limits remain unchanged.

System subprocesses do not inherently enforce OS-level egress. The current
execution mapping is explicitly limited to owned literal loopback HTTP fixtures;
other native network mappings remain unavailable pending their own contracts.
There is no requirement that all five tools run on Windows. Linux/macOS execution
was not performed here. Earlier missing-tools/Docker-blocker observations above
are historical; see the current Phase 16 report for current verification.
