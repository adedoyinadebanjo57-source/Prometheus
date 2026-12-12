# Policy as enabler, not blocker

**Principle.** The frozen assessment policy is an *authorization boundary*, never a
stand-in for missing implementation. Every operation class the PRD claims must have a
deterministic, contract-backed path that runs **without per-action approval** once the
operator-confirmed policy enables it. "The policy blocks it" is not an acceptable
explanation for a capability the PRD claims: that is a missing contract/fixture, and it
is owned by a phase (PRD principle 11/12 and Appendix I).

Nothing here weakens authorization, scope, evidence, redaction, budget, stop-condition,
or operator-approval boundaries. Those remain mandatory and fail closed.

## How to read a switch

A switch being `false` in a sample file means "this synthetic example does not ask for it",
not "Prometheus cannot do it". The sample profiles under `config/programs/` are deliberately
minimal and use reserved example domains. A real engagement profile turns on exactly the
capabilities the written rules allow; the operator confirms the frozen hashes once, and each
permitted action then executes without further prompts.

`config/programs/example-program.yaml` is passive-only **by design as a template**. Add the
switches below (and the matching `activity.permitted_classes`) to reach the intended
capability.

## Installed system tools are the default

Prometheus invokes the tools already installed on the operator's host instead of requiring a
private copy of every scanner. Installation is a convenience, not an authority grant: the
same scope, policy, identity-pin, budget, evidence and approval checks apply whether a
binary came from the OS package manager or from a reviewed vendor directory.

| Program kind | Resolution order |
| --- | --- |
| MCP stdio server (`config/mcp.yaml`) | `command_env` override (authoritative, never silently falls back) → operator-supplied `command` on `PATH` or explicit path; no vendor fallback — an unresolvable command fails with install guidance |
| Native tool (`native_tools:` section of `config/app.yaml`, optional) | when `executable` is set: the explicit path (authoritative, no fallback) or a bare name resolved from `PATH`; otherwise the tool name on the system `PATH` (including Kali's `httpx-toolkit` alias for ProjectDiscovery HTTPx) |

Resolution never starts a shell. Shipped profiles do not contain repository-managed
binary or environment fallbacks. A system executable that is found but does not match its
reviewed SHA-256 is still not invoked, and MCP servers still require a reviewed source,
pinned version, enabled exact tool and schema hash. Missing tools produce installation
advice only; Prometheus never runs `apt`, `sudo`, `pip` or an installer on its own.

**Worked example — the system `nmap`.** Point a reviewed contract at `nmap` (or
`/usr/bin/nmap`) and the resolver invokes that installed binary rather than a bundled copy.
The resolver is ready, but there is no reviewed native `nmap` adapter/parser/validator yet,
so `execution_policy.tools.nmap` remains the Phase 22 capability gap recorded below. Adding
the contract is the work; bundling another copy of nmap is not required, and installing nmap
grants no permission by itself.

## Capability → enabling policy (routine, no per-action approval once enabled)

| Intended operation | Enabling policy fields | Also required |
| --- | --- | --- |
| Passive crawl / collection | `activity.permitted_classes: [passive_collection]`, `execution_policy.tools.passive_recon: true` | Frozen scope and budget |
| Most `prometheus verify run` contracts (48 registered) | `tools.low_impact_validation: true` | `verification.enabled_skills` in `config/app.yaml`, exact contract inputs, scope, budget |
| Security-header observation | `tools.header_security_observation: true` (URL-first check `security_headers`) | This special-cased switch does not also require `low_impact_validation`; scope + budget |
| Inert-marker XSS | `vulnerability_validation.xss_safe_poc: true` (URL-first check `inert_marker_xss`) | `active_validation` activity class, source-grounded candidate |
| Bounded SQL syntax comparison | `vulnerability_validation.sqli_non_destructive: true` (URL-first check `sqli`) | `active_validation` activity class, observed GET/form input |
| IDOR / BOLA pairwise (`prometheus verify run --skill idor`) | `tools.low_impact_validation: true` | `verification.enabled_skills` includes `idor`; two `verification.identities` from environment; owned object URLs |
| IDOR / BOLA differential (`prometheus recon authz-diff`) | `tools.low_impact_validation: true` **and** (`vulnerability_validation.idor_bola: true` or `authentication_test_accounts: true`) | `active_validation` in `permitted_classes`, configured identities from environment |
| SSRF controlled callback (`prometheus verify run --skill ssrf`) | `tools.low_impact_validation: true` | `verification.enabled_skills` includes `ssrf`; `verification.callback_url` and `callback_poll_url`; owned target |
| Authentication test accounts (`authz-diff`) | `vulnerability_validation.authentication_test_accounts: true` | Authorized accounts from environment |
| Native recon: Subfinder/DNSx/HTTPx/Katana/WAFW00F | `execution_policy.native_tool_allowlist: [<exact id>]` and the tool's activity class in `permitted_classes` | Per-tool `native_tools:` entry in `config/app.yaml` (`enabled: true`) + pinned SHA-256 |
| Caido MCP read tools | `enabled_mcp_servers: [caido_mcp]` (or legacy `tools.caido_mcp: true`) **and** exact `mcp_tool_allowlist` entries | Schema-pinned tool in `config/mcp.yaml`, loopback `CAIDO_URL` |
| HexStrike MCP monitoring reads | `enabled_mcp_servers: [hexstrike_mcp]` **and** exact `mcp_tool_allowlist` entries | `enabled_capability_groups`, pinned schemas in `config/mcp.yaml` |
| Caido Replay (bounded GET/HEAD) | `enabled_mcp_servers: [caido_mcp]`, `mcp_tool_allowlist: [caido_mcp/caido_send_request]`, `tools.caido_mcp` if used | `active_validation`, exact scoped target, request budget |

The URL-first flow (`prometheus recon run --target URL`) writes this policy for you from the
checks you select; leaving the check selection blank intentionally produces a passive-only
profile.

One field is currently declared but not read by any execution path:
`vulnerability_validation.ssrf_controlled_callback`. The working SSRF path uses
`verification.enabled_skills` plus the callback settings above. Wiring the switch (or
removing it) is a contract task, not a reason to claim SSRF is policy-blocked.

## The only operations that still need explicit operator confirmation

These are authorization boundaries, not capability gaps. Do not remove them:

1. **Tier 2 — LLM-synthesized custom payloads / request mutations outside fixed contract
   templates.** Requires deterministic scope/policy preflight **and** explicit operator
   confirmation of the exact `ActionPreview` (`tools.custom_payload_validation`). This is
   PRD Appendix K.
2. **Policy exceptions** — any action outside the frozen profile, an ambiguous
   authorization, a changed scope, or an action class the operator configured to require
   extra approval.
3. **Non-routine/destructive classes** (credential attacks, brute force, password spraying,
   destructive testing, denial of service, persistence, stealth/evasion, exfiltration,
   internal-network SSRF) — only when explicitly authorized and enabled.

## Known capability gaps (recorded as gaps, not policy bars)

These switches exist but a reviewed execution contract/fixture is not yet in the tree. They
are tracked under ROADMAP Phases 20–24 and must not be described as "blocked by policy":

| Switch | Gap | Owner |
| --- | --- | --- |
| `tools.nmap`, `tools.nuclei`, `tools.directory_enumeration` | No reviewed native adapter/validator mapped yet | Phase 22 |
| `tools.playwright`, `tools.interactsh` | No reviewed browser/callback adapter mapped yet | Phase 21/22 |
| `native_tool_allowlist` for Subfinder/DNSx/Katana/WAFW00F | Only HTTPx has a recorded live native run; the other four mappings are unverified | Phase 22 |
| `vulnerability_validation.*` beyond header/XSS/SQL | Registry validators exist, but real owned-target acceptance is pending | Phase 21 |

The same rule applies to platform work: a capability that only runs on a secondary platform
is an acceptance gap for the Kali/Debian target, not evidence that the product cannot do it.
See [platform support](PLATFORM_SUPPORT.md) and [platform alignment](PLATFORM_ALIGNMENT_2026-12-09.md).
