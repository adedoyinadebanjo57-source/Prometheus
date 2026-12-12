# Platform realignment — 9 December 2026

**Decision:** Prometheus targets **Kali Linux (rolling) and other Debian-based Linux
distributions as its primary platform**. Windows 11 (including WSL2) and macOS are
**secondary compatibility environments**. This document records the documentation and
configuration changes made to align the repository with that decision.

## Source-only delivery amendment — 10 December 2026

The local vendored tool distributions, MCP runtimes, native-tool copies and build
outputs have been removed from this checkout. Shipped profiles now resolve Caido
and native tools from the operator's OS `PATH` or an explicit operator-provided
path. HexStrike's stdio launcher is supplied through
`PROMETHEUS_HEXSTRIKE_MCP_COMMAND`; no executable name is assumed. Earlier
platform-command/vendor entries below describe the 9 December state and are
historical, not current packaged fallbacks. Application state, backups and the
active development virtual environment were preserved. Kali runtime acceptance
remains outstanding.

## What changed

| Area | Before | After |
| --- | --- | --- |
| `PRD.md` product header and runtime | "Windows also has a portable distribution"; runtime "Windows, Linux, macOS" | Kali/Debian primary; host-native Linux bundle is the reference distribution; Windows portable is a secondary artifact |
| `PRD.md` §3.2/§3.3 environment | Windows 11 listed as the known environment | Kali/Debian primary and supported family; Windows/macOS explicitly secondary and non-driving |
| `PRD.md` NFR-009 and operator setup | Windows portable described as "the primary distribution" | Linux bundle is primary; Windows build cannot substitute for Linux acceptance |
| `PRD.md` vector-store decision points | "pending Windows testing/installation" | "pending Kali/Debian testing/installation" |
| `PRD.md` principles | Restriction discipline only | Added principle 12: policy enables the mission and never substitutes for missing implementation |
| `AGENTS.md` | "Windows 11 is the primary target" | Kali/Debian primary; Windows/macOS secondary; dependency impact stated for Kali/Debian |
| `AGENTS.md` safety rules | Routine-operation approval clause | Added explicit "policy must not become a bar" rule with capability-gap classification |
| `README.md` requirements/setup | Windows-first commands and bundle | Kali/Debian primary route; Windows/macOS marked secondary; source and bundle guidance reordered |
| `docs/PLATFORM_SUPPORT.md` | Windows tested/supported; Debian "expected but unverified" | Rewritten: Kali/Debian primary with build-stage order; Windows/macOS secondary |
| `docs/installation-linux.md` | Generic Linux notes | Kali/Debian primary install, bundle, and platform-verification gate |
| `docs/installation-windows.md`, `docs/installation-macos.md`, `docs/first-run-windows.md` | Presented as normal install routes | Marked secondary compatibility |
| `docs/USER_GUIDE.md` | Windows portable users first | Kali/Debian command first; Windows portable secondary |
| `CONTRIBUTING.md` | Windows/Ubuntu WSL evidence as the norm | Kali/Debian target; recorded evidence labelled; Linux-developer focus |
| `TIMELINE.md` | Windows 11 workstation assumption | Kali/Debian workstation assumption; Windows secondary |
| `ROADMAP.md` | Phase 24 "Windows/Linux/macOS"; platform task 6 cross-platform | Phases 24 and task 6 lead with Kali/Debian; cross-cutting platform and policy realignment rows added |
| `docs/PROJECT_STATUS.md` | Historical Windows-heavy snapshot | Banner records Kali/Debian primacy; Windows evidence is compatibility only |
| `docs/FEATURE_STATUS.md` | Windows/Ubuntu WSL status row | Kali/Debian primary; recorded evidence labelled; policy-restriction section links to the enabler doc |
| `docs/platform-compatibility.md` | Windows/Linux/macOS equal | Kali/Debian primary; secondary Windows/macOS; dated evidence preserved |
| `docs/platform-compatibility-audit.md` | Dated audit | Banner records the new platform direction without rewriting dated evidence |
| `CODEX_START_PROMPT.md` | Windows-first interface and dependency notes | Kali/Debian-first; Windows secondary |
| `config/mcp.yaml` | Only Windows vendor commands | Linux primary command entries added alongside Windows; Windows retained |
| `config/mcp-authorized-local.example.yaml` | Only Windows vendor commands | Linux entries added alongside Windows |
| `src/prometheus/mcp_tools/launch.py` | `platform_commands` vendor path tried before the generic command | Bare `command` resolved from the system `PATH` first; reviewed platform path is the fallback |
| `src/prometheus/native/tools.py` | `executable` treated only as a workspace/absolute path | A bare `executable` name resolves from the system `PATH`; explicit paths remain authoritative |
| `tools/portable_entry.py` | "portable Windows distribution" docstring | Host-native bundle entry point (Linux primary; Windows compatibility) |
| `tools/build_portable.ps1` | Unqualified Windows build | Marked secondary; primary bundle is `tools/build_bundle.py` |

## System-installed tool reuse (10 December 2026)

Prometheus uses the tools the operator already installed rather than assuming a bundling
step. MCP stdio launch now tries the generic `command` before the reviewed
`platform_commands[<os>]` fallback, so a bare system name such as `caido-mcp-server`
resolves from `PATH` and a distro-installed adapter is preferred over a vendor copy. Native
tool inspection accepts a bare `executable` name (for example `nmap`) and resolves it from
`PATH`; explicit paths stay authoritative and never silently fall back.

This is resolution behavior, not new authority. A found binary still needs its reviewed
SHA-256 pin, an exact native allowlist entry or MCP schema/version pin, the matching activity
class and a scoped target. Shipped profiles contain no vendored executable fallback.
Missing tools only produce installation advice; no package manager, `sudo`, shell or download
is invoked. `nmap`, `nuclei`, directory enumeration, Playwright and Interactsh remain
capability gaps because their reviewed adapters/validators do not exist yet — not because
the resolver cannot call an installed binary. See
[installed system tools](POLICY_AS_ENABLER.md#installed-system-tools-are-the-default).

## What was intentionally not changed

- **Dated evidence records** that state a Windows or WSL test actually ran (Phase 15/16/17/18
  receipts, `docs/archive/history/`, benchmark evidence). They are historical facts; rewriting them
  would falsify the record. New normative statements point at Kali/Debian as primary instead.
- **Safety boundaries.** Scope, authorization, evidence, redaction, budgets, stop conditions,
  and Tier 2/exception approval are untouched.
- **Code defaults that are platform-neutral.** Runtime discovery (`platform_runtime.py`,
  `native_system.py`, `native_tools.py`) already resolves host tools generically; only
  Windows-biased comments and sample configs changed.

## Policy direction

"Policy should not be a bar" is implemented as a documentation and contract rule, not by
deleting checks. See [policy as enabler](POLICY_AS_ENABLER.md) for the capability-to-switch
matrix and the recorded capability gaps.

## Required verification before claiming Kali/Debian readiness

Recorded evidence must first show a clean Kali (then Debian stable, then Ubuntu LTS) native
host: `apt` prerequisites, editable install, offline test suite, CLI smoke, and a host-native
bundle start outside the checkout. Windows/macOS compatibility smoke follows. Until that is
recorded, the correct statement is "Kali/Debian primary, acceptance in progress".
