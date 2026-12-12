# MCP integrations and readiness

The Model Context Protocol (MCP) Gateway is in `src/prometheus/mcp_tools/gateway.py`. `config/mcp.yaml` declares reviewed server sources, versions, operator-supplied executable commands, credential environment names, individual tool switches, capability groups, and expected schema hashes. `mcp_tools/launch.py` resolves executables without a shell. The official MCP Python SDK connects to configured local servers. `MCPGateway` discovers tools, validates pinned schemas, consults the frozen assessment policy, records dispatch decisions, and captures bounded evidence. The Ollama adapter converts registered schemas into model-visible function schemas, but model output remains advisory.

Executable resolution uses operator-supplied software only. A bare `command` resolves on the system `PATH`; an explicit path resolves directly. A `PROMETHEUS_*_COMMAND` override is authoritative and never silently falls back. There is no `platform_commands` vendor fallback: when the configured command cannot be resolved, launch fails with a message naming what to install or set, rather than substituting a repository-managed binary. Resolution never starts a shell and grants no execution: the server still needs a reviewed source, pinned version/schema hashes, an enabled exact tool and the frozen policy.

These are distinct gates: **install** external software; **configure** a reviewed server; **connect** to its transport; **discover** advertised schemas; **register** selected tools; **validate** schema/version pins; **authorize** the exact action in an active frozen policy; **invoke** it; **record** result and provenance; and **verify** actual behavior on an owned fixture. Passing an early gate does not imply a later one. Both parent servers in the general `config/mcp.yaml` profile are disabled by default.

## Caido

Caido is a separate local proxy/application. The reviewed `caido-mcp-server` v4.4.0 adapter uses stdio and a loopback `CAIDO_URL`; its local OAuth store is separate. The Windows vendor binary was reviewed and pinned in the existing integration records. A compatible Linux/macOS binary has not been locally verified. Read-only configured tools include instance, project, request and sitemap inspection. `caido_send_request` is disabled in the general profile; an explicit activated profile can allow bounded GET/HEAD Replay. `caido.py` also imports operator-selected HAR files and `caido_replay_cli.py` provides offline previews without sending requests.

The [Phase 9 record](mcp-integration-handoff.md) documents an actual owned-localhost Replay via the production Gateway: an original GET returned 404 and a modified request returned the expected 200 marker, with policy and evidence records. This proves that narrow local route, not arbitrary Caido tools or live-program readiness. For connection failures, check the local Caido process, OAuth state, `CAIDO_URL`, executable override `PROMETHEUS_CAIDO_MCP_COMMAND`, exact pinned schema, enabled server/tool, and active policy. Do not paste OAuth tokens into issues. Related tests: `tests/test_caido.py`, `tests/test_caido_live_cli.py`, `tests/test_mcp_gateway.py`.

## HexStrike

The previously reviewed pinned source and isolated MCP environments were local vendor installations and have been removed from this checkout. The operator must install the reviewed HexStrike MCP stdio launcher and backend for the target OS; the default configuration selects no launcher, and `PROMETHEUS_HEXSTRIKE_MCP_COMMAND` must identify the installed command or absolute path. Historical evidence: the upstream adapter advertised 150 tool schemas; eight selected loopback monitoring tools had recorded live calls through the Gateway. The other 142 were inventory only, not certified executable capabilities. This history does not prove a current installation or Linux readiness.

HexStrike uses a separate reviewed backend and an MCP stdio adapter. See `tools/qa/hexstrike_discover.py` and `phase10_hexstrike_monitor.py` for local checks; any source/runtime they need must be installed separately by the operator. The optional Windows backend-loopback QA helper accepts its pinned source directory through `PROMETHEUS_HEXSTRIKE_SOURCE_DIR`. A command-bearing tool needs a fixed executable, validated arguments, target mapping, resource limits, and audit trail before registration; advertising a tool name never grants such a mapping. If discovery works but calls fail, check backend loopback binding, the operator-installed launcher, pinned source/runtime version, dependencies, schema hash, selected tool switch, and policy. Related tests: `tests/test_mcp_gateway.py`, `tests/test_execution_policy.py`.

## Contributing an integration

First document source/version/redistribution rights and transport. Add a config entry using the existing `MCPServerConfig`/`MCPToolPolicy` contracts; map any target-bearing arguments and method extraction deterministically. Add schema fixtures and negative checks for unavailable executables, changed schemas, denied scope, budgets, and redaction. Verify a real owned-localhost call before claiming functional readiness. Do not add an ad hoc network path or let the model bypass the Gateway and Policy Engine. See [codebase guide](CODEBASE_GUIDE.md) and [feature register](FEATURE_STATUS.md).


Configuration clarification (5 December 2026): `caido.replay_enabled: true` in the
current app profiles permits offline HAR preview only. The `CaidoConfig` class
fallback is false. Neither setting enables `caido_send_request` or overrides the
disabled general MCP parent server. The 150/8/142 HexStrike counts above refer to
the recorded pinned inventory and historical owned-local calls, not a fresh live
inventory in this stabilization review. No integration permission was changed.
