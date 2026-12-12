# Full Caido and HexStrike capability path

PRD v1.6 authorizes implementation of the pinned servers' **complete discovered inventories**. This is a development target, not a claim that every advertised tool executes today. The [post-v1 Track 10B checklist](../IMPLEMENTATION_PLAN.md#post-v1-track-10b--full-caido-and-hexstrike-mcp-capability-coverage) is the exit gate.

| Capability | Discovered / installed | Verified through Prometheus Gateway | Current live-program status |
| --- | --- | --- | --- |
| Caido MCP | Nine tool entries in `config/mcp.yaml`; v4.4.0 binary hash verified. | Selected read-only calls and credential-free, bodyless GET/HEAD Replay on an owned localhost fixture. | Parent server disabled in general profile. Caido was not listening on port 8080 at the latest check. OAuth and any real-program profile must be checked before use; other actions are not certified. |
| HexStrike MCP | 150 actual schemas; pinned upstream source and isolated Windows environments. Twenty-one Go executables plus Python/WSL tools were inventoried separately. | Eight schema-pinned monitoring reads on loopback. | Parent server disabled in general profile; backend was not listening on port 8888 at the latest check. The other 142 schemas are not selected or target-verified. |

The [full HexStrike inventory](hexstrike-capability-readiness.md) identifies 94 command/filesystem schemas, 30 target-bearing schemas, 18 behavior-review schemas, and eight verified monitoring schemas. These are review categories, not a list of forbidden software. Installation or MCP discovery never grants authority to call a live target. A tool moves to `live-program-ready` only after its dependency, schema, target and side-effect mapping, budgets, stop conditions, redaction, owned-fixture result, and frozen program policy have been verified.

## Fastest usable path for an authorized bounty program

1. Start Caido locally and confirm its OAuth session against the intended instance. Recheck the pinned schema and a read-only instance call. This step uses no public target.
2. Create a program profile from the current written rules: exact hosts, methods, paths, activity classes, exclusions, per-host rate, total request budget, approved test accounts, and specific MCP tools. Validate and operator-confirm its scope and policy hashes. A localhost/example profile cannot authorize a public asset.
3. For the **existing** Replay path, use only supported bodyless GET/HEAD traffic that the program permits. The CLI transiently selects the pinned `caido_send_request` adapter for that run; it does not enable every Caido tool or broaden the frozen scope. The README has the command and owned-local fixture evidence.
4. Expand one capability group at a time: classify actual server behavior; pin the schema; implement a bounded adapter; verify positive and denied outcomes on an owned local fixture; then add only the intended tool to a new frozen assessment profile. Current HexStrike monitoring reads are useful for backend health, not target scanning.
5. For command-bearing HexStrike tools, use fixed executable/argument templates with model-proposed arguments validated against the target scope and resource limits. Bounded authentication or potentially disruptive operations require the program's explicit written allowance and additional attempt, rate, impact and stop controls. A discovered tool without such mapping remains visible in the inventory but unavailable for that run.

Neither a policy YAML edit nor a documentation change proves a live-program capability. The runtime does not authorize an unlisted tool, a target-bearing schema without exact scope mapping, or a command/filesystem schema parameter that is not yet mapped to an allowlisted template. Track 10B must map and test those adapters before broader claims; until then they are recorded as missing contracts, not as policy bars. No public target was contacted in this documentation update.
