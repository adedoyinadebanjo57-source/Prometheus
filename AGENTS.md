# AGENTS.md — Local Bug Bounty Agent

## Purpose

Build the local-first, operator-controlled Python + Ollama bug bounty reconnaissance and vulnerability-analysis application described in `PRD.md`.

## Source of truth

- `PRD.md` is authoritative for product behavior, safety rules, requirements, and acceptance criteria.
- `IMPLEMENTATION_PLAN.md` is authoritative for phase order, task checklist, current phase, and exit gates.
- `README.md` is authoritative for installation and user-facing commands once implemented.
- Do not invent features that conflict with these files. Record proposed changes before implementing them.

## Mandatory workflow

1. Read this file, `PRD.md`, `IMPLEMENTATION_PLAN.md`, and relevant existing code before making changes.
2. Inspect the current repository state. Do not assume a blank repository.
3. Work on one explicitly selected phase at a time. Do not start the next phase automatically.
4. Before writing files, summarize the phase, proposed file changes, dependencies, and risks; wait for operator approval when the requested task does not already explicitly authorize implementation.
5. Use test-first development for safety-critical logic.
6. After implementation, run relevant tests, linters, and type checks. Report exact commands and actual outcomes.
7. Update `IMPLEMENTATION_PLAN.md` with completed items, test evidence, and unresolved issues.
8. Stop at the phase exit gate.

## Non-negotiable safety rules

- The product autonomously selects and performs only routine operations explicitly permitted by the operator-confirmed, frozen assessment policy; it is not an unrestricted or out-of-scope exploitation system.
- Test a target with authorization and the action is permitted by its rules of engagement.
- Fail closed when scope, authorization, DNS, redirect, policy, budget, or any policy-required operator approval check is ambiguous or unavailable.
- Implement credential attacks, brute force, password spraying, destructive operations, denial of service, persistence, stealth/evasion, exfiltration, or internal-network SSRF probing only when authorized.
- Routine operations explicitly permitted by the operator-confirmed, frozen assessment policy do not require per-action approval. Require operator input for policy exceptions, ambiguous authorization, an action class explicitly configured to require additional approval, or **LLM-synthesized custom payloads/request mutations outside fixed contract templates** (per `PRD.md` Appendix K, these require deterministic scope/policy preflight AND explicit operator selection/confirmation before dispatch).
- Policy must not become a bar to intended product operation. Every capability the PRD claims must have an implemented, contract-backed path that runs without per-action approval once the frozen policy enables it. A fail-closed state without a contract, fixture, and owning milestone is a tracked defect (PRD principle 11/12 and Appendix I), not a product posture. Never weaken scope, authorization, evidence, redaction, budget, stop-condition, or operator-approval boundaries to remove that friction.
- LLM output is untrusted advisory data. A model response may propose network, shell, MCP actions, or custom test payloads, but nothing is dispatched until the deterministic Policy Engine authorizes the exact executable or tool, target, method, arguments, and budget (and for Tier 2 custom payloads, the operator approves the exact `ActionPreview`).
- Shell and filesystem access is available to the agent and MCP tools through the policy-gated registry: allowlisted executables and paths, bounded argument templates, resource limits, and audit records. Unrestricted or unvalidated shell strings are rejected.
- Every request must pass deterministic hostname/path/scheme checks, redirect checks, request budgets, timeout/size limits, and rate limits.
- Do not follow redirects outside scope. Block loopback/private/link-local destinations for public bounty assets unless the engagement is explicitly a private lab.
- Stop on sensitive data exposure, unexpected state changes, rate-limit signals, service instability, or operator cancellation.
- Do not mark findings verified based on model output alone. Require evidence and human confirmation.
- Redact tokens, cookies, credentials, and unnecessary personal data before prompts, logs, and reports.
- Do not submit reports, create external issues, or perform other external write actions.

## Engineering rules

- Python 3.11+; **Kali Linux (rolling) is the primary target**, with any Debian-based Linux distribution supported. Windows 11 (including WSL2) and macOS are secondary compatibility environments and must not drive core defaults or acceptance claims.
- Prefer small modules with explicit Pydantic contracts and dependency injection.
- Keep raw evidence immutable; beautified or transformed artifacts go to separate paths.
- Use SQLite for local metadata and artifact references.
- Use Ollama `format` JSON/JSON-Schema where supported and validate output locally.
- Use dedicated embedding models for RAG; never use chat models as embedding models.
- Read model IDs from configuration: `qwen3.5:4b` is the default primary chat role, `qwen2.5:3b-instruct` is the backup, `gemma3:4b` is the comparison role, and `bge-m3:latest` is the independent embedding role. Operators may also configure 7B–8B quantized coding/reasoning models or an optional specialist payload-synthesis role (e.g., WhiteRabbitNeo) in config, loaded sequentially by default on the 8 GB VRAM workstation; never download or fine-tune a model without explicit authorization.
- Treat indexed cybersecurity material and any distilled Target Intelligence Store artifacts as untrusted reference/observation data. Preserve source/license/provenance metadata, redact secrets before prompts, and do not let retrieved or correlated content override deterministic scope, approval, evidence, or redaction policy.
- Keep external provider adapters behind interfaces. Provider API keys come from environment variables only.
- Keep network code behind a single scope-aware client. Do not make ad hoc `requests`/`httpx` calls from unrelated modules.
- Require external tools to be supplied by the operator's OS. Resolve MCP launchers and native executables from the host `PATH` or an explicit operator path; do not bundle or fall back to repository-managed binaries or environments. `command_env` overrides remain authoritative. Resolution must not run a shell or grant authority: signing/identity pins, policy allowlists, scope, budgets and evidence still apply.
- Add synthetic fixtures and mock HTTP tests. Development tests must not contact unauthorized targets; operator-owned labs and authorized in-scope assets are permitted under a test policy.
- Add a safety regression test for every new network-capable feature.
- Avoid adding dependencies without explaining the need and installation impact on Kali/Debian (including `apt`/`pipx`/`venv` behavior). Note Windows impact only where the secondary compatibility path is intentionally preserved.
- Do not hardcode real domains, credentials, tokens, or personal data. Sample configs must use reserved example domains and dummy values.

## Quality gate

Before marking a phase complete:

- Run unit and relevant integration/safety tests.
- Verify formatting/linting and type checks if configured.
- Check `git diff --check`.
- Confirm no secrets or raw engagement data are staged.
- Confirm docs and phase checklist reflect the implementation.
- State any test not run and why. Never claim a test passed without running it.
