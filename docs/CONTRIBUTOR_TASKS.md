# Proposed contributor issues

These are draft issue ideas, **not published GitHub issues**. Each addresses a gap observed in [FEATURE_STATUS.md](FEATURE_STATUS.md). Keep pull requests focused and use synthetic/owned-localhost data only. [CONTRIBUTING.md](../CONTRIBUTING.md) explains the workflow.

## Beginner

| Task | Actual need and files | Completion check |
|---|---|---|
| Improve error guidance for missing optional MCP binaries | `mcp_launch.py`, `cli.py`: Linux bundle starts but Caido/HexStrike are unavailable without separate installs. | Message names OS-specific prerequisite and override without implying authorization; existing status checks still work. |
| Review installation examples on one untested distro | `docs/installation-linux.md`, `docs/PLATFORM_SUPPORT.md`: Debian/Fedora/Arch remain unverified. | Record exact host/version and commands; fix only observed doc errors. |
| Explain one complex class/function | `database.py` or `mcp_gateway.py`: public onboarding benefits from lifecycle and failure rationale. | Add a concise accurate docstring/comment with no behavior change; update codebase guide if needed. |
| Improve synthetic result wording | `run_overview.py`, `cli.py`: a no-finding summary can be misread as a safety guarantee. | Synthetic CLI fixture clearly separates no verified finding from untested categories. |

## Intermediate

| Task | Actual need and files | Completion check |
|---|---|---|
| Verify one macOS/Ubuntu native bundle | `tools/build_bundle.py`, `.github/workflows/bundles.yml`: macOS unrun, Ubuntu checked only under WSL. | Record architecture, clean install, outside-checkout CLI/status and missing optional tools honestly. |
| Test knowledge index lifecycle on another OS | `knowledge.py`, `vector_store.py`: concurrent index and file permissions unverified. | Licensed synthetic source builds, searches and restores without citation or hash loss. |
| Improve report readability | `reports.py`, `docs/samples/`: advanced report fields are hard for a new user to interpret. | Synthetic report visibly labels observed, attempted, negative and unsupported items while preserving sign-off. |
| Strengthen backup/restore error explanations | `release_management.py`: integrity failures need clear operator recovery steps. | Corrupt/missing synthetic artifact produces actionable error and never mutates original state. |

## Advanced

| Task | Actual need and files | Completion check |
|---|---|---|
| Add one supported validator | `autonomous.py`, `validators.py`, `policy.py`: only narrow XSS marker path is selected. | Deterministic policy and scope mapping, positive/negative/denied owned-fixture cases, audit evidence. |
| Certify one additional Caido/HexStrike capability | `mcp_gateway.py`, `config/mcp.yaml`: advertised inventory is wider than verified subset. | Reviewed upstream schema and side effects, exact pin, selected tool, owned-localhost result and stop behavior. |
| Expand held-out model/translation evaluation | `analysis.py`, `translation_evaluation.py`: model fallback is unreliable and translation gate failed. | Licensed independent cases, transparent metrics and no training-set leakage. |
| Verify cross-platform process cancellation | `process_management.py`: descendant cleanup differs by OS. | Owned local subprocess tree stops within bound on Windows, Linux and macOS without orphaned children. |

Security researchers can contribute safe fixtures and evidence review; AI engineers can improve benchmark design; Windows/Linux/macOS specialists can supply host-specific results; documentation contributors can reconcile guides with actual CLI output. Never include private target data or claim a tool works because its schema appears in discovery.
