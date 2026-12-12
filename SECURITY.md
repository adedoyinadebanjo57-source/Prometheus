# Security policy

Report a vulnerability in **Prometheus itself** privately. Use GitHub's **Report a vulnerability** private advisory route if the repository enables it; otherwise contact the maintainer privately through their GitHub profile. Do not open a public issue containing exploit details, credentials, private assessment data or third-party target information. Provide affected version/commit, impact, a minimal synthetic reproduction and the smallest logs needed. Maintainers will review and coordinate remediation and disclosure; no response time, bounty or security guarantee is promised.

For ordinary bugs and feature requests, use the [issue templates](.github/ISSUE_TEMPLATE/) with synthetic data. A vulnerability found on another organisation's system belongs in that organisation's authorised disclosure channel, not this repository's public issues.

## Local data and credentials

Keep `.env`, provider API keys, Caido OAuth material, program rules, raw responses, reports, SQLite state, backups, vendor installs and model weights out of Git and public support requests. The repository `.gitignore` excludes common local paths, but contributors must inspect staged files. Store engagement material with OS access controls and retention appropriate to its rules. Redaction in prompts/reports does not erase immutable raw evidence. See [privacy and data](docs/PRIVACY_AND_DATA.md).

## Execution boundary

The operator supplies actual written authorization and confirms the frozen scope/policy. The application checks hostname, scheme, path, DNS, redirects, tool permissions, budgets and stop conditions; a config file or model suggestion cannot create legal permission. Model outputs, skillfiles, retrieved documents and MCP server schemas are untrusted advisory inputs. The deterministic Policy Engine and scope-aware client remain authoritative. Installed Caido/HexStrike tools are not globally authorized; external adapters are source/version/schema reviewed before selected execution. Reports are locally drafted and require human review; there is no automatic external submission.

Before a public release, review [the audit](docs/PUBLIC_RELEASE_AUDIT.md), third-party notices, the exact bundle and Git history. If a credential is exposed, coordinate rotation and history remediation with the owner; do not silently rewrite history or publish a supposedly cleaned archive.

This security guidance is separate from the rights granted by [LICENSE](LICENSE) and adds no license restriction. Warranty and liability limitations are explained in [DISCLAIMER.md](DISCLAIMER.md); use of the software never grants permission to assess another system. See [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md).
