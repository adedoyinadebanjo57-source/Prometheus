# Windows + WSL MCP and tool readiness (22 November 2026)

This is a historical Windows/WSL installation and configuration inventory, not permission to test a target. On 10 December 2026, the local vendor binaries, environments and tool caches described below were removed from this checkout. They must not be interpreted as currently installed or shipped. `config/mcp.yaml` defines two optional MCP server connections: Caido and HexStrike. Both parent servers are disabled in the general profile. An installed native executable is not automatically an MCP server or an enabled Gateway tool.

**Product direction updated 22 November 2026:** PRD v1.5 and post-v1 Track 10B explicitly include the complete pinned Caido and HexStrike inventories as implementation targets. This inventory remains a report of what works now; the update does not mark an unverified tool ready or change the disabled parent-server defaults.

**Runtime resolution update (10 December 2026):** current runtime uses operator-installed tools on `PATH` or explicit operator paths. Shipped configuration has no `tools/vendor/...` fallback. Installation or discovery still grants no authority. See [installed system tools](POLICY_AS_ENABLER.md#installed-system-tools-are-the-default).

## Installed and checked

| Component | Location / check | Operational boundary |
| --- | --- | --- |
| Caido MCP v4.4.0 | `tools/vendor/caido/v4.4.0/caido-mcp-server.exe`; SHA-256 matches the PRD pin | Phase 9 owned-localhost Replay passed. The general MCP profile is disabled; a separately confirmed frozen assessment is required. |
| HexStrike MCP and backend | Pinned source commit `d689933ff579d839c676c82b231f8e98326c5f04`; separate `mcp-env` and `backend-env` passed `pip check` | 150 schemas discovered; eight monitoring calls passed local Gateway tests. The other 142 are inventoried but not enabled or functionally validated. The backend is safe to start only with the loopback fixture wrapper. |
| Windows Go tools | `tools/vendor/hexstrike/external/go/bin`: amass, anew, ffuf, gau, gobuster, hakrawler, httpx, katana, kube-bench, qsreplace, subfinder, terrascan, trivy, waybackurls, clairctl, dnsx, naabu, nuclei, uncover, alterx, gowitness | Binary presence checked. The first 13 are pinned in `tools/qa/hexstrike_install_nonoffensive.ps1`; Terrascan was built from a pinned source tag, clairctl came from an official release, and the final six are pinned in `tools/qa/install_requested_recon_binaries.ps1`. They are not on the global PATH. |
| Isolated Python tools | `tools/vendor/hexstrike/external/python/<tool>/Scripts`: arjun, binwalk, checkov, dirsearch, paramspider, prowler, scout-suite, uro, volatility3, wafw00f | Each has a separate environment; the installed environments passed `pip check` during setup. The shared Prometheus environment was not changed. |
| Rust and other Windows tools | RustScan, Feroxbuster, x8, Ghidra, Radare2, ExifTool, Java, Nmap, Npcap | RustScan, Feroxbuster, x8, Ghidra, Radare2 and ExifTool were installed in the approved batch; Nmap and Java were already present or installed. The Npcap service was running. Ghidra GUI was not functionally exercised. |
| Ubuntu WSL2 tools | binwalk, foremost, steghide, exiftool, gdb, xxd, checksec, nmap, nikto, fierce, dnsenum, nbtscan, smbmap, rpcclient, smbclient, arp-scan, objdump, strings, wpscan; isolated Enum4linux-NG environment | `command -v` found all listed commands inside Ubuntu. Use `wsl -d Ubuntu -- <command>` from Windows. This check did not run a target operation. |
| Docker images | Clair 4.9.0, PostgreSQL 16 Alpine, Falco 0.45.2 | Images are present and Docker Engine 29.7.2 responded on 22 November. Clair has no configured database/service; Falco has not been started with host monitoring privileges. |

Additional pinned sources are staged: Docker Bench Security in the ignored Windows vendor tree, and CloudMapper under WSL `/opt/hexstrike/cloudmapper`. Staged source is not a working service. CloudMapper's upstream Dockerfile uses Python 3.7, and its old requirements have not been made compatible with this workstation's Python 3.14. The official Volatility 2.6 Windows standalone archive passed its published SHA-256 check, but the executable failed to start with a Windows DLL relocation error. Volatility 3 is installed separately. No memory image was processed.

## Requested MCP ecosystem versus actual Gateway registration

| Requested group | Current state |
| --- | --- |
| Caido and HexStrike | Configured as the two disabled-by-default parent servers; selected tools have live local evidence as above. |
| GitHub, custom filesystem, Fetch, Playwright, Knowledge Base, Nmap | No separate server entry or live MCP connection. Native GitHub research, local RAG, and Nmap executable do not imply these MCP adapters exist. |
| ProjectDiscovery adapter: subfinder, dnsx, httpx, katana, naabu, nuclei, uncover, waybackurls; plus Amass, AlterX, Gowitness, Gau | No dedicated ProjectDiscovery MCP adapter. All named command line binaries are present in the Windows vendor directory. Their Go build metadata is versioned; no target-side behavior has been exercised. Uncover needs provider credentials to return results, and Nuclei templates were not fetched in this check. |
| Shodan, Censys, VirusTotal, urlscan.io, crt.sh, SecurityTrails, FOFA, AlienVault OTX | No configured MCP provider or verified credentials/connection. |
| CVE MCP, NVD, CISA KEV, EPSS, OSV, GitHub Security Advisories, ExploitDB, MITRE ATT&CK | No dedicated MCP servers or verified live adapters in the Gateway. Some material may be usable as RAG sources; that is a separate capability. |
| Semgrep MCP, code-security adapter, Gitleaks, Trivy, OSV-Scanner, CodeQL, Bearer, JavaScript analyzer | No code-security MCP adapter. Trivy executable is present; the others are not verified installed. Scanner output must remain candidate evidence. |
| OWASP ZAP, Chrome DevTools, Interactsh, OpenAPI/Swagger, GraphQL, JWT and API mapping tools | No Gateway adapters or live connection verified for these requested capabilities. |
| Qdrant MCP, Context7, Brave Search, Exa, Memory, Sequential Thinking | No separate MCP server entry. The project's local Qdrant-backed RAG is a native integration, not Qdrant MCP. |

The list above preserves the integrations requested in the conversation. They require separate source/credential review, exact tool schemas, target and side-effect mapping, and controlled local tests. Phase 10's selected monitoring exit gate has passed; broader HexStrike and additional MCP integrations remain open work and are not marked complete by this inventory.

## Operator paths and checks

```powershell
# Run from the repository root.
.\.venv\Scripts\python.exe -m prometheus mcp status --config config/mcp.yaml
go version -m .\tools\vendor\hexstrike\external\go\bin\subfinder.exe
wsl -d Ubuntu -- nmap --version
docker image ls
```

For Python utilities, call their isolated `Scripts` executable or Python environment by full path. For example, `& .\tools\vendor\hexstrike\external\python\volatility3\Scripts\vol.exe --help`. The vendor directories are ignored by Git and are workstation-local. The `tools/qa/hexstrike_install_nonoffensive.ps1` helper covers its listed Windows Go/Python/Rust package set only; it does not set up WSL, Docker images, GUI installers, provider credentials, or MCP server registrations. Do not rerun the helper casually: it downloads packages and can take substantial time and disk space.
