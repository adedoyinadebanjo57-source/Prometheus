# HexStrike MCP capability readiness (offline inventory)

This report combines a saved MCP discovery run, verified monitoring evidence, and the current local configuration. The review categories identify checks still required before a capability can be considered for use.

- Source run: `902d16bc-94d2-4e65-8ef1-4bb62e98dc08`
- Advertised tool schemas: **150**
- Live, schema-pinned monitoring verified: **8** (display_system_metrics, error_handling_statistics, get_cache_stats, get_live_dashboard, get_process_dashboard, get_telemetry, list_active_processes, server_health).
- Additional advertised tools requiring per-tool mapping and testing: **142**.
- Parent server enabled in the current configuration: **False**.
- Enabled capability groups in the current configuration: **monitoring**.
- Complete schema-fingerprint and parameter inventory: `state/hexstrike-tool-inventory.json` (locally generated; gitignored).

## Review categories

| Category | Tools |
| --- | ---: |
| Behavior review | 18 |
| Command or filesystem parameters | 94 |
| Target parameters | 30 |
| Verified monitoring | 8 |

## Remaining work

1. Determine each tool's backend executable/dependency availability on Windows or an authorised isolated runner.
2. Categorise actual side effects and schema fields; identify target, method, request budget and concurrency cost.
3. Add exact tool schema pins and scope-bound argument mappings only after source review.
4. Test locally with owned fixtures; distinguish mocked discovery, live connection and real invocation.
5. Preserve the frozen program policy and never auto-authorise all tools because they were discovered.

## Inventory notes

The schema review uses the gateway's recursive parameter checks, including nested definitions. A command or filesystem flag causes the gateway to deny the schema. Target fields require a reviewed scope mapping. Unrecognized parameters require behavior review. Each category covers the first applicable check in that order. Historical evidence and current selection are reported separately because either can change independently.

## Per-tool review

| Tool | Review category | Capability group | Selected in configuration | Schema pin matches |
| --- | --- | --- | --- | --- |
| `advanced_payload_generation` | Behavior review | Unmapped | No | No |
| `ai_generate_attack_suite` | Target parameters | Unmapped | No | No |
| `ai_generate_payload` | Target parameters | Unmapped | No | No |
| `ai_reconnaissance_workflow` | Target parameters | Unmapped | No | No |
| `ai_test_payload` | Target parameters | Unmapped | No | No |
| `ai_vulnerability_assessment` | Target parameters | Unmapped | No | No |
| `amass_scan` | Command or filesystem parameters | Unmapped | No | No |
| `analyze_target_intelligence` | Target parameters | Unmapped | No | No |
| `anew_data_processing` | Command or filesystem parameters | Unmapped | No | No |
| `angr_symbolic_execution` | Command or filesystem parameters | Unmapped | No | No |
| `api_fuzzer` | Command or filesystem parameters | Unmapped | No | No |
| `api_schema_analyzer` | Target parameters | Unmapped | No | No |
| `arjun_parameter_discovery` | Command or filesystem parameters | Unmapped | No | No |
| `arjun_scan` | Command or filesystem parameters | Unmapped | No | No |
| `arp_scan_discovery` | Command or filesystem parameters | Unmapped | No | No |
| `autorecon_comprehensive` | Command or filesystem parameters | Unmapped | No | No |
| `autorecon_scan` | Command or filesystem parameters | Unmapped | No | No |
| `binwalk_analyze` | Command or filesystem parameters | Unmapped | No | No |
| `browser_agent_inspect` | Target parameters | Unmapped | No | No |
| `bugbounty_authentication_bypass_testing` | Target parameters | Unmapped | No | No |
| `bugbounty_business_logic_testing` | Target parameters | Unmapped | No | No |
| `bugbounty_comprehensive_assessment` | Target parameters | Unmapped | No | No |
| `bugbounty_file_upload_testing` | Target parameters | Unmapped | No | No |
| `bugbounty_osint_gathering` | Target parameters | Unmapped | No | No |
| `bugbounty_reconnaissance_workflow` | Target parameters | Unmapped | No | No |
| `bugbounty_vulnerability_hunting` | Target parameters | Unmapped | No | No |
| `burpsuite_alternative_scan` | Target parameters | Unmapped | No | No |
| `burpsuite_scan` | Command or filesystem parameters | Unmapped | No | No |
| `checkov_iac_scan` | Command or filesystem parameters | Unmapped | No | No |
| `checksec_analyze` | Command or filesystem parameters | Unmapped | No | No |
| `clair_vulnerability_scan` | Command or filesystem parameters | Unmapped | No | No |
| `clear_cache` | Behavior review | Unmapped | No | No |
| `cloudmapper_analysis` | Command or filesystem parameters | Unmapped | No | No |
| `comprehensive_api_audit` | Target parameters | Unmapped | No | No |
| `correlate_threat_intelligence` | Behavior review | Unmapped | No | No |
| `create_attack_chain_ai` | Target parameters | Unmapped | No | No |
| `create_file` | Command or filesystem parameters | Unmapped | No | No |
| `create_scan_summary` | Target parameters | Unmapped | No | No |
| `create_vulnerability_report` | Target parameters | Unmapped | No | No |
| `dalfox_xss_scan` | Command or filesystem parameters | Unmapped | No | No |
| `delete_file` | Command or filesystem parameters | Unmapped | No | No |
| `detect_technologies_ai` | Target parameters | Unmapped | No | No |
| `dirb_scan` | Command or filesystem parameters | Unmapped | No | No |
| `dirsearch_scan` | Command or filesystem parameters | Unmapped | No | No |
| `discover_attack_chains` | Behavior review | Unmapped | No | No |
| `display_system_metrics` | Verified monitoring | monitoring | Yes | Yes |
| `dnsenum_scan` | Command or filesystem parameters | Unmapped | No | No |
| `docker_bench_security_scan` | Command or filesystem parameters | Unmapped | No | No |
| `dotdotpwn_scan` | Command or filesystem parameters | Unmapped | No | No |
| `enum4linux_ng_advanced` | Command or filesystem parameters | Unmapped | No | No |
| `enum4linux_scan` | Command or filesystem parameters | Unmapped | No | No |
| `error_handling_statistics` | Verified monitoring | monitoring | Yes | Yes |
| `execute_command` | Command or filesystem parameters | Unmapped | No | No |
| `execute_python_script` | Command or filesystem parameters | Unmapped | No | No |
| `exiftool_extract` | Command or filesystem parameters | Unmapped | No | No |
| `falco_runtime_monitoring` | Command or filesystem parameters | Unmapped | No | No |
| `feroxbuster_scan` | Command or filesystem parameters | Unmapped | No | No |
| `ffuf_scan` | Command or filesystem parameters | Unmapped | No | No |
| `fierce_scan` | Command or filesystem parameters | Unmapped | No | No |
| `foremost_carving` | Command or filesystem parameters | Unmapped | No | No |
| `format_tool_output_visual` | Behavior review | Unmapped | No | No |
| `gau_discovery` | Command or filesystem parameters | Unmapped | No | No |
| `gdb_analyze` | Command or filesystem parameters | Unmapped | No | No |
| `gdb_peda_debug` | Command or filesystem parameters | Unmapped | No | No |
| `generate_exploit_from_cve` | Behavior review | Unmapped | No | No |
| `generate_payload` | Command or filesystem parameters | Unmapped | No | No |
| `get_cache_stats` | Verified monitoring | monitoring | Yes | Yes |
| `get_live_dashboard` | Verified monitoring | monitoring | Yes | Yes |
| `get_process_dashboard` | Verified monitoring | monitoring | Yes | Yes |
| `get_process_status` | Behavior review | Unmapped | No | No |
| `get_telemetry` | Verified monitoring | monitoring | Yes | Yes |
| `ghidra_analysis` | Command or filesystem parameters | Unmapped | No | No |
| `gobuster_scan` | Command or filesystem parameters | Unmapped | No | No |
| `graphql_scanner` | Behavior review | Unmapped | No | No |
| `hakrawler_crawl` | Command or filesystem parameters | Unmapped | No | No |
| `hashcat_crack` | Command or filesystem parameters | Unmapped | No | No |
| `hashpump_attack` | Command or filesystem parameters | Unmapped | No | No |
| `http_framework_test` | Target parameters | Unmapped | No | No |
| `http_intruder` | Target parameters | Unmapped | No | No |
| `http_repeater` | Behavior review | Unmapped | No | No |
| `http_set_rules` | Behavior review | Unmapped | No | No |
| `http_set_scope` | Target parameters | Unmapped | No | No |
| `httpx_probe` | Command or filesystem parameters | Unmapped | No | No |
| `hydra_attack` | Command or filesystem parameters | Unmapped | No | No |
| `install_python_package` | Behavior review | Unmapped | No | No |
| `intelligent_smart_scan` | Target parameters | Unmapped | No | No |
| `jaeles_vulnerability_scan` | Command or filesystem parameters | Unmapped | No | No |
| `john_crack` | Command or filesystem parameters | Unmapped | No | No |
| `jwt_analyzer` | Target parameters | Unmapped | No | No |
| `katana_crawl` | Command or filesystem parameters | Unmapped | No | No |
| `kube_bench_cis` | Command or filesystem parameters | Unmapped | No | No |
| `kube_hunter_scan` | Command or filesystem parameters | Unmapped | No | No |
| `libc_database_lookup` | Command or filesystem parameters | Unmapped | No | No |
| `list_active_processes` | Verified monitoring | monitoring | Yes | Yes |
| `list_files` | Command or filesystem parameters | Unmapped | No | No |
| `masscan_high_speed` | Command or filesystem parameters | Unmapped | No | No |
| `metasploit_run` | Behavior review | Unmapped | No | No |
| `modify_file` | Command or filesystem parameters | Unmapped | No | No |
| `monitor_cve_feeds` | Behavior review | Unmapped | No | No |
| `msfvenom_generate` | Command or filesystem parameters | Unmapped | No | No |
| `nbtscan_netbios` | Command or filesystem parameters | Unmapped | No | No |
| `netexec_scan` | Command or filesystem parameters | Unmapped | No | No |
| `nikto_scan` | Command or filesystem parameters | Unmapped | No | No |
| `nmap_advanced_scan` | Command or filesystem parameters | Unmapped | No | No |
| `nmap_scan` | Command or filesystem parameters | Unmapped | No | No |
| `nuclei_scan` | Command or filesystem parameters | Unmapped | No | No |
| `objdump_analyze` | Command or filesystem parameters | Unmapped | No | No |
| `one_gadget_search` | Command or filesystem parameters | Unmapped | No | No |
| `optimize_tool_parameters_ai` | Target parameters | Unmapped | No | No |
| `pacu_exploitation` | Command or filesystem parameters | Unmapped | No | No |
| `paramspider_discovery` | Command or filesystem parameters | Unmapped | No | No |
| `paramspider_mining` | Command or filesystem parameters | Unmapped | No | No |
| `pause_process` | Behavior review | Unmapped | No | No |
| `prowler_scan` | Command or filesystem parameters | Unmapped | No | No |
| `pwninit_setup` | Command or filesystem parameters | Unmapped | No | No |
| `pwntools_exploit` | Command or filesystem parameters | Unmapped | No | No |
| `qsreplace_parameter_replacement` | Command or filesystem parameters | Unmapped | No | No |
| `radare2_analyze` | Command or filesystem parameters | Unmapped | No | No |
| `research_zero_day_opportunities` | Target parameters | Unmapped | No | No |
| `responder_credential_harvest` | Command or filesystem parameters | Unmapped | No | No |
| `resume_process` | Behavior review | Unmapped | No | No |
| `ropgadget_search` | Command or filesystem parameters | Unmapped | No | No |
| `ropper_gadget_search` | Command or filesystem parameters | Unmapped | No | No |
| `rpcclient_enumeration` | Command or filesystem parameters | Unmapped | No | No |
| `rustscan_fast_scan` | Command or filesystem parameters | Unmapped | No | No |
| `scout_suite_assessment` | Command or filesystem parameters | Unmapped | No | No |
| `select_optimal_tools_ai` | Target parameters | Unmapped | No | No |
| `server_health` | Verified monitoring | monitoring | Yes | Yes |
| `smbmap_scan` | Command or filesystem parameters | Unmapped | No | No |
| `sqlmap_scan` | Command or filesystem parameters | Unmapped | No | No |
| `steghide_analysis` | Command or filesystem parameters | Unmapped | No | No |
| `strings_extract` | Command or filesystem parameters | Unmapped | No | No |
| `subfinder_scan` | Command or filesystem parameters | Unmapped | No | No |
| `terminate_process` | Behavior review | Unmapped | No | No |
| `terrascan_iac_scan` | Command or filesystem parameters | Unmapped | No | No |
| `test_error_recovery` | Target parameters | Unmapped | No | No |
| `threat_hunting_assistant` | Behavior review | Unmapped | No | No |
| `trivy_scan` | Command or filesystem parameters | Unmapped | No | No |
| `uro_url_filtering` | Command or filesystem parameters | Unmapped | No | No |
| `volatility3_analyze` | Command or filesystem parameters | Unmapped | No | No |
| `volatility_analyze` | Command or filesystem parameters | Unmapped | No | No |
| `vulnerability_intelligence_dashboard` | Behavior review | Unmapped | No | No |
| `wafw00f_scan` | Command or filesystem parameters | Unmapped | No | No |
| `waybackurls_discovery` | Command or filesystem parameters | Unmapped | No | No |
| `wfuzz_scan` | Command or filesystem parameters | Unmapped | No | No |
| `wpscan_analyze` | Command or filesystem parameters | Unmapped | No | No |
| `x8_parameter_discovery` | Command or filesystem parameters | Unmapped | No | No |
| `xsser_scan` | Command or filesystem parameters | Unmapped | No | No |
| `xxd_hexdump` | Command or filesystem parameters | Unmapped | No | No |
| `zap_scan` | Command or filesystem parameters | Unmapped | No | No |
