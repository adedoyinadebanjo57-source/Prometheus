# Prometheus: first run on Windows (secondary)

Windows is a secondary compatibility environment. The primary installation and first-run route is Kali/Debian; see [Kali/Debian installation](installation-linux.md).

## What to launch

Prometheus has a portable Windows distribution with **`prometheus.exe`** in its top-level folder. Copy that whole folder to a writable location on your computer and run it directly. You do not need to install Python, activate a virtual environment, or change the PowerShell execution policy on the computer that runs it.

```powershell
# Run from the extracted portable distribution folder.
.\prometheus.exe --help
```

On another computer, replace the path with the folder where you copied the entire portable distribution. Keep `_internal`, `config`, and `skills` beside the executable. Prometheus saves local work in that writable folder, even when launched from another working directory.
Relative file paths supplied to commands are also resolved from that distribution folder; use an absolute path for a document stored elsewhere.

## Install on another Windows computer

1. Copy the whole `dist\prometheus` folder from a built release, or transfer `dist\prometheus-windows-x64.zip` and extract it to a writable folder on the new Windows computer. Do not copy only `prometheus.exe`; it needs the adjacent `_internal`, `config`, and `skills` folders. Do not include an old `state`, `recon_data`, `reports`, or `.env` from another computer unless you intentionally transfer local work and secrets.
2. Open PowerShell in the copied folder and run:

```powershell
.\prometheus.exe --help
```

To build your own portable folder from source on a Windows build computer, install Python 3.11 or later, create a build environment, install the project with its `portable` extra, and run the build script:

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[portable]"
.\tools\build_portable.ps1
```

This creates `dist\prometheus`. The build environment stays on the build computer. Use a supported installed Python version in place of `-3.14` if needed. Rebuild after source or bundled configuration changes.

The Python package does **not** include Ollama model weights or the separately pinned Caido/HexStrike executables and services. Passive reconnaissance works without Ollama; local model analysis and RAG need Ollama running with the models selected in `config/app.yaml`. Check with:

```powershell
ollama list
.\prometheus.exe models status
```

Model downloads are an operator choice. The default tags are `qwen3.5:4b`, `qwen2.5:3b-instruct`, `gemma3:4b`, and `bge-m3:latest`. Caido and HexStrike have separate setup and capability limits in [MCP readiness](mcp-ecosystem-readiness.md); installing Prometheus alone does not start those servers.

## Run a target by URL

First read the bug bounty program's **written rules**. From the project folder, run:

```powershell
.\prometheus.exe recon run --target https://app.example.test/
```

Replace the example URL with a target permitted by those rules. The URL is the initial scope: an exact host, scheme, and port. A trailing path such as `/shop/` limits collection to that subtree; a file path such as `/item.php` limits it to that page. Query strings and wildcard paths are rejected in this simple mode. On first use, Prometheus asks for:

| Prompt | What to enter |
| --- | --- |
| Written permission source | Paste an HTTPS page that actually states the testing rules, **not the target or login URL**. If no HTTPS rules page exists, type a citation to another written permission source. The citation must name the publisher and document/page, include the exact target hostname, and describe the permission it gives. Press Enter to enter that citation at a separate follow-up prompt. An HTTP link is rejected immediately. |
| Rules summary | In your own words, what collection and testing methods the written rules permit. |
| Operator label | Your local name or handle for the review record. |
| Excluded paths | Any paths the rules exclude, as comma-separated globs such as `/shop/checkout*`; leave blank only if none apply. |

Prometheus asks which supported checks the written rules explicitly permit. You can provide them in advance with `--authorized-check security_headers,inert_marker_xss`, or select them at the prompt. Leave the selection blank for passive-only operation. Prometheus saves the validated profile under ignored `state\programs\auto`, displays the exact scope, exclusions, authorization source, selected activity, request limits, and scope/policy hashes, then asks for confirmation. Saying no sends no target request. The simple route allows bounded collection at one request per second, up to 25 requests and depth one. After successful analysis of up to three saved pages, it automatically runs only selected, supported checks for which it has a candidate and the frozen policy still permits execution. `security_headers` observes response headers with one HEAD request; `inert_marker_xss` sends one GET with a non-executable marker. `--no-analysis` skips analysis and therefore skips dependent checks. Caido, HexStrike, and URL-first MCP tools remain off. On a later run of the same URL, Prometheus reuses the unchanged saved profile and asks you to reconfirm the current rules. You never pass that internal file path.

If the written source does not clearly permit passive crawling, decline the confirmation. The profile is a record of your review, not proof that the host is authorized. A program with more complex host, method, account, or activity rules needs a more detailed reviewed profile before those actions can run.

## After the crawl

`Crawl: completed` describes page collection only. The results summary displays the path scope and calls a run with no completed model analysis **inconclusive**, with vulnerability presence **undetermined**. A run with saved analysis and zero confirmed findings remains a limited assessment: untested paths and vulnerability classes remain unresolved. A file scope such as `/login.jsp` does not assess the rest of an intentionally vulnerable application.

The run prints a readable summary. To review the latest run or retry local model analysis, use:

```powershell
.\prometheus.exe results
.\prometheus.exe analyze
```

A successful collection saves artifacts. `results` names discovered same-host paths, model candidate signals, active validation count, and verified finding count. If the model failed or timed out, `analyze` retries against saved pages without contacting the target; checks skipped for analysis failure are not retried until the supported workflow is run again. A zero-finding summary is not proof of safety, and zero fetched pages is not a clean vulnerability result either. URL-first checks are deliberately narrow and are not comprehensive vulnerability coverage. To inspect an older run or select a specific artifact, use the advanced ID-based commands:

```powershell
.\prometheus.exe results --run RUN_ID
.\prometheus.exe analysis artifacts --run-id RUN_ID
.\prometheus.exe analysis run --run-id RUN_ID --artifact-id ARTIFACT_ID
.\prometheus.exe assessment status --run RUN_ID
```

Use `--help` after any command to see its options. The CLI does not submit bug bounty reports or automatically enable every MCP tool.

For complex program policies or a previously frozen run, the explicit `--program` and `--run-id` commands remain available in the [README](../README.md). `prometheus program create` is also available when you deliberately want to prepare and inspect a separate profile before any run.
