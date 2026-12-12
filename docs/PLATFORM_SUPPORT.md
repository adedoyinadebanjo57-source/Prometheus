# Platform support

**Product target (9 December 2026): Kali Linux (rolling) is the primary supported platform. Any Debian-based Linux distribution is supported. Windows and macOS are secondary compatibility environments, not the reference target.**

The Python package declares Python 3.11–3.14. A declared version or CI job is a test target, not proof of successful execution. The core can run without GPU, WSL, Docker or a virtual machine; Ollama and optional native tools have separate requirements. Evidence is recorded in [platform compatibility](platform-compatibility.md) and the [implementation plan](../IMPLEMENTATION_PLAN.md).

Optional scanners and MCP adapters use operator-installed host software only: a bare configured command resolves from the system `PATH`, while an explicit operator path resolves directly. An environment command override is authoritative; an empty or unresolved override fails without trying the default command. There is no fallback to vendored binaries or repository-managed environments. Missing MCP commands produce installation/configuration guidance. On Kali/Debian, use the applicable OS package when available (ProjectDiscovery HTTPx is `httpx-toolkit`); other adapters require their reviewed upstream installation. Installing a tool grants no execution authority; frozen policy, scope, identity pins and evidence checks still apply. See [installed system tools](POLICY_AS_ENABLER.md#installed-system-tools-are-the-default).

| OS / architecture | Current status | Evidence and limit |
|---|---|---|
| **Kali Linux (rolling) x86_64** | **Primary target — native acceptance in progress** | `apt`/`venv` install path, Kali `httpx-toolkit` alias, native tool discovery and the host-native bundle are designed for this host. A recorded native Kali install/regression/bundle run is the next required evidence; do not claim it before it is recorded. |
| **Debian stable / Ubuntu LTS / other Debian-based Linux** | **Supported family — native acceptance in progress** | Same core and package route as Kali; package names and optional tools vary. Ubuntu WSL2 has the recorded Linux evidence below, but WSL is not a native Debian-family acceptance run. |
| Windows 11 x64 / WSL2 | **Secondary compatibility** | Local install and native/portable bundle startup exist from earlier work. Windows must not drive defaults, documentation priority or acceptance claims. |
| macOS Intel | **Secondary, unverified** | CI and native bundle jobs are defined but not executed in this session. |
| macOS Apple Silicon | **Secondary, unverified** | Separate native build needed; no local execution. |
| Fedora, Arch and other non-Debian Linux | **Community/unverified** | No execution record; treat as contributor porting work. Native package names differ. |
| FreeBSD | **Unsupported** | No package/CI/native bundle target or dependency verification. |
| Other Unix-like systems | **Experimental/unverified** | No execution record; treat as contributor porting work. |

## Recorded evidence

### Recorded full-suite runs and dates

| Platform | Date | Result | What it proves |
| --- | --- | --- | --- |
| Windows 11 x64, Python 3.14 | 10 December 2026 | **1,252 passed**, 0 failed, 0 skipped | The current tree passes the complete offline suite on a secondary compatibility host |
| Windows 11 x64, owned loopback lab | 10 December 2026 | End-to-end run, all steps exit 0 | Signed engagement, plan-only check, 7 in-scope crawl requests, 2 policy-authorized `HEAD` observations, 2 candidate findings, blocked report draft; see [LAB_ACCEPTANCE.md](LAB_ACCEPTANCE.md). No verified finding and no Kali/Debian evidence |
| Ubuntu WSL2 x86_64, Python 3.14.4 | 29 November 2026 | 402 offline tests passed on that tree | Earlier Linux-family evidence only; not a native Ubuntu host and not the current tree |
| **Kali Linux (rolling) native** | none recorded | **PENDING** | The primary-platform clean-install/regression gate is still open |
| Debian stable / Ubuntu LTS native | none recorded | **PENDING** | Same gate with distribution package names |
| macOS | none recorded | **PENDING** | CI and native bundle jobs are defined but have not produced a recorded result |

The GitHub Actions matrix defines `ubuntu-latest`, `windows-latest` and `macos-latest` jobs for Python 3.11–3.14, but **no CI result is recorded in this repository**, so the Ubuntu job cannot yet be cited as Kali-equivalent evidence. A green Ubuntu CI run would be Linux-family evidence, still distinct from native Kali acceptance. Report failures with the exact host, distribution version, kernel, Python version and commands.

### Earlier platform evidence

- Ubuntu WSL2 x86_64: Python 3.14.4 clean editable install, 402 offline tests at the time, and a native bundle start outside the checkout. WSL is not a native Ubuntu desktop/server or Kali test.
- Windows 11: local install, offline suites and native/portable bundle startup from earlier phases. This is compatibility evidence only.
- macOS: no local or CI execution record.

The GitHub Actions matrix targets Ubuntu, Windows and macOS with Python 3.11–3.14; the bundle workflow targets native host builds. Its existence is not a pass result. The `video` extra currently constrains Whisper to Python <3.12. Caido/HexStrike binaries, backend setup, OAuth, Ollama, Qdrant native wheels and model acceleration must be assessed per host. Missing an optional MCP server does not make the core CLI unsupported.

## Build-stage order

1. **Kali Linux clean host** — `apt` prerequisites, editable install, offline suite, CLI smoke, host-native bundle start outside the checkout.
2. **Debian stable clean host** — same gate with Debian package names.
3. **Ubuntu LTS clean host** — same gate; distinguish native host from WSL.
4. **Secondary Windows/macOS** — compatibility smoke only after the Linux gates pass.

Install guides: [Kali/Debian](installation-linux.md) (primary), [Windows](installation-windows.md) (secondary), [macOS](installation-macos.md) (secondary). Report failures with the [platform issue template](../.github/ISSUE_TEMPLATE/platform_compatibility.md), OS/CPU/Python/dependency versions, and a synthetic reproduction.
