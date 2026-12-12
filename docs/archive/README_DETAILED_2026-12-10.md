# Prometheus — local security research assistant

For the separate, non-executing AI evaluation workflow, see
[Benchmark V2](docs/PHASE18_AI_BENCHMARK_V2.md). `prometheus benchmark-v2 audit`
checks its 60-case synthetic corpus offline. Local-model runs produce provisional
HTML/JSON scores; independent label review remains pending. This benchmark adds
no target-testing capability or execution authority.

Use `prometheus benchmark-v2 review-status --run SAVED_RUN` to inspect review readiness and previous case exposure without changing benchmark records.

Prometheus helps a researcher collect permitted web evidence, analyse saved material with local Ollama models, review possible weaknesses, run a narrow set of policy-controlled checks, and draft evidence-linked reports. It is for people conducting **authorised** bug bounty or application security work. The aim is to reduce repetitive collection and record keeping while keeping the operator responsible for the written rules, target scope, interpretation and final finding review. It complements manual testing; it does not replace professional judgment or independently prove that an application is safe.

The long-term vision is a unified environment for local reasoning, cited knowledge retrieval, modular security tools, controlled verification, and reporting. **That vision is not yet fully implemented.** The CLI, bounded passive recon, local analysis, RAG, evidence ledger, report workflow, selected Caido Replay and eight HexStrike monitoring calls have implementation or limited fixture evidence. Broad tool execution, general vulnerability verification, model fine-tuning, a GUI and automatic bounty submission are unfinished. See the [feature register](docs/FEATURE_STATUS.md) for evidence and [roadmap](ROADMAP.md) for the next work.

**GitHub and release status:** the operator reports that the repository has been pushed to GitHub; this text does not establish whether it is public, private or whether local uncommitted changes were pushed. The earlier [source-only release audit](docs/PUBLIC_SOURCE_RELEASE.md) warns that historical commit metadata may contain an email the operator wants private; audit repository visibility and history before wider distribution. Native binaries remain outside the reviewed redistribution scope; see the [release audit](docs/PUBLIC_RELEASE_AUDIT.md). The latest phase and forward planning are recorded in the [post-Phase 18 alignment review](docs/POST_PHASE18_ALIGNMENT_REVIEW_2026-12-09.md).

## Start here: local demonstration

Install the core package from this checkout on Kali Linux or another Debian-based host, then run the following commands. The example host is reserved and `--plan-only` makes **no network request**.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
prometheus --help
prometheus program validate --file config/programs/example-program.yaml
prometheus recon run --program config/programs/example-program.yaml --target https://app.example.test/ --plan-only
```

The last command was checked locally: it prints the program, two frozen hashes, starting URL, request/depth limits and “Plan is valid. No network request was made.” It is a configuration demonstration, not a scan or finding. For a developer-only synthetic finding fixture, install `.[test]` and run `python -m pytest -q tests/test_phase4_fixtures.py`. For a real authorized host, the simple command is `prometheus recon run --target URL`; on first use it asks for the written permission source, exclusions, supported permitted checks, and confirmation. A pasted URL cannot grant permission. Kali/Debian is the supported target; the Windows portable `prometheus.exe` folder is retained only as a secondary compatibility artifact. See the [plain-language user guide](docs/USER_GUIDE.md).

## Confirm a target once, then keep testing it

An engagement is a saved, fingerprinted scope for one origin. Confirm it once and later commands reuse it without repeating the permission questions:

```sh
# 1. Create and confirm once (asks for the written source, exclusions and checks only here).
prometheus engagement create --name mytarget --target https://app.example.test/ \
  --rules-url https://example.test/rules --rules-summary "Bounded testing is permitted." --operator you

# 2. Optional: make it the default for this terminal.
prometheus engagement use mytarget

# 3. Run as often as you like; any in-scope path reuses the engagement.
prometheus recon run --target https://app.example.test/api/orders --engagement mytarget
```

For an operator-owned vulnerable app on loopback, one confirmation is enough and the budgets are sized for deep testing:

```sh
prometheus engagement create --name lab --lab --target http://127.0.0.1:3000/ --yes
prometheus recon run --target http://127.0.0.1:3000/ --engagement lab
```

A URL outside the confirmed scope is refused; it never expands the scope silently. Changing scope or policy with `prometheus engagement edit NAME` produces new hashes and requires a fresh confirmation. The signed confirmation is not an action approval: Tier 2 synthesized payloads still need their per-action `ActionPreview` approval.

The installed distribution, Python import, and command are all named `prometheus`. The former command is no longer installed. On first launch, Prometheus copies an existing local assessment database to `state/prometheus.sqlite3` and leaves the prior file intact as a backup. Set `PROMETHEUS_HOME` for a nondefault writable application directory; the former environment prefix is no longer read. Existing backup archives remain restorable under their original format identifier.

## Help that shows examples

Run `prometheus help` for a starting menu. Every registered command has an example in its own `--help` output, and the guided menu explains what each option does:

```text
prometheus help
prometheus help knowledge
prometheus help knowledge ingest
prometheus help knowledge add
prometheus help knowledge remove
prometheus help knowledge ask
prometheus help recon run
prometheus help training
prometheus help all
```

Use `prometheus help GROUP COMMAND` for a focused explanation; `prometheus help all` is a long index of every command. On a secondary Windows build, replace `prometheus` with `prometheus.exe` (or `.\dist\prometheus\prometheus.exe` from this repository). On Kali/Debian, use the installed `prometheus` command or `.venv/bin/prometheus`. Append `--help` directly to a command to see its exact option types and a working syntax template. For example, use `prometheus knowledge ingest --help`, not `prometheus knowledge ingest --file --help`: the latter treats `--help` as a filename. Example paths, IDs, attribution, and usage notes are placeholders to replace with your own accurate values. RAG indexing does not fine-tune model weights; the training topic explains that distinction.

For a saved HTML or HTM lesson, add `--source-url` with the **original page URL**. The program records it as a citation and does not fetch it. A local file path alone cannot establish which page produced the saved HTML. Replace the sample path, URL, author, and permitted-use note with accurate details:

```text
prometheus knowledge ingest --file "path/to/saved-lesson.html" --domain networking_infrastructure --attribution "Actual author or publisher" --license-note "Your permitted local use" --source-url https://docs.example.test/lesson
prometheus knowledge index
```

For a permitted public HTTPS lesson or PDF, the shorter URL workflow fetches only that exact page, asks once to confirm permitted local use, and indexes it for retrieval. Publisher and license details are labeled unverified unless you supply them with optional flags. It does not change model weights:

```text
prometheus knowledge add --url https://docs.example.test/lesson
prometheus knowledge ask --question "What does the lesson say about authorization?"
prometheus knowledge sources
prometheus knowledge remove "saved-lesson"
prometheus knowledge index
```

`knowledge remove` accepts a unique filename fragment, exact filename, or source ID. Removal immediately disables the current index; rebuild it before asking another question or analyzing saved pages. Historical raw copies and audit records remain local. A full erasure workflow is not implemented. URL import accepts one public HTTPS HTML, Markdown, text, or PDF response; it does not crawl links, follow redirects, access private/loopback addresses, or accept URL queries. The existing local-file `knowledge ingest` command remains available for other supported formats.

## Current development status

Historical Phase 0–11 exit gates in [IMPLEMENTATION_PLAN.md](IMPLEMENTATION_PLAN.md) were recorded for their defined acceptance scope. They do not mean every requested capability works. The fuller [project dashboard](docs/PROJECT_STATUS.md) and [feature register](docs/FEATURE_STATUS.md) explain the limits.

| Component | Status | Implemented functionality | Current limitations | Related documentation |
|---|---|---|---|---|
| Scope, assessment and recon | Verified local contracts | Guided URL/profile setup, frozen hashes, bounded passive collection, pause/resume/stop | Real target requires current written rules; owned end-to-end acceptance remains useful | [Workflow](docs/ASSESSMENT_WORKFLOW.md) |
| Local AI and skillfiles | Implemented, model quality uneven | Configured Ollama roles, chunked/schema-validated candidate analysis, Markdown skills | Fallback/comparison failed some small synthetic cases; no model-only verification | [AI/RAG](docs/AI_AND_RAG.md) |
| Knowledge and translation | RAG implemented; translation experimental | BGE-M3/Qdrant citations, PDF/HTML/text/subtitle intake, optional translation | Optional packages/services; translation quality gate failed for training | [AI/RAG](docs/AI_AND_RAG.md) |
| Policy workflow and evidence | Verified narrow contracts | Deterministic policy, exact evidence ranges, header observation, inert-marker XSS and bounded SQL syntax comparison | Other classes and broad exploitation lack autonomous validators | [Workflow](docs/ASSESSMENT_WORKFLOW.md) |
| Caido and HexStrike MCP | Restricted verified subsets | Owned-localhost Caido Replay; eight HexStrike loopback monitoring reads | General servers disabled; remaining advertised tools need mapping and fixture acceptance | [MCP](docs/MCP_INTEGRATIONS.md) |
| Reporting | Verified local path | Draft, freshness check, sign-off and local Markdown/JSON export | No automatic external submission | [User guide](docs/USER_GUIDE.md) |
| Cross-platform package | Kali/Debian primary; Windows secondary | Installable CLI and host-native Linux bundles | Native Kali/Debian install and full Debian-family matrix still being recorded; Windows path is compatibility-only; optional vendor binaries vary | [Platform support](docs/PLATFORM_SUPPORT.md) |
| Model fine-tuning | Planned | Reviewed training path and draft corpus | No training CLI, approved corpus or candidate weights | [Training path](docs/model-training-path.md) |

## Technology stack

| Technology | Why it is here | Current boundary |
|---|---|---|
| Python 3.11–3.14, Typer, Pydantic, HTTPX | CLI, validated contracts and bounded HTTP clients | Declared range; only local Windows and Ubuntu evidence so far |
| SQLite and local files | Assessment state, request/evidence metadata and immutable raw artifacts | Local storage needs operator protection and backups |
| Ollama with Qwen3.5, Qwen2.5 and Gemma3 roles | Local structured chat analysis and comparison | Models are separate downloads; quality varies |
| BGE-M3 and Qdrant | Multilingual embeddings and local cited retrieval | `.[rag]` and installed embedding model required |
| PyMuPDF, BeautifulSoup, optional Whisper | PDF/HTML and subtitle-less media extraction | Whisper extra is version-limited; source rights required |
| Official MCP Python SDK | Reviewed, schema-pinned Caido/HexStrike connections | External backends are not bundled or globally enabled |
| PyInstaller, pytest, GitHub Actions | Native folders and offline regression/OS matrix | macOS and CI outcomes still pending |

## Documentation map

- [Architecture](docs/ARCHITECTURE.md) and [source-code guide](docs/CODEBASE_GUIDE.md) explain the implementation.
- [User guide](docs/USER_GUIDE.md), [Kali/Debian](docs/installation-linux.md), [Windows (secondary)](docs/installation-windows.md) and [macOS (secondary, unverified)](docs/installation-macos.md) guides explain use and installation.
- [Feature register](docs/FEATURE_STATUS.md), [roadmap](ROADMAP.md), [project dashboard](docs/PROJECT_STATUS.md) and [contributor tasks](docs/CONTRIBUTOR_TASKS.md) distinguish working features from planned ones.
- [Platform alignment](docs/PLATFORM_ALIGNMENT_2026-12-09.md) and [policy as enabler](docs/POLICY_AS_ENABLER.md) record the Kali/Debian-primary direction and the capability-to-policy mapping.
- [Security policy](SECURITY.md), [privacy/data](docs/PRIVACY_AND_DATA.md), [third-party notices](docs/THIRD_PARTY_NOTICES.md) and [public-release audit](docs/PUBLIC_RELEASE_AUDIT.md) cover release boundaries.

## Current Limitations and Unfinished Features

The URL-only route collects bounded passive evidence; it does not run a general autonomous vulnerability scan. Native policy-selected checks cover header observation, inert-marker XSS, and bounded SQL syntax comparison on observed GET/form inputs. These checks do not verify exploitability or impact automatically; additional validators are tracked as capability gaps, not policy prohibitions (see [policy as enabler](docs/POLICY_AS_ENABLER.md)). The 150 advertised HexStrike schemas are not 150 working tools: eight monitoring reads have loopback evidence, and the rest require source review, installed dependencies, scope mapping and fixture acceptance. Caido Replay has an owned-localhost acceptance, while the general profile keeps active Replay disabled. The small synthetic Ollama benchmark is not a real-world accuracy measure. Translation did not pass its training-quality gate, and no model training command exists. Kali/Debian is the primary target and native acceptance is pending; macOS remains unverified. Details and acceptance tasks are in [FEATURE_STATUS.md](docs/FEATURE_STATUS.md) and [ROADMAP.md](ROADMAP.md).

## Contribute and use responsibly

Small, reviewable contributions are welcome from Python, AI, security, documentation and platform contributors. Start with [CONTRIBUTING.md](CONTRIBUTING.md) and the [contributor task list](docs/CONTRIBUTOR_TASKS.md). Security assessments need the target owner's or program's actual written authorization and applicable rules. Prometheus's scope checks and operator confirmation help enforce a configured policy; configuration itself is not legal permission. Never post private target evidence or credentials in public issues. See [SECURITY.md](SECURITY.md).

## License

Original Prometheus project code in the current release is licensed under the **GNU Affero General Public License version 3 only (`AGPL-3.0-only`)**, subject to the [ownership audit](docs/LICENSING_AUDIT.md). The earlier MIT-licensed revisions retain rights already granted for those copies. Third-party software, datasets and model weights keep their own licenses. Copyright © 2026 Sanindhya Shankaram for original project material as credited in the prior root license; legitimate contributors retain their own copyright. Source code may be used, studied, modified and contributed to under its applicable license terms. Distributed copies and covered modifications must preserve applicable notices and meet the license's source requirements.

The software comes **without warranty**. No assessment completeness, AI accuracy, compatibility or safe operation is guaranteed. The right to use this software does not authorize testing a third-party target. See the unmodified [LICENSE](LICENSE), [AUTHORS.md](AUTHORS.md), [NOTICE](NOTICE), [DISCLAIMER.md](DISCLAIMER.md), [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md), [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [AGPL compliance guide](docs/AGPL_COMPLIANCE.md), and [third-party notices](docs/THIRD_PARTY_NOTICES.md). Run `prometheus license` for version, license and installed notice locations.

For public distribution, use the [source release procedure](docs/PUBLIC_SOURCE_RELEASE.md). The existing Git history contains an author email the operator wants kept private, and native binaries need a separate third-party redistribution review. The source-only snapshot and Python wheel are the reviewed release scope.

## Requirements

- **Kali Linux / Debian-based (primary)** for the Python package and host-native bundle; Windows 11/WSL2 and macOS are secondary compatibility environments. Recorded local evidence currently comes from Windows and Ubuntu WSL; native Kali/Debian acceptance is the required next evidence.
- Python 3.11 through 3.14, as declared in `pyproject.toml`; cross-platform version support depends on successful CI runs.
- Git only if cloning instead of copying the repository
- Ollama for later model-backed phases

The current model roles are configurable in `config/app.yaml`:

| Role | Default model |
|---|---|
| Primary chat | `qwen3.5:4b` |
| Fallback chat | `qwen2.5:3b-instruct` |
| Comparison chat | `gemma3:4b` |
| Embeddings | `bge-m3:latest` |

The embedding model is separate from the chat models. The sample configuration loads one model at a time by default for the 8 GB GPU.

## Report drafts and local export

Phase 6 builds a report from a saved finding, its immutable run scope, linked evidence, and approved request records. The draft includes vulnerability class and component, demonstrated and theoretical impact, exact approved request details, expected and observed outcomes, evidence IDs, tentative severity rationale, remediation, limitations, and missing-information checks. Secrets and configured personal-data patterns are redacted in report output.

Create a draft with repeated options for any multi-item field. Each `--expected-outcome` corresponds to a reproduction step in order. Use an explicit not-applicable test-account label when no test account was used:

```sh
prometheus report draft --finding-id "FINDING_ID" --threat-model "Describe the affected users and trust boundary." --precondition "A permitted test setup is available." --role "Unauthenticated visitor" --test-account-label "Not applicable; no account was used." --expected-outcome "The response should encode the marker as inert text." --severity low --severity-rationale "Tentative impact assessment; confirm against program taxonomy." --remediation "Apply context-appropriate output encoding."
prometheus report check --report-id "REPORT_ID"
prometheus report signoff --report-id "REPORT_ID" --operator "OPERATOR_LABEL" --rationale "I reviewed the evidence and report." --duplicate-review "Describe the duplicate review performed."
prometheus report export --report-id "REPORT_ID"
```

Sign-off prompts for explicit scope, reproduction, duplicate, and redaction confirmations and requires an interactive terminal. Incomplete drafts remain labeled not ready; stale drafts must be recreated. Export writes local Markdown and JSON files below `reports/`, refuses to overwrite existing exports, and never submits to a bounty platform. There is no report submission command.

Phase 3 sends only selected saved source chunks to the configured chat model. Deterministic indicators only select chunks; they do not establish a vulnerability. Model responses are schema-validated and recorded as candidate hypotheses with chunk references. The analyzer does not make target requests. Common credentials and URLs are redacted before prompting and logging; optional PII regular expressions can be configured under `redaction.pii_patterns` in `config/app.yaml`.

## Setup

Kali/Debian is the primary route. The same `prometheus` package entry point is used on every host. Install the core with `python3 -m pip install -e .` from a repository checkout. Add `.[rag]` for Qdrant/PDF/HTML knowledge features, `.[mcp]` for MCP connections, and `.[test]` for the complete test suite. Ollama, model weights, Caido, and HexStrike are separate optional installations; the core package does not require a GPU, Docker, or those tools. Set `PROMETHEUS_HOME` to a writable directory to choose where local state is stored. See [Kali/Debian](docs/installation-linux.md), [Windows (secondary)](docs/installation-windows.md), and [macOS (secondary, unverified)](docs/installation-macos.md) for platform commands and [platform compatibility](docs/platform-compatibility.md) for verification status.

```sh
# Kali Linux / Debian-based (primary)
sudo apt update
sudo apt install -y python3 python3-venv python3-pip
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
prometheus --help
```

```powershell
# Windows (secondary compatibility path)
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
prometheus --help
```

The reference bundle is host-native Linux:

For a native folder that runs without an activated virtual environment, install the `.[rag,mcp,portable]` build dependencies on the target OS and run `python tools/build_bundle.py`. The output is `dist/bundles/<host>/prometheus/`; run `prometheus` on Linux or `prometheus.exe` on Windows from that folder. Build on each OS and CPU architecture separately. Build and validate on Kali/Debian first. The Windows native and portable builds are retained as secondary compatibility artifacts; macOS remains unverified. Ollama and optional MCP servers are separate installations.

On a secondary Windows host that will **run** Prometheus, copy the entire `dist\prometheus` folder from a built release and launch `prometheus.exe` inside it. Keep the `_internal`, `config`, and `skills` folders beside the executable. The folder must be writable because local state and evidence are saved there. Python and a virtual environment are not required on that computer. Ollama, model weights, Caido, and HexStrike are separate services or tools for the features that use them.

To **build** that folder from source on Windows, use a Python build environment with the project dependencies and PyInstaller installed, then run `.\tools\build_portable.ps1`. The portable build dependency is declared in `.[portable]`. See the [first-run guide](docs/first-run-windows.md) for exact commands. On Kali/Debian, use `python tools/build_bundle.py` instead.

For a Windows source install without activating the environment:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\prometheus.exe --help
```

Use an installed Python version within the declared 3.11–3.14 range by changing `-3.11` accordingly. For development tests, install `-e ".[test]"` instead. You can call `.\.venv\Scripts\prometheus.exe` directly without activating the environment. The separate [first-run guide](docs/first-run-windows.md) explains what Ollama and MCP tools require after the Python package is installed.

Commands below use the installed name `prometheus`. On Kali/Debian, use the activated `.venv/bin/prometheus` or the installed command. On a secondary Windows build, run `.\prometheus.exe` from its folder or use its full path; a Windows source install can also invoke `.\.venv\Scripts\prometheus.exe` directly.

## Check Ollama models

```sh
ollama list
```

The four configured tags are `qwen3.5:4b`, `qwen2.5:3b-instruct`, `gemma3:4b`, and `bge-m3:latest`. Model downloads are not part of Phase 0. Edit `config/app.yaml` to change model roles; application code must not hardcode model selections.

```sh
prometheus models status
```

This checks the configured Ollama endpoint and compares the configured model tags with its installed model list. It does not download models.

## Run the CLI and smoke test

For a simple reviewed target on Kali/Debian, run `prometheus recon run --target https://app.example.test/`. This URL-first path derives one exact host, scheme, port and, for non-root URLs, a bounded path scope. On first use, it asks for the written rules link or citation, your activity summary, operator label, exclusions, and which currently supported checks those rules explicitly permit. In guided setup, an invalid answer repeats only that prompt; earlier answers are retained. Leave the check selection blank to keep the profile passive-only; alternatively, use `--authorized-check security_headers,inert_marker_xss` after reviewing the rules. The command displays the exact policy and scope and requires confirmation before the first request. It performs bounded collection and local analysis, then runs the selected policy-permitted checks while the assessment remains active. Model-analysis failure does not block independent deterministic checks; `--no-analysis` deliberately skips checks that depend on analyzed findings. `security_headers` is one HEAD response-metadata observation; `inert_marker_xss` is one GET with a non-executable marker. No MCP tools are enabled by this URL-first profile. Later runs reuse the integrity-checked profile and ask you to reconfirm its current scope and policy. Multi-host and more complex programs use the explicit `--program` workflow. See the [first-run guide](docs/first-run-windows.md#run-a-target-by-url).

Use `prometheus results` to inspect the latest saved run and `prometheus analyze` to retry local analysis without finding run or artifact IDs. Add `--run RUN_ID` only when selecting an older run. The summary separates discovered paths, model candidate signals, active validation requests, and verified vulnerabilities. A pasted URL or rules link never authorizes a check by itself: the operator must explicitly select checks permitted by the written rules and confirm the displayed frozen policy. A candidate signal is not a confirmed bug, and a zero-finding run is not proof of safety.

```sh
prometheus --help
prometheus program validate --file config/programs/example-program.yaml
python -m prometheus --help
pytest
```

### Preview or run a passive crawl

```sh
prometheus recon run --program config/programs/example-program.yaml --target https://app.example.test/ --plan-only
```

`--plan-only` validates the target against the selected program and makes no network request. For an engagement, first create the assessment and confirm the exact displayed scope and execution-policy hashes. Use the resulting run ID for passive crawling and later analysis. The sample program uses a reserved example host and is not authorization for a live crawl.

```sh
prometheus assessment start --program config/programs/example-program.yaml --operator "researcher" --confirm-scope-hash SCOPE_HASH --confirm-policy-hash POLICY_HASH
prometheus assessment status --run RUN_ID
prometheus recon run --program config/programs/example-program.yaml --run-id RUN_ID --target https://app.example.test/
prometheus assessment run --program config/programs/example-program.yaml --run RUN_ID --max-actions 10
prometheus assessment pause --run-id RUN_ID --program config/programs/example-program.yaml --operator "researcher" --reason "Pause for review"
prometheus assessment resume --run-id RUN_ID --program config/programs/example-program.yaml --operator "researcher" --reason "Review complete"
prometheus assessment stop --run-id RUN_ID --program config/programs/example-program.yaml --operator "researcher" --reason "Stop this assessment"
```

Before execution, preview the next supported actions with `prometheus assessment plan --program config/programs/example-program.yaml --run RUN_ID`. This read-only command lists each candidate's selected validator, scoped request, policy outcome, and supplemental RAG source labels when an active index exists; it makes no target request.

To preserve a local copy of written program rules with a reviewed profile, run `prometheus program attach-rules --program state/programs/YOUR_PROFILE.yaml --file PATH_TO_DOWNLOADED_RULES.md --source-url https://example.test/rules --version VERSION`. This creates a new `*-rules.yaml` profile and a hash-checked local rules copy. Compare the displayed host, exclusions, activities, and authentication resources with the original rules before activating that new profile. The command does not fetch or interpret a web page, and the source URL alone does not prove publisher identity. A missing or changed local copy blocks use of the attached profile.

`prometheus assessment run` records each planner step in the local assessment database. Running it again skips previously recorded steps, including an interrupted step that may have reached the target. Use `prometheus assessment status --run RUN_ID` to see the number needing review. An interrupted step is not automatically retried.

For mixed PDFs, `prometheus knowledge ingest-dir --directory PATH --llm-classify` previews uncertain sections and saves model suggestions in the local database. Repeating the preview with the same source, model, and taxonomy uses the cached proposal. The preview report lists each proposal ID. Correct one with `prometheus knowledge classification-review --proposal-id ID --domain networking_infrastructure --kind concept --subtopics "DNS zones" --operator NAME --rationale "Checked the source section"`. A reviewed label is applied to that exact source section only when you import the source and rebuild with `prometheus knowledge index`; it never grants tool permission. Review the original PDF before accepting any suggestion.

To measure section labels on your own PDFs, run `prometheus knowledge classification-draft --file PATH_TO_PDF --output labels.json`, fill every section's `expected_domain` and `expected_kind` from the original document, then run `prometheus knowledge classification-evaluate --fixtures labels.json`. Add `--ocr` to the draft when you want to evaluate image-area extraction with installed Tesseract. The evaluator rejects omitted sections, checks the source hash and heading positions, and reports domain/kind accuracy and mismatches. A synthetic fixture passing does not establish quality on your documents.

`assessment run` uses the same planner. It selects only supported candidates, creates each proposal through the existing policy workflow, and dispatches only operations permitted by the active frozen policy. With an active knowledge index, the planner retrieves relevant citations as advisory context; retrieved text never chooses a tool, URL, or payload. Current native contracts are a one-request security-header observation, an inert-marker XSS `GET`, and a three-request non-destructive SQL syntax comparison using fixed synthetic values on observed inputs. SQL error differences are signals for review, not verified SQL injection. Unsupported finding types remain for operator review until a corresponding bounded validator contract exists. `--max-actions` bounds the batch; request and rate limits in the frozen policy remain in force. See [planner requirements](docs/ASSESSMENT_PLANNER_REQUIREMENTS.md) for the remaining multi-step tool, feedback, and acceptance work.

### Choose an assessment sequence

For an already activated, reviewed assessment, `assessment sequence` defaults to an automatic NIST-ordered workflow: planning, discovery, analysis, supported policy-permitted validation, and reporting. It does not prompt the operator to choose each stage or WSTG area. The deterministic planner chooses only currently supported checks enabled by the frozen policy and reports policy-blocked or unsupported areas. Discovery requires `--target`; other sequences may use saved evidence. You may explicitly select a later stage with `--sequence`; `--wstg` is an optional manual restriction, not a way to grant permission. Reporting prints the saved-run summary and does not replace human finding verification or create an externally submitted report.

```sh
prometheus assessment sequence --program config/programs/YOUR-PROGRAM.yaml --run RUN_ID --target https://app.example.test/ --plan-only
prometheus assessment sequence --program config/programs/YOUR-PROGRAM.yaml --run RUN_ID --target https://app.example.test/
```

Omit `--sequence` to let Prometheus choose the authorized workflow automatically. Configuration/deployment header observation and input-validation inert-marker XSS or bounded SQL syntax comparison have native validator contracts; other WSTG areas are reported as unsupported or untested, never counted as negative results. A sequence selection cannot grant permission: every check still needs the exact activity and validator allowance in the frozen policy. An analysis failure stops dependent validation. Daybreak is not needed for this command.

The crawler fetches only `GET` requests through the scope-aware, DNS-pinned client. It rechecks each redirect, obeys `robots.txt` as an additional crawl restriction (never as authorization), and checks every discovered link or script against the program profile before fetching. Forms are recorded but never submitted. JavaScript is parsed as text and never executed. The crawl stops at the program's request, depth, response-size, timeout, content-type, and rate limits. Every outbound target request must be committed to the audit log before it is sent.

Raw response bytes are saved immutably below `recon_data/<program>/<run>/raw/` using content hashes. JavaScript beautification writes a separate derived copy. SQLite stores request metadata, endpoint records, crawl progress, per-run artifact provenance, scope-bound HTTP cache entries, and provider-query provenance. Cache keys hash the complete normalized URL so sensitive query values are not stored in the cache index. Runtime data is ignored by Git.

### Analyze a saved artifact

The simple command `prometheus analyze` selects saved pages from the latest run automatically; `prometheus results` shows the outcome. The advanced commands below select a particular artifact by its run and artifact IDs. Listing is read-only. Analysis reads the immutable raw artifact, verifies its recorded hash and size, selects a skill from deterministic indicators (or uses `--skill idor`, `--skill ssrf`, or `--skill xss`), and does not refetch the URL:

```sh
prometheus analysis artifacts --run-id RUN_ID
prometheus analysis run --run-id RUN_ID --artifact-id ARTIFACT_ID
```

Only supported text and JSON/JavaScript media types are analyzed. Source encoding must round-trip so byte and line references stay exact. Oversized, undecodable, unselected, or skill-unmatched sources are recorded as skipped. Each analysis stores the selected skill version and content hash. Candidate findings require every claim to map to existing evidence IDs; source-range evidence is checked against the immutable artifact hash and exact line/byte offsets. Model output cannot assign verified status. If Ollama is configured at a non-loopback HTTPS endpoint, the CLI asks before sending source text there. The configured backup is tried after primary model request failure; invalid structured output receives only the configured bounded repair attempts.

Set `ollama.timeout_seconds` in `config/app.yaml` if local model responses are slow; the default is 180 seconds (maximum 600). A timeout or invalid structured answer is reported as incomplete analysis, never as a clean vulnerability result. Check `prometheus models status` and retry `prometheus analyze` after fixing the model service.

Inspect saved evidence and findings without sending network requests:

```sh
prometheus evidence list
prometheus evidence show
prometheus finding list
prometheus finding show
prometheus finding verify
```

These commands use the latest assessment and show numbered choices; no internal IDs
need to be copied. Use `--finding 2` or `--evidence 2` to choose a displayed item.
`--assessment 2` selects the second-newest assessment (larger numbers select older
ones); the target and start time are printed before selection. Evidence numbers in
`finding verify` refer to that finding's linked test evidence, not the global list.
Verification prompts for your operator label and rationale, displays the selected
finding and supporting test evidence, and requires personal confirmation of
reproduction and demonstrated impact in an interactive terminal. A finding without
a recorded test attempt cannot be verified. Cancellation leaves its status unchanged.
IDs remain in internal audit records and exports. This change covers finding and
evidence review; other advanced command groups retain their existing interfaces.

Evidence records show the epistemic state, redaction status, and exact byte/line ranges.
Source evidence and synthetic fixtures support the Phase 4 workflow. Phase 5 routes
validation through the frozen policy; a response remains evidence for operator review
and never proves a finding by itself.

### Preview and approve one bounded validation request

Active validation is available only when the frozen policy explicitly permits its activity class and enables the exact validator. Reviewed program profiles can define their permitted checks; the URL-first workflow can select only `security_headers` and `inert_marker_xss`, with passive-only behavior as the default. The shipped example profile intentionally permits passive collection only. The workflow/action path remains limited to one `GET` or `HEAD` request with no body. The separate `prometheus verify` path uses the per-validator method ceiling in `src/prometheus/probe_contracts.py` (some classes need `POST`, `PUT`, `PATCH` or `DELETE`). Both paths check the exact host/path/scheme and scope hash again at dispatch, apply the run-wide request and per-host rate limits, and record request/response metadata with evidence references. Routine operations allowed by the initially confirmed policy run without per-action prompts. A profile may explicitly set `individual_action_approval: true` to require an additional per-action approval; such approvals expire after at most one hour and are single-use.

The preview records the exact URL, method, allowed headers, purpose, expected impact, risk, request cost, evidence plan, and stop conditions. Remove credentials and personal data from request URLs and headers. A `GET` can still have application-specific side effects; review the exact target and program rules before approving.

```sh
prometheus action preview --finding-id FINDING_ID --program config/programs/reviewed-program.yaml --method GET --url "https://app.example.test/profile?q=SAFE_MARKER" --purpose "Check one selected response" --expected-impact "Observe whether the marker is reflected" --risk "One GET; endpoint behavior must be reviewed" --evidence-plan "Record request metadata | Save a redacted response excerpt"
prometheus action show --action-id ACTION_ID
# For profiles that explicitly set individual_action_approval: true:
prometheus action approve --action-id ACTION_ID --operator "researcher" --rationale "This exact request is permitted by the active program rules."
prometheus action execute --action-id ACTION_ID --approval-id APPROVAL_ID --program config/programs/reviewed-program.yaml
# Default: routine operations covered by the confirmed frozen policy need no approval ID.
prometheus action execute --action-id ACTION_ID --program config/programs/reviewed-program.yaml
prometheus action execute --action-id ACTION_ID --program config/programs/reviewed-program.yaml
prometheus action list --run-id RUN_ID
prometheus action reject --action-id ACTION_ID --operator "researcher" --rationale "The test window is not confirmed."
prometheus action defer --action-id ACTION_ID --operator "researcher" --rationale "Wait for program-owner clarification."
prometheus action edit --action-id ACTION_ID --program config/programs/reviewed-program.yaml --url "https://app.example.test/profile?q=SAFE_MARKER_2" --purpose "Check the revised marker" --expected-impact "Observe the selected response" --risk "One GET; endpoint behavior must be reviewed" --evidence-plan "Record request metadata | Save a redacted response excerpt" --operator "researcher" --rationale "The marker was changed."
prometheus workflow stop --run-id RUN_ID --operator "researcher" --reason "Stop this engagement."
```

Editing a preview invalidates the prior policy decision; the revised operation is checked against the frozen policy again. Under the default policy, execution is non-interactive after assessment activation. If `individual_action_approval` is enabled, run `action approve` and pass its `--approval-id` to `action execute`; the CLI then asks for a fresh terminal confirmation. HTTP 429, exhausted budgets, scope or audit failures, repeated server errors, unexpected redirects, sensitive response data, and operator stop block further execution and trigger the configured stop behavior.

The inert-marker XSS adapter captures one response and is not proof of script execution or vulnerability impact. It accepts only a `SAFE_MARKER_...` or `INERT_MARKER_...` query value and rejects script/markup characters. The native verifier's `allow_active_xss_poc` switch is the only path that sends a benign alert/callback payload. IDOR/BOLA validation requires two operator identities and owned object URLs; SSRF/XXE validation requires an operator-owned callback with a poll URL. No adapter generates an exploit chain.

### Run a native verification probe

`prometheus verify` runs one skill's registered contract and prints `vulnerable`, `not_vulnerable`, `inconclusive`, or `blocked`. Every capability is off by default. A probe is authorized only when:

1. the skill id is listed in `verification.enabled_skills`;
2. the frozen program policy permits the activity class and enables `tools.low_impact_validation` (or the class-specific vulnerability switch);
3. every required input is present (identities, callback, source file, owned object URLs, fixture marker, ordered state steps, logout endpoint, or audit export);
4. the matching class switch is enabled: `allow_metacharacter_probes`, `allow_state_change`, `allow_destructive_checks`, or `allow_active_xss_poc`.

Identity and callback values come from environment variables, never from YAML. Cookie, Authorization, API-key and CSRF values are redacted in audit events. Missing input produces `blocked` with the exact list; it never guesses a verdict.

```sh
# List all 48 contracts, their validator ids, methods and required inputs.
prometheus verify list

# Example: one safe reflection probe against an authorized parameter.
prometheus verify run --skill xss --program config/programs/reviewed-program.yaml --url "https://app.example.test/profile?q=SAFE_MARKER" --parameter q

# Example: two-identity IDOR comparison with owned object URLs.
prometheus verify run --skill idor --program config/programs/reviewed-program.yaml --url "https://app.example.test/api/items/11" --method GET --identity-url "https://app.example.test/api/items/11" --identity-url "https://app.example.test/api/items/22"

# Example: SSRF through the operator-owned callback (poll URL required).
prometheus verify run --skill ssrf --program config/programs/reviewed-program.yaml --url "https://app.example.test/fetch?url=SAFE" --parameter url
```

`allow_destructive_checks` also requires the target host to appear in `scope.private_lab_hosts` unless `owned_lab_only_for_dangerous` is explicitly set to false. The verifier stops on HTTP 429, repeated server errors, budget exhaustion, scope escape, or operator cancellation. A verdict is advisory evidence for human review; it is never auto-confirmed as a finding.

`logging-monitoring` is a two-run check because the audit export must contain the probe. Run it once without `--audit-file` to send the deterministic marker, export the application audit log, then run it again with `--audit-file`; the same marker is sent and matched. `business-logic` and `sensitive-business-flow` send only the final state step so a success proves the earlier prerequisites were not enforced. `oauth-oidc` uses the operator callback as an unregistered `redirect_uri`; it does not need a callback poll URL.

### Compare configured chat models

The historical fixtures contain answer-revealing comments and identifiers; their scores are plumbing smoke results. See [the leakage audit and blinded evaluation specification](docs/BENCHMARK_V2_SPEC.md). The benchmark runs the same synthetic fixture set sequentially through primary, fallback, and comparison roles, releasing each model between calls. It records structured-output validity, citation accuracy, recall, false-positive rate, latency, token counts, and Ollama version. This command contacts only the configured Ollama endpoint and makes no target or provider requests:

```sh
prometheus analysis benchmark
```

The default synthetic fixture file is `tests/fixtures/phase3_benchmark.json`. A new JSON report is written below `evaluation/results/`; use `--fixtures` or `--output` to select paths. The embedding model is not used in Phase 3; knowledge ingestion and retrieval remain in Phase 7.

### Optional passive search

Search is disabled until a SearXNG endpoint is explicitly configured under `providers.search` in `config/app.yaml`. Enable it only for an instance you are authorized to use; the instance must support its JSON search format. Search queries are shown for confirmation before they are sent.

```sh
prometheus provider search --program config/programs/example-program.yaml --query "app.example.test"
prometheus provider github-code --program config/programs/example-program.yaml --query "example API client"
```

SearXNG result URLs are recorded with an in-scope/out-of-scope decision. GitHub code results are reference-only and never authorize or trigger target fetches. Public GitHub search does not send `GITHUB_TOKEN`, even if it is present in the environment. Private-repository search is off by default and requires `public_only: false`, `allow_selected_private_access: true`, an explicit repository allowlist, and the token in the configured environment variable. Repositories are queried individually; the tool does not clone them.

## Local RAG and knowledge-library commands

The [Phase 12 web skill catalog](docs/web-skill-catalog.md) contains 48 versioned web and API playbooks. The original IDOR, SSRF, and XSS skills retain automatic signal selection. `prometheus analysis run` requires an explicit `--skill SKILL_ID` for the 45 newer skills and never sends target requests or changes model weights; a selected skill can analyze a saved, bounded source artifact even if none of the original seven generic indicators matched. Each skill also declares one registered native contract, which `prometheus verify run` can execute under the frozen policy, scope, budget and audit boundary described above.
The [Phase 12 behavior corpus draft](evaluation/training/phase12_behavior_draft.json) and [review checklist](docs/phase12-corpus-review.md) are preparation only. The draft is not training eligible; the unchanged synthetic baseline and human review gate are tracked in the implementation plan.

Phase 7 adds a curated local reference library. The commands below ingest and index reference material for retrieval; they do not train or change model weights. Indexing makes the material searchable by creating BGE-M3 embeddings. Optional Google Cloud Translation Advanced can produce English retrieval variants; it does not fine-tune a model. Phase 12 expands the web-vulnerability skill catalog, reviews the behavior corpus, and may prepare an isolated training environment; no weights change in that phase. Phase 13 is the planned operator-controlled training/export/evaluation workflow. The current CLI has no training command or approved training corpus; model downloads and real training runs remain separate operator decisions.

The [model-training path](docs/model-training-path.md) records the data gates, per-model experiments, 8 GB GPU limits, and candidate export/evaluation sequence.

### How the RAG system works

| Stage | What happens | Stored or returned details |
|---|---|---|
| Choose a source | Select a local PDF, Markdown, TXT, code, HTML learning page, SRT/VTT transcript, or other listed text format. HTML requires a citation URL, but the program never fetches it. | Only user-provided or licensed material should be added. Seven-domain taxonomy is shown by `knowledge domains`. |
| Register provenance | The CLI requires attribution and a license/usage note. It hashes the original bytes, copies them into the ignored local `knowledge/` library, and records a manifest and SQLite source row. Optional taxonomy subtopic tags are retained and added to embedded text. The source copy is immutable; duplicates with matching metadata and content reuse the same source ID. | SHA-256, source name/path, domain/subtopics, attribution, license note, optional URL/language, extraction version, and ingestion timestamp. Common secrets and configured PII are redacted from searchable text and metadata. |
| Extract text and locations | PyMuPDF extracts text per PDF page and splits at detectable printed headings; Markdown keeps heading and source offsets; BeautifulSoup extracts visible HTML blocks and headings; TXT/code keep character offsets; SRT/VTT keep each cue's timestamp and source range. PDF parse errors, empty-text failures, and OCR failures are recorded in SQLite. | Page number, heading, timestamp, source URL where relevant, and offset basis travel with each chunk. OCR is opt-in with `--ocr`; it covers sparse pages and image areas on pages with selectable text, and requires a local Tesseract install. |
| Translate optionally | `knowledge translate --source-id SOURCE_ID --allow-cloud-transfer` detects the source language when no language tag was provided, then calls Google Cloud Translation Advanced v3 to create an English variant. A second interactive confirmation is required. A configured glossary is applied when present; low-confidence language detection blocks translation. Sources labeled `mixed`, `mixed-language`, `multilingual`, `mul`, `und`, or `undetermined` block before provider construction. Google returns the most probable language for a detection request; this cannot prove that a chunk is monolingual ([API response](https://cloud.google.com/translate/docs/reference/rest/v3/DetectLanguageResponse)). Review each source for code-switching before confirmation; split mixed material into language-specific sources or correct metadata only after reviewing every segment. | Only redacted chunks from the selected curated knowledge source are sent. The CLI shows source name/hash, declared language, character count, target, location, glossary status, and configured cap. Originals stay immutable; translations and provider/model/language/glossary/hash/review metadata are stored locally. No API request is made without explicit consent. |
| Transcribe optional video | `knowledge transcribe` accepts a local video and an existing local Whisper `.pt` checkpoint. FFmpeg must be installed. The operator confirms permitted use, output is a timestamped SRT, PII is redacted, and the transcript is registered with attribution/license metadata. It never downloads model weights. | Use this only when captions are unavailable and the video is permitted for processing. Existing subtitle files can instead be ingested directly. |
| Redact and chunk | Text is redacted before it is embedded, then split into configured overlapping character chunks. Defaults are 3,000 characters and 300 characters of overlap. | `config/app.yaml` controls source byte limit, chunk size/overlap, embedding batch size, top-k, similarity threshold, and the total retrieved-excerpt character cap for analysis/evaluation prompts. Source and location metadata are kept beside each chunk. |
| Embed and build index | The configured independent embedding role (`models.embeddings.model`, default `bge-m3:latest`) embeds original chunks and any cached English translation variants through Ollama's `/api/embed` endpoint. Indexing and queries use the same Unicode/line-ending/whitespace normalization and the same configured embedding model. | Vectors are persisted in Qdrant local mode; source records, original and translated chunk text, index manifest/version, and evaluation records are in SQLite. Translated citations point back to original locations and are labeled machine-translated and unreviewed. |
| Retrieve | A sanitized search query is embedded with that same model and normalization. The active local index returns up to configured top-k results above the similarity threshold. Changing the embedding model prevents querying the old index until it is rebuilt. | Citations contain source path/name/hash, domain, attribution/license, URL/language, excerpt, score, and page/heading/time/character location. |
| Add context to analysis | If an active index exists, analysis searches using the deterministically selected source chunk and its selected skill, then places matches inside an explicitly untrusted-reference section in the model prompt. If there is no active index, the existing analysis path runs without RAG. | Knowledge chunk IDs are not valid finding evidence: claims can cite only the original artifact chunk. Retrieved text cannot invoke tools, authorize a target, change scope, or bypass approval policy. A retrieval error with an active index stops that analysis. |
| Draft reports | A report can include citations saved with its source analysis. | These appear as “Supplemental knowledge references (not evidence)” with attribution, license, and PDF page or transcript time. They never count as proof or verified evidence. |
| Evaluate and review | A frozen synthetic corpus spans all seven domains, English/Spanish, positive/negative/ambiguous cases, and report-reproduction material. Evaluations run sequentially through the selected chat role and record prompt/citation/results metadata. | Metrics include positive retrieval hit and citation coverage, citation validity/precision, expected-term rate, negative false positives, positive false negatives, ambiguous abstentions, invalid outputs, per-language results, and operator correction count. Each run stores fixture hash/version, model role/name, embedding model, index version, citations, metrics, case results, and timestamp. |
| Back up or rebuild | Rebuilds start from the immutable source library and manifest. Backup copies the SQLite metadata, local Qdrant files, sources, and manifest into a new destination. | Existing backup destinations are never overwritten. Runtime content is Git-ignored. |

### Commands

These examples use Kali/Debian shell paths. On a secondary Windows host, adapt the paths (for example `C:\Research` instead of `~/Research`). Run `prometheus knowledge domains` for the valid domain IDs. Required attribution and license notes should describe the actual source and permitted local use; the sample values below are placeholders.

| Command | Purpose |
|---|---|
| `prometheus knowledge domains` | List the seven domain IDs. |
| `prometheus knowledge taxonomies` | List published taxonomy catalogs used as classification references. These are pointers, not downloaded copies or model training data. |
| `prometheus knowledge subtopics --domain api_security` | List the searchable subtopic tags for a domain. |
| `prometheus knowledge ingest-dir --directory "~/Research" --recursive` | Preview PDF, Markdown, TXT, SRT and VTT files. The command reads titles, headings and short opening excerpts locally, suggests domains/subtopics, and writes a per-file JSON report under `state/knowledge-batches/`. No sources are imported in preview mode. |
| `prometheus knowledge ingest-dir --directory "~/Research" --recursive --llm-classify --llm-max-sections 10` | Optionally ask the configured Ollama model for schema-validated suggestions on up to 10 uncertain PDF sections. This is preview-only; suggestions do not change labels used for import/indexing or select assessment actions. Redacted excerpts are sent only after confirmation if the configured Ollama endpoint is non-loopback. |
| `prometheus knowledge ingest-dir --directory "~/Research" --recursive --apply --confirm-use` | Attest that the whole folder is permitted for local RAG, import clearly classified files, and build the BGE-M3 index once. Ambiguous and failed files are listed in the report. Add `--domain networking_infrastructure` if the entire folder is one topic, `--no-index` to defer embeddings, or `--ocr --ocr-language eng` for scanned PDFs with Tesseract installed. Optional `--attribution` and `--license-note` apply to every file, so use them only when accurate for the whole batch. Otherwise the stored publisher and exact license are explicitly marked unverified. |
| `prometheus knowledge ingest --file "~/Research/security-guide.pdf" --domain web_application_security --subtopic "IDOR/BOLA" --attribution "Publisher or author" --license-note "Permitted local research use"` | Register a local PDF and copy its immutable source bytes. Add `--ocr --ocr-language eng` when pages or embedded screenshots need text recognition and local Tesseract/language data are installed. Repeat `--subtopic` for more tags. Add `--source-url "https://docs.example.test/guide"` for HTML or a URL citation. URLs are metadata only; they are not fetched. The source domain is a primary label; recognizable PDF sections receive their own labels during indexing. |
| `prometheus knowledge translate --source-id SOURCE_ID --allow-cloud-transfer` | Translate one registered source to English. Configure `knowledge.translation.enabled: true`, set `GOOGLE_CLOUD_PROJECT`, authenticate with Google Application Default Credentials, and optionally set `GOOGLE_TRANSLATE_GLOSSARY_ID`. The command previews what will be sent, then requires interactive confirmation. Confirm that the license permits cloud processing and do not use it for raw engagement evidence. |
| `prometheus knowledge translation-adjudicate --fixtures evaluation/translation/phase7_translation_challenge_working.json --output evaluation/translation/phase7_translation_challenge_attested.json` | Runs locally and interactively. A qualified human enters reviewer details, confirms cloud-processing rights, inspects every source/reference pair and its language, terminology, critical phrase, number, and alignment annotations, then approves each case and the exact content hash. Draft v2 includes proposed phrase mappings; they are not pre-approved and must be checked. The command writes a separate hash-bound attested copy only after all confirmations; the draft remains unchanged. The suggested output is Git-ignored because it contains reviewer identity. It does not contact Google. If any pair or annotation needs correction, edit the working copy and restart review with a new `--output` path. The evaluator rejects attested content if any reviewed field changes. |
| `prometheus knowledge translation-evaluate --fixtures evaluation/translation/phase7_translation_challenge_attested.json --allow-cloud-transfer` | Requires the separate copy created by `translation-adjudicate`; manual attestation fields are rejected unless their content hash matches. It checks source text for redaction changes, previews each pair plus corpus hash/license/provider/model/glossary/location/character counts, and requires both the flag and a separate interactive confirmation. Only the exact displayed source segments are sent; references stay local. Results include chrF, critical phrase/number retention, negation, source alignment, benign false refusals, and provider errors, and are saved to SQLite. Scores never mark training examples as approved. |
| `prometheus knowledge translation-review --source-id SOURCE_ID --source-chunk-id CHUNK_ID --source-content-hash SHA256 --translation-hash SHA256 --decision approve --reviewer "Reviewer" --reviewer-qualification "Qualification" --rationale "Reviewed exact pair and rights" --confirm-license --confirm-privacy` | The CLI first displays the exact current source chunk, machine translation, hashes, attribution/license, and source location; it records nothing unless you confirm interactively. Approval also requires the license and privacy flags. This records pair review only and does not bypass the separate translation-quality gate or start fine-tuning. |
| `prometheus knowledge sources` | List sources, hashes, domains, attribution, license notes, and timestamps. |
| `prometheus knowledge events --limit 50` | Inspect recent successful ingestion and failed extraction/OCR events recorded in SQLite. |
| `prometheus knowledge index` | Embed new or changed sources and create/reuse the active local index. This is the command that “trains” the searchable RAG library in the sense of preparing its embeddings; it does not fine-tune a model. |
| `prometheus knowledge index --rebuild` | Force a new index from the immutable registered source copies. Use this after changing embedding roles or when rebuilding a damaged index. |
| `prometheus knowledge search --query "How is object authorization checked?" --top-k 5` | Search the active index and print source citations and excerpts. |
| `prometheus analysis run --run-id RUN_ID --artifact-id ARTIFACT_ID` | Analyze a saved artifact. If a knowledge index is active, retrieval is attached automatically. |
| `prometheus knowledge transcribe --video "~/Research/lesson.mp4" --model-file "~/Models/whisper-small.pt" --domain modern_vulnerability_research --subtopic "security research publications" --attribution "Publisher or author" --license-note "Permitted local transcription and research" --language en --output "knowledge/transcripts/lesson.srt"` | With an interactive confirmation, transcribe a permitted local video that has no usable captions, using the existing `.pt` checkpoint, then register the timestamped SRT. No model alias is accepted and no weights are downloaded. |
| `prometheus knowledge evaluate --fixtures tests/fixtures/phase7_knowledge_eval.json --role primary` | Run the frozen synthetic corpus, using `primary`, `fallback`, or `comparison` chat role; store results in SQLite and print aggregate/per-language metrics. |
| `prometheus knowledge correction --evaluation-id EVALUATION_ID --case-id sql-prevention --operator "researcher" --correction "The reviewed answer should distinguish parameterized queries."` | Record a redacted human adjudication for one evaluation case. Review status remains partial until every case has been reviewed. |
| `prometheus knowledge backup --destination "backups/knowledge-2026-11-14"` | Create a new complete local backup directory. The destination must not already exist. |

Bulk classification is a local heuristic, not a claim that every document has been understood. A mixed PDF remains one original source. During indexing, Prometheus splits pages at detectable headings and gives each passage its own domain, subtopic tags, and content kind (`cli_tool`, `web_service`, `concept`, `procedure`, or `unclassified`). For example, headings such as Nmap, Netcraft, and DNS Zones can be retrieved separately with the original page and offset. The JSON preview lists each detected PDF section and marks uncertain classifications; the source-level domain is only its primary storage label. `--ocr` additionally attempts image-area OCR on pages that contain terminal screenshots alongside normal text, using installed Tesseract. OCR may misread commands or place image text after normal text, so review the cited page before relying on it.

`--llm-classify` adds bounded category suggestions only for uncertain PDF sections. The JSON report records the model, suggested labels, confidence, and rationale; these are not accepted as import/index labels, and the option cannot be combined with `--apply`. The option sends redacted, bounded section excerpts to the configured Ollama endpoint; non-loopback endpoints require explicit confirmation. Suggestions are not verified findings or action recommendations.

After upgrading from an earlier Prometheus database, rebuild the existing knowledge index with `prometheus knowledge index --rebuild`. The database upgrade marks the old source-wide index historical so its labels cannot be mistaken for the new passage labels. This re-embeds the existing registered sources; you do not need to split or ingest the same PDFs again.

The default knowledge-source limit is 25 MB per PDF (`knowledge.maximum_source_bytes` in `config/app.yaml`, with a configured maximum of 250 MB). Bulk processing and OCR of 1,000 large mixed PDFs have not yet been measured; preview and import a representative sample before a full library run.

Google Search and Google Scholar are discovery tools, not comprehensive cybersecurity taxonomies. Prometheus does not scrape their result pages, ask the local chat model to invent categories, or automatically import third-party text. Use `knowledge taxonomies` to see source-linked reference catalogs and `knowledge add --url` for a selected permitted public page. After indexing, `knowledge search` checks retrieval and `knowledge ask` gives a cited answer. Saved-artifact analysis uses the active RAG index automatically as supplemental reference material. The current autonomous runner selects only implemented, policy-enabled validators; it does not yet turn PDF commands into an Nmap-to-exploitation attack plan, execute a retrieved payload, or treat reference text as vulnerability evidence.

### Google Translation troubleshooting

Run network checks in the same shell environment that will run `prometheus`:

```sh
curl -sS -o /dev/null -w '%{http_code}\n' https://translate.googleapis.com/
```

If DNS resolution fails or the HTTP status is unavailable, fix that environment's DNS, proxy, or network path before retrying the translation evaluation. On a secondary Windows host, use `Test-NetConnection translate.googleapis.com -Port 443` instead. A separate runner may have different network access from the researcher's regular shell.

For local Application Default Credentials, run `gcloud auth application-default login`. If Google reports that the quota project is missing or that `serviceusage.services.use` is unavailable, set the ADC quota project with `gcloud auth application-default set-quota-project PROJECT_ID` after the account has the Service Usage Consumer role. For a `PermissionDenied` result from Advanced Translation, verify that the ADC principal has the Cloud Translation User role (`roles/cloudtranslate.user`), which includes `cloudtranslate.generalModels.predict`. See [Google's ADC setup guidance](https://docs.cloud.google.com/translate/docs/authentication) and [Cloud Translation IAM role reference](https://docs.cloud.google.com/translate/docs/access-control). The configured `general/nmt` model resource format is documented in the [TranslateText API reference](https://docs.cloud.google.com/translate/docs/reference/rest/v3/projects.translateText).

Each evaluation displays its exact source preview and requires separate interactive consent. Do not repeatedly retry a `ServiceUnavailable` result until DNS/HTTPS connectivity is restored; every evaluation may incur charges.

The standard install includes Qdrant local mode, PyMuPDF, and BeautifulSoup. Google translation support is optional: install it with `python -m pip install -e ".[google-translation]"`. Create/select a Google Cloud project, enable Cloud Translation, and configure billing and usage quotas. On a local workstation, authenticate the client library with Application Default Credentials using `gcloud auth application-default login`; set `GOOGLE_CLOUD_PROJECT` to the project ID. Optionally set `GOOGLE_TRANSLATE_GLOSSARY_ID` to a glossary in the same project/location. Set `knowledge.translation.enabled: true` in `config/app.yaml`. `general/nmt` is the default model; standard Translation LLM (`general/translation-llm`) can be selected for more context-sensitive passages. Contextual glossary mode requires that model and a glossary, and is billed separately from the standard NMT free allowance. Credentials remain outside project config and Git. Standard NMT may have a monthly free usage allowance, but billing can apply and this app's per-run cap does not know your account's remaining free quota. Translated content is machine-generated and unreviewed. It may be indexed for RAG, but it is not eligible for any future fine-tuning dataset until a qualified reviewer approves the exact source/translation pair and licensing/privacy status. Translation evaluation is a separate synthetic-only run; it does not certify any translation as correct, and its human-reviewed held-out corpus still requires explicit cloud-transfer consent. No automated translator can guarantee zero errors. PDF OCR is optional and requires a local Tesseract binary plus the selected language data. Video transcription is optional: install FFmpeg and use Python 3.11 for the optional `openai-whisper` dependency (`python -m pip install -e ".[video]"`). Whisper is not supported by the optional dependency on Python 3.12 or later; provide an existing local `.pt` checkpoint. `knowledge index`, `knowledge search`, `knowledge evaluate`, and analysis with RAG send their redacted text to the configured Ollama endpoint. Non-loopback Ollama endpoints require confirmation first. Translation sends the selected redacted source text to Google Cloud only after the separate per-run confirmation. Other ingestion and extraction remain local.

## MCP Gateway and reviewed tool discovery

The Gateway uses the pinned official MCP Python SDK (`mcp==2.3.0`) and supports configured stdio and Streamable HTTP connections. It discovers actual tool schemas, hashes them, exposes exact locally enabled and policy-allowlisted schemas to Ollama, validates arguments locally, and records policy decisions and redacted tool input/output evidence. Tool metadata and descriptions are treated as untrusted data. Shell, terminal, and filesystem access is reachable only through policy-gated tool contracts with allowlisted executables and bounded argument templates; unrestricted shell access is never exposed to the model.

```sh
prometheus mcp status --config config/mcp.yaml
prometheus mcp discover --server caido_mcp --config config/mcp.yaml
prometheus mcp inventory --run-id RUN_ID --database state/prometheus.sqlite3 --include-schemas
```

`mcp status` is local-only and does not connect to a server. `mcp discover` starts the named server only when its source/release has been reviewed and pinned in the config; the server must be disabled for discovery. Discovery lists the actual advertised input schema, optional output schema, and SHA-256 fingerprint but invokes no tools. A connected assessment records those schemas in its run inventory. Use `mcp inventory --include-schemas` to inspect the persisted schema records. After reviewing discovery results, configure the selected exact schema hash in `config/mcp.yaml`, explicitly enable only reviewed tools and their capability group, and add their exact identifiers to the program's frozen `execution_policy`. Start a new assessment after changing policy or MCP configuration. Credentials are referenced by environment-variable names and values are never displayed. The reviewed Caido server is pinned to v4.4.0 and disabled by default. The supplied profile selects five schema-pinned read tools, including instance metadata. The HexStrike integration was previously exercised with isolated local environments and selected loopback monitoring calls; those local vendor environments have been removed. The operator must install the launcher/backend for the target OS; the profile remains disabled by default.

The pinned Caido server's Kali/Debian build, OAuth login, and discovery steps are documented in [the Caido MCP review](docs/caido-mcp-review.md#operator-run-kalidabian-build-and-discovery-primary); Windows build steps are retained as a secondary path. Historical local binary and owned-fixture Replay checks are recorded there; a new installation still requires the operator to build/install and verify the server.

Active MCP operations can run without an additional per-action prompt only when the exact server/tool is reviewed, enabled, schema-pinned, covered by the frozen policy, and its target arguments are mapped to deterministic scope checks. Any discovered schema that accepts a URL, host, domain, IP, or target must map that argument to a deterministic scope check before it can be exposed to Ollama. The Gateway cannot inspect network requests made internally by third-party servers, so those server capabilities remain disabled until their exact tool behavior is reviewed and mapped. The installed community servers are not started automatically.

## Caido inspection, HAR import, and Replay preview

Use `prometheus caido inspect` to read stored data from Caido. Select a local Caido instance and project dedicated to the authorized data. The project listing covers the instance, and the traffic and sitemap tools read the active Caido project. The Gateway's frozen tool allowlist controls which reads the operator can make. It does not select the project in Caido.

In your MCP profile, enable the reviewed Caido server and select the needed read tools. In the program policy, include the server and each selected identifier, then start and confirm the assessment. Supply its program file, run ID, and MCP profile to each command. If the run uses a custom database or evidence directory, pass `--database` and `--data-root` as well.

| CLI view | Allowlisted identifier | Result |
| --- | --- | --- |
| `projects` | `caido_mcp/caido_list_projects` | Local project information |
| `requests` | `caido_mcp/caido_list_requests` | Up to 20 captured request summaries, optionally filtered with `--filter` (HTTPQL) |
| `request --request-id ID` | `caido_mcp/caido_get_request` | One captured exchange with path, query, headers, available status, and bounded body excerpts |
| `sitemap` | `caido_mcp/caido_get_sitemap` | Stored root entries, or the children of one entry with `--parent-id ID` |

Each successful inspection prints a local evidence ID and the redacted result. For example, replace the placeholders with the values from your assessment.

```sh
prometheus caido inspect request --request-id REQUEST_ID --program PROGRAM_FILE --run-id RUN_ID --config MCP_PROFILE
```

Phase 9 accepts an operator-selected HAR 1.2 file. The original file is copied unchanged into ignored local `recon_data` storage; SQLite records its hash, Caido project/request/response IDs where present, source references, and each URL's decision against the selected program scope. Import makes no network requests. Use `--run-id` to attach the import to an existing run with the same program and scope; otherwise the command creates an import run.

```sh
prometheus caido import-har --file "~/Research/traffic.har" --program config/programs/example-program.yaml
prometheus caido entries --import-id IMPORT_ID
```

The workspace enables local HAR previews (`caido.replay_enabled: true`). Omitting this setting defaults to disabled. The preview command accepts only an in-scope GET request with an inert marker, no captured body/cookies/credentials, and an existing XSS finding from the same run. It creates a policy-checked action preview but does not send the request. Other imported entries remain read-only. The Gateway's Caido Replay adapter maps only credential-free GET/HEAD raw requests into frozen scope and method checks, saves a sanitized attempted-input evidence artifact before dispatch, and captures the pinned v4.4.0 result's parsed request and response as separately linked evidence. It enforces request caps and stops the assessment on MCP/Caido errors, Gateway-truncated results, missing or invalid status/request/response, rate limits, server errors, or redirects outside scope. MCP Replay passed the owned localhost fixture; the general profile remains disabled by default.

```sh
prometheus caido replay-preview --import-id IMPORT_ID --entry-ordinal 0 --finding-id FINDING_ID --program config\programs\example-program.yaml
```

The selected community server is [c0tton-fluff/caido-mcp-server v4.4.0](https://github.com/c0tton-fluff/caido-mcp-server/releases/tag/v4.4.0). It uses stdio MCP and the adapter's stored OAuth login for the local Caido instance. Only set `CAIDO_URL` to a loopback origin (the Gateway enforces this); complete the adapter's OAuth device login once for that exact instance URL. Install the reviewed server for the target OS and expose `caido-mcp-server` on `PATH`, or set `PROMETHEUS_CAIDO_MCP_COMMAND`. Keep `CAIDO_ALLOW_SENSITIVE_HEADERS` unset. The release requires Go 1.25 or later to build from source. Prometheus does not ship the server binary. See [the source review](docs/caido-mcp-review.md) for the pinned commit, dependencies, and capability classes. The server is not started automatically.

## Scope and safety

**Expanded capability direction:** The operator has authorized development of the complete pinned Caido and HexStrike MCP inventories and a later model-training pipeline. See [post-v1 Track 10B and Phases 12–13](IMPLEMENTATION_PLAN.md#post-v1-track-10b--full-caido-and-hexstrike-mcp-capability-coverage). This permission to build and test integrations does not enable them against a public target. The general MCP profile still has both parent servers disabled, Caido Replay is currently a bounded GET/HEAD subset, and only eight HexStrike monitoring tools have passed live local Gateway checks. Installed binaries, discovered schemas, and policy-authorized runnable tools are different states. The current source review and [capability inventory](docs/hexstrike-capability-readiness.md) name the remaining work.

The [full MCP capability path](docs/expanded-mcp-path.md) lists the current Caido and HexStrike boundaries and the steps to make additional tools usable for an authorized program.

The sample program profile uses reserved example domains and is not authorization to test a real asset. A real engagement requires a separately reviewed scope profile and operator confirmation of its exact scope and execution-policy hashes. Active target-side actions execute only when the frozen profile permits the activity, tool, target, method, and budget; there are no routine per-action prompts.

### Validate a program profile

```sh
prometheus program validate --file config/programs/example-program.yaml
```

Validation fails closed for missing fields, duplicate YAML keys, empty scope, invalid host/path patterns, unsupported actions, or unsafe limits. The command prints a canonical SHA-256 scope hash and makes no network request.

Program profiles use exact hostnames by default. A pattern such as `*.example.com` explicitly authorizes subdomains at any depth but does not authorize `example.com`; sibling names remain out of scope. Exclusions take precedence. `path_allowlist` and path exclusions use case-sensitive glob patterns against normalized URL paths; an empty allowlist permits any path on an in-scope host. If `permitted_ports` is omitted, only the standard ports for the permitted schemes are allowed. When provided, it is the complete allowed port list. Non-global DNS is blocked by default. To use a private lab, list an exact in-scope host under `private_lab_hosts`; its DNS answers must stay within private, loopback, or link-local ranges, and excluded ranges still take precedence.

The target HTTP entry point permits `GET` and `HEAD` only. It checks scope before DNS, rejects unsafe or explicitly excluded DNS answers, pins the validated address for the socket connection, re-checks every redirect, and applies the request, timeout, response-size, content-type, concurrency, and per-host rate limits. It asks for identity encoding and rejects compressed responses so later parsing cannot expand beyond the byte cap. It disables environment proxies and does not accept credential or arbitrary headers. Phase 2's crawler uses this client and does not submit forms or perform active validation.

SQLite metadata is stored at `state/prometheus.sqlite3` by default; the ignored `state/` directory is created on first use. The database keeps each run's scope hash and immutable snapshot alongside request, artifact, approval, finding, evidence, crawler, endpoint, cache, and provider records. Schema upgrades are applied automatically while preserving existing Phase 1 records.


### Verified live Caido Replay and HexStrike MCP integration (20 November 2026)

The checked-in example program remains passive. For **a separately activated authorised assessment**, its frozen policy must permit `active_validation`, `caido_mcp`, and the exact `caido_mcp/caido_send_request` tool; a valid source-reviewed schema pin and the current Caido OAuth session must also be present. The new user-facing CLI does **not** use the offline HAR preview or require approval for every request already covered by the run policy:

```sh
python -m prometheus caido replay --program config/programs/YOUR-REVIEWED-PROGRAM.yaml --run-id RUN_ID --raw-file request.txt --host 127.0.0.1 --port 9001 --database state/prometheus.sqlite3
```

The CLI accepts a bounded bodyless GET/HEAD raw request, checks the existing active run and frozen permissions, temporarily enables only the reviewed Caido MCP capability in memory, dispatches through the production Gateway, and prints the returned HTTP status plus execution/evidence IDs. It does not persist expanded tool permissions. The local-only example policies are `config/mcp-authorized-local.example.yaml` and `config/programs/local-owned-target.example.yaml`; the latter assumes a user-owned fixture on `127.0.0.1:9001` and does **not** authorize any outside asset. To reproduce the proven real-traffic CLI integration against a temporary owned fixture (with Caido authenticated and running on localhost:8080):

```sh
python tools/qa/phase9_caido_cli_fixture.py
```

The HexStrike integration is installed in isolated vendor virtual environments. Real live backend monitoring via the production Gateway works for `server_health`, `get_cache_stats`, `get_telemetry`, `display_system_metrics`, `error_handling_statistics`, `get_live_dashboard`, `get_process_dashboard`, and `list_active_processes`. Dashboard and process-list results are reduced to process IDs/counts/status before evidence storage; command lines and recent output are discarded. The live process-list check observed zero active processes; its nonempty projection was tested synthetically. The selected tools belong to the `monitoring` capability group; both that group and each tool must be enabled in the MCP profile, and each exact tool must be allowed by the frozen program policy. The supplied profile keeps the parent server disabled. The HexStrike backend must be started **only on loopback** and stopped after the check, because its upstream routes are not access-controlled; this was verified on the recorded Windows host and native Kali/Debian remains pending. The separate reviewable per-tool schema inventory is generated with `tools/qa/hexstrike_capability_audit.py` and summarised in `docs/hexstrike-capability-readiness.md`. The remaining 142 advertised capabilities are inventoried but have not passed per-tool review or execution checks.

Current stabilization evidence, limits, and outstanding full-suite validation are recorded in [STABILISATION_REVIEW.md](docs/STABILISATION_REVIEW.md).

## Optional native reconnaissance integration (Phase 16)

**Partially implemented:** Subfinder, DNSx, ProjectDiscovery HTTPx, Katana and
WAFW00F have local discovery/parser metadata and explicit offline import support.
These are optional; core operation needs none of them. All five approved pinned executables were installed and version/help checked on the recorded Windows host; native Kali/Debian installation and live target acceptance remain pending. Installed Python
`httpx` is a different tool.

```text
prometheus native status
prometheus native status --json
prometheus native inspect dnsx
```

Status does not execute tools. An optional app `native_tools` section configures
paths, reviewed SHA-256 pins and bounds; defaults are disabled. `native inspect
TOOL --probe` executes version/help only after the reviewed hash matches.
`native import-output --help` explains explicit offline imports into an active
assessment. Imported output is unverified evidence, not proof a tool executed.

Live native reconnaissance remains unavailable pending genuine isolated-host acceptance and the remaining tool-specific runtime mappings. Exact native frozen-policy mappings are implemented and grant no permissions to older profiles. Installation
or `enabled: true` grants no execution permission. No tools are downloaded or
installed automatically. See [actual status and limitations](docs/PHASE16_NATIVE_TOOL_INTEGRATION.md)
and the [contributor guide](docs/NATIVE_TOOL_DEVELOPER_GUIDE.md).


## Historical Phase 16 container checkpoint (8 December 2026)

**PARTIALLY IMPLEMENTED.** The optional immutable, network-disabled HTTPx host,
scoped HTTP broker, exact frozen native allowlist, canonical dispatch and
journal/evidence/replanning integration are implemented. Empty new permissions
preserve historical scope/policy hashes and grant no new authority to existing
runs. Direct-host target execution and the other four live adapters remain
unavailable. Core still requires neither Docker nor WSL.

The normal runner cannot access Docker's named pipe; the normal escalation
request was rejected because this task disables sandbox approval. No ACL,
firewall, telemetry or sandbox settings were changed, and no alternative
executor was used. After explicit approval, all five pinned tools were provisioned separately and passed Windows version/help checks; no image was pulled. At that checkpoint, real native/Ollama acceptance had not run because the environment lacked normally authorized Docker access (an environment/approval gap, not a product-policy prohibition), and the Python base image was still pending. The existing owned-console harness now supports an explicit
native test-host manifest; image preparation never pulls or installs inputs
automatically. Current evidence is in [PHASE16_NATIVE_TOOL_INTEGRATION.md](docs/PHASE16_NATIVE_TOOL_INTEGRATION.md).


Phase 16 approved-input checkpoint: all five tools are now separately installed
and Windows version/help verified; normal `native status` discovers them without
executing anything. WAFW00F's managed environment is also detected. Core settings
remain disabled. The 813-test regression suite passed at that checkpoint; live
native/Ollama acceptance had not run because the environment lacked Docker-engine
access (an environment/approval gap, not a product-policy prohibition), and four
adapters still lack reviewed live mappings. See the current Phase 16 report before
using native capabilities. Installation and successful help output grant no
execution authority.


## Phase 16 system executable correction (9 December 2026)

Use tools already installed on the host. Resolution is an explicit operator path
or system PATH (including Kali's httpx-toolkit); no repository-managed binary
fallback is shipped. Missing tools receive platform-aware installation advice.
`prometheus native install TOOL` shows instructions and offers an operator
recheck; no package manager or sudo is executed. Every upstream tool need not
work on Windows. Docker remains optional.

MCP stdio launchers likewise come from the operator's `PATH` or an explicit
operator-configured path/`command_env` override; shipped profiles contain no
vendored executable fallback. Running a tool from the host does not change its
policy, scope, identity-pin or evidence requirements.

NativeSystemHost now runs the installed HTTPx binary with fixed reviewed argv
through the existing policy/broker/evidence/journal path on an authorised owned
loopback fixture. Genuine `prometheus.exe` + Qwen3.5:4b acceptance passed: one
native HTTP request, evidence, two schema-valid first-run decisions, stop,
restart without duplicate execution and readable summary. Finding-report drafting is not applicable: this observation created no finding.
The temporary native fixture profile and bounded planner projection were fixed
after retained failures; existing assessment profiles/permissions are unchanged.

This resolves the Docker dependency for that normal installed-executable path.
The phase remains PARTIALLY IMPLEMENTED: four other live tool mappings and their
network contracts/fixtures remain open. Native Linux/macOS runtime execution and
general public/HTTPS system-tool egress are not certified. Final full-tree regression: **834 collected/executed/passed**, zero failures/errors/skips/blocked or unexecuted pytest cases, 296.62 s. All previous 813 identities remain; fresh collection matches XML and 218 recorded inputs stayed stable. Compilation, dependency consistency and diff checks passed. See the current
Phase 16 integration report for retained evidence, timings and limitations.


## Phase 17 / 17.1 current status — 9 December 2026

**PARTIALLY IMPLEMENTED at that checkpoint.** The current operator-controlled Phase 17.2 work is recorded below. Earlier appended
checkpoints have been preserved byte-for-byte in the linked historical archive;
they are not additional unfinished requirements or current test totals.

| Area | Implementation | Integration / evidence |
| --- | --- | --- |
| Catalog/schema | Implemented | 48 audited; 10 improved; 45 manual-only flags preserved |
| Evidence-linked advisory review | Implemented/integrated | Existing inventory, CLI, normalization, history and restart checks |
| Local RAG/model advisory path | Implemented | DEMONSTRATED: real populated-index BGE retrieval plus Qwen advisory review; owned local-only service configuration and cleanup confirmed. |
| New skills into executable planner | Not implemented | Existing planner still excludes skill-review observations |
| New runtime capability matcher | Partial | Registry references checked; operational matching for new hypotheses absent |
| New hypothesis execution feedback | Not implemented | Annotation-based advisory dispositions exist; validator-to-hypothesis bridge absent |
| Full Phase 17.1 execution acceptance | Not demonstrated | Advisory acceptance is not the requested validator/replanning sequence |
| Focused evaluation | Package prepared | 12 authored draft cases; 12 selection checks match; 0 independently reviewed |
| Regression | PHASE 17.1 HISTORICAL REGRESSION: 900 passed in 321.12s (0:05:21); 900 collected and distinct executed, zero failures/errors/skips/blocked or unexecuted pytest cases; 241 inputs stable. | Independent verification categories are not summed into pytest counts |

Improving all 48 skills, a durable scheduler, the entire Benchmark V2 and Windows
ports of every optional tool are not Phase 17.1 exit requirements. No manual-only
restriction, assessment permission, model assignment or license was changed.
The unresolved planner/feedback work is missing implementation, not merely a
model-review interruption or a project authorization prohibition.

Checkpoint detail: [Phase 17.1 report](docs/PHASE17_INTEGRATION_COMPLETION.md). Checkpoint receipt: [verification receipt](docs/evaluation/phase17_1-verification-2026-12-09.json).
Historical checkpoints: [exact archived documents](docs/history/phase17-checkpoints-before-17_1-2026-12-09/INDEX.md).

Advisory commands (use the intended assessment database):

```text
prometheus assessment skill-review --save --refresh-inventory --json
prometheus assessment skill-review --with-model --with-knowledge --save --json
prometheus assessment skill-history --json
```

Knowledge review needs a populated local index and configured local models.
These commands do not run validators or turn recommendations into verified findings.


## Phase 17.2 operator-controlled integration — 9 December 2026

**COMPLETE — VERIFIED** for the operator-controlled Phase 17.2 scope. Eligible skill hypotheses enter an explicit
non-executable mode of the existing planner context. Compatibility uses existing
contracts, runtime previews, frozen policy, scope, lifecycle and budgets. Explicit
operator links allow saved workflow/evidence results to update hypothesis history
and subsequent recommendations without initiating validation. Manual-only flags,
original execution checks, schema 28, model roles and user profiles are preserved.

The owned deterministic and genuine Qwen review → operator-approved header observation → evidence reconciliation → stop demonstrations passed. Final Windows regression: **952 collected, 952 distinct executed, 952 passed**, zero failures/errors/skips/blocked or unexecuted cases, 360.25 seconds. All 900 baseline identities remain; 52 cases were added; 261 recorded inputs remained stable. Independent review: **0/12 completed**.
The original fully autonomous Phase 17/17.1 requirement remains separate and incomplete.

Details and verification: [Phase 17.2 integration report](docs/PHASE17_2_INTEGRATION.md).

Operator investigation commands (no validator is dispatched by these commands):

```text
prometheus assessment investigations --include-manual
prometheus assessment investigations --include-manual --hypothesis 1 --with-model --json
prometheus assessment investigation-link --hypothesis 1 --action EXISTING_PREVIEW --operator OPERATOR --rationale REASON
prometheus assessment investigation-reconcile --json
```

Select the intended `--database` / `--run`. Linking preserves separate existing approval/execution. An explicit `--skills-directory` supports isolated configuration homes.
