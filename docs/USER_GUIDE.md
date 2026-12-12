# Using Prometheus

Prometheus is the command you type after installation. On Kali Linux and other Debian-based hosts, run `prometheus` inside the activated environment or use the installed console command. A Windows portable build (`prometheus.exe`) is retained only as a secondary compatibility artifact. The first steps below work locally without contacting a target. Installation details: [Kali/Debian](installation-linux.md) (primary), [Windows](installation-windows.md) (secondary) and [macOS](installation-macos.md) (secondary, unverified). Recorded local evidence currently comes from Windows and Ubuntu WSL; native Kali/Debian acceptance is the required next evidence.

## First local check

Install the package from the repository with a supported Python version, then run:

```sh
python -m pip install -e .
prometheus --help
prometheus program validate --file config/programs/example-program.yaml
prometheus recon run --program config/programs/example-program.yaml --target https://app.example.test/ --plan-only
```

These commands were checked on the recorded Windows host; native Kali/Debian is the primary target and its acceptance run is still required. The example uses a reserved test hostname. The final line prints a valid plan, hashes, request/depth limits, and **“No network request was made.”** It is a configuration demonstration, not a vulnerability scan. To exercise existing synthetic finding fixtures without contacting a target, install `.[test]` and run `python -m pytest -q tests/test_phase4_fixtures.py`; this is for development, not proof of real target detection.

## One target, one confirmation

Testing one authorized target in depth used to mean repeating the permission questions for every path and every day. An **engagement** saves that decision once:

1. **Create it once.** `prometheus engagement create --name mytarget --target https://app.example.test/ --rules-url https://example.test/rules --rules-summary "Bounded testing is permitted." --operator you`. It prints the frozen scope and policy hashes and asks for one confirmation. For an operator-owned lab app: `prometheus engagement create --name lab --lab --target http://127.0.0.1:3000/ --yes`.
2. **Optionally select it.** `prometheus engagement use mytarget` makes it the default for later commands in that environment. `prometheus engagement list` shows saved engagements; `prometheus engagement show mytarget` shows one.
3. **Run normally.** `prometheus recon run --target https://app.example.test/api/orders` (or pass `--engagement mytarget`). Any URL inside the confirmed origin, port, paths and exclusions proceeds without more setup questions. With `--engagement`, this command performs bounded discovery only: start an assessment with `prometheus assessment start --engagement mytarget --operator you`, then run `prometheus assessment sequence --program <engagement program.yaml> --run <id> --target <url>` to add analysis and the policy-permitted checks.

If the URL is outside the saved scope, the command refuses and names the engagement; it never widens scope by itself. `prometheus engagement edit mytarget --max-requests 500` (or `--depth`, `--rate`, `--excluded-paths`, `--authorized-check`) records the change, archives the old profile and requires a fresh confirmation. Confirmations expire after 30 days by default (`--valid-days`, `0` means no expiry), and a changed profile byte, scope hash or policy hash is refused until re-confirmed. Engagements live under `PROMETHEUS_HOME` (or the platform user-data directory), so they are found from any working directory. Old URL-first profiles can be copied with `prometheus engagement migrate`.

An engagement confirms *scope and policy only*. It is not an action approval: Tier 2 synthesized payloads and policy exceptions still require their own explicit approval.

### Review a Tier 2 custom request

Custom probes are **potentially state-changing**, including when an application
assigns side effects to GET. They do not use the read-only validator contract.
The approval view shows the actual preview's method, URL, headers, content type
and body, plus its approval hash. Sensitive header/body values are masked for
display; the stored request and hash are not rewritten. Current contracts still
reject sensitive or unsupported headers; display masking does not permit them.

Before the confirmation prompt, **WARNING** identifies PUT, PATCH and POST with
a body. **HIGH RISK** notices identify body fields suggesting roles, permissions,
admin privileges, ownership, email/password changes or another identity's
identifiers. These field heuristics are deliberately conservative and cannot
prove that other requests are safe. Check the exact intended effect and the
authorized test identity before approving each request.

The destructive-pattern regex denylist is **a backstop only**. It misses
application-level changes and is not a read-only guarantee. The frozen policy
and scope checks remain authoritative, and explicit, unexpired, single-action
approval of the exact request is the operator safeguard. A saved engagement or
an earlier custom request's approval never authorizes a new custom action.

Review the response and actual application state before another approval.
Unexpected application, privilege, ownership or identity changes are stop
conditions: use the existing `prometheus workflow stop` command and investigate
before proceeding. There is no generic automatic business-state detector or
automatic rollback; even one request can have side effects.

To try the whole flow without a public target, use the owned lab: [LAB_SETUP.md](LAB_SETUP.md) starts a loopback fixture and creates the `--lab` engagement, and [LAB_ACCEPTANCE.md](LAB_ACCEPTANCE.md) is a recorded end-to-end run with its real output and its limits. The fixture is deliberately vulnerable, binds loopback only, and must never be exposed.

## Find the right command

Run `prometheus help` for a starting menu, `prometheus help knowledge` for one command group, or `prometheus help knowledge ingest` for one command's required options, explanation, and example. `prometheus help all` lists every command and a sample invocation. The normal `prometheus knowledge ingest --help` also shows an example. On a secondary Windows build, use the same arguments after `prometheus.exe`.

Use `prometheus help training` if you are adding PDFs or subtitles: it explains how RAG indexing differs from model fine-tuning. Sample paths and IDs in help are templates, not files that already exist on your computer. Check a file's complete name and extension before using `--file`.

Saved `.html` and `.htm` files also require `--source-url` with the original HTTP or HTTPS page address. This is stored for citation; ingestion never downloads the page. Run `prometheus help knowledge ingest` for a complete saved-HTML example. If the original page URL is unknown, verify it from the source before ingestion rather than inventing one.

For one permitted public HTTPS page or PDF, `prometheus knowledge add --url URL` fetches and indexes it after a single local-use confirmation. Optional `--domain`, `--attribution`, and `--license-note` improve metadata; omitted publisher or license details are marked unverified. `prometheus knowledge ask --question "..."` retrieves cited passages and asks the configured local chat model for an answer. To stop using a bad source, run `prometheus knowledge remove "unique filename fragment"` and then `prometheus knowledge index`. Removal excludes it from retrieval but keeps the historical raw copy and audit record; it is not physical erasure or model unlearning.

## Local models and knowledge

Install and start Ollama separately. `config/app.yaml` names the primary, fallback, comparison and BGE-M3 embedding tags. Run `ollama list` and `prometheus models status` to compare installed tags with the configuration. If Ollama is absent, reconnaissance and plan-only commands still work; model-backed analysis will report failure. Do not interpret an analysis failure as a safe target. For optional document/PDF retrieval, install `.[rag]`, inspect `prometheus knowledge --help`, and follow the [AI/RAG guide](AI_AND_RAG.md). Source material needs permission for local use. Indexing does not train model weights.

## Add an authorized target

For the simplest supported route, run `prometheus recon run --target https://YOUR-EXACT-AUTHORIZED-HOST.example/` and follow the prompts. Enter the actual written permission source, allowed activity, your label, exclusions, and which currently supported checks that source permits. Leave check selection blank for passive-only collection; to preselect checks, pass `--authorized-check security_headers,inert_marker_xss,sqli`. The CLI derives an exact host and limited URL scope, saves the profile locally, and asks you to confirm the displayed scope and policy. After successful collection and analysis, it automatically runs only the selected supported checks whose policy and evidence requirements are met. Security-header observation is one HEAD request; inert-marker XSS is one GET with a non-executable marker. The optional `sqli` check compares baseline, control and quote responses using fixed synthetic values on observed GET/form inputs; it does not authenticate, extract data, or establish verified impact. These narrow checks are not comprehensive vulnerability coverage. A written source must name the exact host and permit selected activity; an article about a different host is not permission. The placeholder above is not an authorized target.

For a complex engagement, create a separate reviewed YAML profile using `prometheus program create --help` or the [example profile](../config/programs/example-program.yaml). Validate with `prometheus program validate --file PATH`, then start using `prometheus assessment start --help`. Confirm both displayed hashes. `prometheus recon run --plan-only` checks the plan without contacting the host. The [assessment workflow](ASSESSMENT_WORKFLOW.md) explains the frozen policy. Do not copy example permissions into a real program without checking its current written rules.

## Understand results and control a run

To review findings, run `prometheus finding list`, `prometheus finding show`, or
`prometheus finding verify`. They select the latest assessment and present readable
numbered choices. `prometheus evidence list` and `prometheus evidence show` use the
same approach. No run, finding, or evidence ID is required. Use `--assessment 2`
for the second-newest assessment; its target and start time are shown. Verification
offers only the selected finding's linked test evidence and prompts for an operator
label, rationale, and personal confirmation of demonstrated impact. Cancellation
or a failed verification leaves the finding unchanged. These commands are local.

`prometheus results` summarizes the latest run without requiring an internal ID. `prometheus analyze` retries local analysis of up to three saved pages. `prometheus assessment status --help`, `prometheus finding list --help`, and `prometheus evidence list --help` show detailed records when needed. A discovered path is only an observation; a candidate is a hypothesis; a bounded negative test applies only to its exact request; a verified finding needs reproducible evidence and human confirmation. “No verified vulnerability” is not a clean bill of health.

An activated policy can permit routine checks without repeated prompts. `prometheus assessment run --help` invokes only supported native validation candidates (header observation, inert-marker XSS, and bounded SQL syntax comparison) under that policy. It does not automatically run every skillfile or HexStrike tool. Pause, resume, or stop using `prometheus assessment pause --help`, `resume --help`, and `stop --help`. Scope/policy exceptions need a new reviewed configuration rather than a model suggestion.

Report commands are `prometheus report draft`, `check`, `signoff`, and `export`; run each with `--help` for required fields. Exports remain local Markdown/JSON. No command submits to a bounty platform. See [README report example](../README.md#report-drafts-and-local-export).

## MCP and troubleshooting

`prometheus mcp status` reports configuration and optional executable availability; it is not a server health check. `prometheus caido replay-preview --help` previews a selected saved request without sending it. Actual Caido Replay needs a running local Caido service, reviewed MCP server, enabled tool and exact frozen policy. HexStrike has only eight verified loopback monitoring reads; the remaining discovered schemas are not ready for general execution. See [MCP integrations](MCP_INTEGRATIONS.md).

| Symptom | What to check |
|---|---|
| Command not found | Install the package, activate the development environment or use the full native bundle executable path. |
| Program denied | Recheck exact hostname, written source, exclusions, current profile and both hashes. |
| No pages collected | Check saved run status, DNS/network failure, plan limits, and scope decision. This is not a negative bug result. |
| Analysis timed out/invalid JSON | Check `prometheus models status`, model tag, memory and configured timeout; retry saved pages with `prometheus analyze`. |
| MCP dependency unavailable | Use an adapter already on the host `PATH` (for example a distro- or `go install`-provided launcher); otherwise install the reviewed OS-specific adapter/backend and set its override. Then check config and `prometheus mcp status`; installation alone never authorizes target calls. |
| Report cannot sign off | Inspect missing fields, stale hash, linked evidence and human-confirmation requirements. |

Local data locations and possible external transfer are described in [PRIVACY_AND_DATA.md](PRIVACY_AND_DATA.md).

For a nondefault evidence directory, pass `--data-root PATH` to `assessment run` or `assessment sequence` together with the matching `--database PATH`. The default remains `recon_data`. See [stabilization results](STABILISATION_REVIEW.md).
