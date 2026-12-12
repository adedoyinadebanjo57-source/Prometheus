# Caido MCP source review

**Review date:** 2026-11-16

**Local binary status (10 December 2026):** The previously reviewed Windows
binary and local vendor copy were removed from this checkout. The record below
preserves its historical verification details; operators must install the
reviewed OS-specific launcher separately and expose it on `PATH` or set
`PROMETHEUS_CAIDO_MCP_COMMAND`. Linux verification remains outstanding.

**Selected release:** `v4.4.0`

**Resolved source commit:** `d30175cd2f79c7468de8482cfd1b5b555b8dcdc8`

**Repository:** [c0tton-fluff/caido-mcp-server](https://github.com/c0tton-fluff/caido-mcp-server)

**License:** MIT (per the pinned source's `LICENSE` file)

This is a community project, not an official Caido component. The source was checked out at the release tag and inspected locally. The release describes 70 MCP tools and 6 read-only resources. The server uses stdio MCP and the Caido GraphQL API; the source module declares Go 1.25.0 and pins dependencies in `go.mod`/`go.sum`.

## Dependency and runtime review

Direct Go modules declared by the pinned release:

- `github.com/Khan/genqlient v0.8.1`
- `github.com/caido-community/sdk-go v0.5.1-0.20260610122908-f03a805241ce`
- `github.com/google/jsonschema-go v0.4.3`
- `github.com/gorilla/websocket v1.5.3`
- `github.com/modelcontextprotocol/go-sdk v1.8.0`
- `github.com/spf13/cobra v1.10.2`
- `github.com/vektah/gqlparser/v2 v2.5.64`

The server's `serve` command reads `CAIDO_URL` and either a local-session `CAIDO_ACCESS_TOKEN` or a token from its OAuth store. The OAuth profile forwards only `CAIDO_URL`. The adapter reads its per-instance OAuth store under the current Windows user profile and can refresh the session. The Gateway now rejects a Caido URL unless it is a loopback HTTP(S) origin. Use the same loopback URL at login and at discovery. The opt-out `CAIDO_ALLOW_SENSITIVE_HEADERS` variable is not forwarded and must remain unset.

The source's `readOnlyAnn` marks reads as `readOnlyHint: true` and `openWorldHint: false`. The Gateway now requires those annotations for any Caido capability configured as read-only. Sensitive request headers are redacted by the server's HTTP parser unless its opt-out variable is set, and Gateway output is also sanitized. Response bodies may still contain secrets or personal data, so Gateway redaction remains enabled.

## Initial least-privilege candidates

The configuration pins the eight read-only schema fingerprints verified on 2026-11-19. The server is disabled by default. Its profile selects the instance metadata, project list, request list, single request, and sitemap tools. Each read requires the exact tool in the confirmed assessment policy.

- `caido_get_instance`
- `caido_list_projects`
- `caido_list_requests`
- `caido_get_request`
- `caido_diff_responses`
- `caido_get_sitemap`
- `caido_list_scopes`
- `caido_list_findings`

Only enable a tool after comparing its discovered input schema, schema hash, server version, and annotations with the pinned source. `caido_get_request` can return request and response bodies when requested; these remain untrusted input and pass through Gateway redaction.

## Capabilities kept disabled

- `caido_send_request`, `caido_batch_send`, `caido_edit_request`, `caido_race_pipeline`, and `caido_race_window_send` can send traffic. `caido_race_window_send` uses raw sockets and explicitly bypasses the Caido proxy.
- Workflow execution, Automate task control, interception forward/drop, and tamper or pass-through controls can start or alter activity.
- Project, scope, environment, finding, filter, replay-session, replay-collection, and tamper CRUD tools can mutate Caido state.
- `caido_get_replay_entry` returns a decoded raw request without passing that request through the server's header redactor. `caido_get_automate_entry` returns fuzz payloads. Neither is in the initial allowlist.
- The `is_in_scope` tool reports Caido's project scope; it must not replace the app's frozen program scope.

Replay remains disabled in the general MCP profile. Its runtime-discovered v4.4.0 schema fingerprint is pinned, and later owned-localhost fixture runs verified live Replay under a separately activated frozen policy; see the final section of this review. The reviewed and hash-verified Windows executable was previously staged at `tools/vendor/caido/v4.4.0/caido-mcp-server.exe` (gitignored) and was removed from the local checkout on 10 December 2026. The Gateway has a deterministic adapter for the pinned server's raw HTTP text, host, port, TLS, and cookie-jar arguments. It only maps bounded, bodyless GET/HEAD requests with credential-free headers and common credential query keys into frozen scope, method, tool-policy, and budget checks. Before dispatch, it saves the sanitized attempted request as immutable tool_input evidence; timeout attempts retain this record. Pinned v4.4.0 source defines SendRequestOutput.StatusCode at the top level, with Request and Response as separate ParsedMessage objects and an Error field. The Gateway now reads the top-level status, records the server-returned parsed request and response as separate immutable tool_request and tool_response artifacts/evidence, links each to the attempted input, and links the combined tool output to both. These returned fields are recorded as server-reported parsed messages; the adapter does not assert that the returned request proves the exact bytes sent on the wire or any Caido-side modification.

The adapter stops the assessment on MCP or Caido errors, an output truncated by the Gateway size cap, a missing/invalid HTTP status, missing parsed request/response, HTTP 429, HTTP 5xx, or a redirect outside or unverifiable against frozen scope; it never follows redirects. A ParsedMessage.truncated body flag is preserved in its response evidence because status and headers can still be inspected. The existing CLI replay preview is a policy-checked preview only and sends no request. The separately verified live CLI path requires an activated assessment and preserves the same boundary.

## Pinned v4.4.0 Replay result contract

- SendRequestOutput exposes top-level statusCode, request, response, and error. Request and response use httputil.ParsedMessage (firstLine, headers, body, bodySize, truncated, and optional fingerprint). The Python adapter's status and evidence extraction follows these pinned source types.
- Regression fixtures now use the pinned field layout. They check top-level 429/5xx/redirect handling, the Caido error field, missing request/response failure, and linked request/response evidence.
- Runtime discovery on 2026-11-19 recorded the advertised schemas. The live read-only metadata check and its result are documented below.

## Operator-run Kali/Debian build and discovery (primary)

Kali/Debian is the primary platform. Install Go 1.25+ from the distribution or the official toolchain, then build the pinned release:

```sh
sudo apt install -y git caido
# Confirm: go version is >= 1.25; install a current toolchain if apt is older.
source_dir="$HOME/caido-mcp-server-v4.4.0"
git clone --branch v4.4.0 --depth 1 https://github.com/c0tton-fluff/caido-mcp-server.git "$source_dir"
cd "$source_dir"
go build -ldflags "-X github.com/c0tton-fluff/caido-mcp-server/v4/internal/buildinfo.version=$(git describe --tags)" \
  -o caido-mcp-server ./cmd/caido-mcp-server
./caido-mcp-server --version
export PATH="$source_dir:$PATH"
```

Keep the same shell so the executable stays on `PATH`, or set `PROMETHEUS_CAIDO_MCP_COMMAND=/absolute/path/caido-mcp-server`. Start Caido, complete device login in your own terminal with your loopback URL (`caido-mcp-server login --url http://localhost:8080`), then run:

```sh
prometheus mcp discover --server caido_mcp --config config/mcp.yaml
```

The supplied `config/mcp.yaml` resolves the operator-installed `caido-mcp-server` from `PATH`; `PROMETHEUS_CAIDO_MCP_COMMAND` is the authoritative override. No repository-managed binary fallback is configured. The Gateway enforces a loopback Caido URL and requires the exact pinned schema and frozen policy before any call.

## Operator-run Windows build and discovery (secondary)

This checkout already has a verified local build. For discovery from the repository root, add its directory to the current PowerShell session's PATH and skip the rebuild. Use the session where the local Caido URL and access token are set.

```powershell
$env:PATH = (Resolve-Path '.codex-tmp-go1274').Path + ';' + $env:PATH
```

The following rebuild procedure is for a fresh checkout with Go 1.25+.

```powershell
$source = Join-Path $env:LOCALAPPDATA "caido-mcp-server-v4.4.0"
git clone --branch v4.4.0 --depth 1 https://github.com/c0tton-fluff/caido-mcp-server.git $source
if ($LASTEXITCODE -ne 0) { throw "Pinned source checkout failed." }
Push-Location $source
try {
    go version
    go build -ldflags "-X github.com/c0tton-fluff/caido-mcp-server/v4/internal/buildinfo.version=$(git describe --tags)" -o .\caido-mcp-server.exe ./cmd/caido-mcp-server
    if ($LASTEXITCODE -ne 0) { throw "Pinned Caido MCP build failed." }
    .\caido-mcp-server.exe --version
    if ($LASTEXITCODE -ne 0) { throw "Pinned binary version check failed." }
} finally {
    Pop-Location
}
$env:PATH = "$source;$env:PATH"
```

Confirm the binary reports v4.4.0 and keep the same PowerShell session so the executable remains on PATH. Start Caido locally. Complete device login in your own terminal using the exact URL from the project dotenv file, for example `caido-mcp-server login --url http://localhost:8080`. Follow the browser prompt. The login command verifies the credential with a read-only project-list request. After login succeeds, run:

```powershell
.venv\Scripts\python.exe -m prometheus mcp discover --server caido_mcp --config config/mcp.yaml
```

This explicit discovery command starts the reviewed, disabled MCP process and lists its actual tools and input/output schemas without invoking any tool. Review the advertised inventory and hashes before changing configuration. The real assessment connection and tool calls still require the exact schemas to be configured and included in the new run's frozen execution policy.

## Verification and remaining prerequisites

Go 1.27.4 built the reviewed source commit on Windows. The executable reported v4.4.0. Its SHA-256 is `5dc2e3c730728d276c3d4cfb9d5be95d95274f3810148921001cabb66f34557e`.

The upstream `go test -count=1 ./...` run exited 1. One Windows assertion failed in `TestTokenStore_SaveWritesRestrictivePermissions` (observed mode 0666, expected 0600). The other packages with tests passed. Effective Windows ACLs and the dependency vulnerability scan remain unverified.

On 2026-11-19 the Gateway persisted all 70 advertised tool records, including 69 output schemas. The eight read-only candidates advertised the expected read-only and closed-world annotations. The initial instance metadata call returned a GraphQL runtime operation error. A later OAuth run returned version 0.59.1 and platform Windows from the local instance. A separate one-read run retrieved operator-selected synthetic exchange 262 and verified its evidence hash. The Phase 9 verification records in the implementation plan identify both runs.

## Primary references

- [v4.4.0 release](https://github.com/c0tton-fluff/caido-mcp-server/releases/tag/v4.4.0)
- [Pinned `go.mod`](https://raw.githubusercontent.com/c0tton-fluff/caido-mcp-server/v4.4.0/go.mod)
- [Pinned `README.md`](https://github.com/c0tton-fluff/caido-mcp-server/blob/v4.4.0/README.md)
- [Caido documentation: community MCP tutorial](https://docs.caido.io/app/tutorials/mcp.html)
- [Pinned v4.4.0 SendRequestOutput types](https://pkg.go.dev/github.com/c0tton-fluff/caido-mcp-server/v4@v4.4.0/internal/tools)
- [Pinned v4.4.0 ParsedMessage and Header types](https://pkg.go.dev/github.com/c0tton-fluff/caido-mcp-server/v4@v4.4.0/internal/httputil)
- [Pinned v4.4.0 README build and authentication instructions](https://raw.githubusercontent.com/c0tton-fluff/caido-mcp-server/v4.4.0/README.md)

## Verified live Phase 9 acceptance (19 November 2026)

Later verification supersedes prior statements above that no Replay was executed. Actual Caido backend v0.59.1 and reviewed Caido MCP v4.4.0 completed an original GET returning HTTP 404 and a modified GET returning HTTP 200 with expected JSON marker against a temporary owned localhost fixture. Both calls used the production Gateway, an operator-activated frozen scope/tool policy, and **no per-request prompts**. Run `40ed9a27-ea8f-4844-9105-f29dc65a65ef`; immutable evidence in `state/phase9-local-replay.sqlite3` and `state/phase9-live-evidence/`. `config/mcp.yaml` remains default-disabled for safety; that is not a Phase 9 failure. See `docs/mcp-integration-handoff.md` for the precise execution/evidence IDs and reproducible script.
