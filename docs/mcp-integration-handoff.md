# MCP integration handoff — historical verification record (19–20 November 2026)

**22 November update:** The historical two-tool HexStrike proof below has expanded to eight verified monitoring reads; the other 142 advertised schemas are not operationally certified. The approved Windows + WSL installation and the remaining MCP server gaps are recorded in [the current inventory](mcp-ecosystem-readiness.md). Phase 9's owned-localhost Replay acceptance remains passed.

Working repository: the local checkout. Preserve pre-existing uncommitted changes. Backup: `state/backups/assistant-20261119/` (gitignored). The global example program is intentionally passive; non-interactive authorised active-test executions use a separate frozen operator-confirmed profile. This handoff contains historical checkpoints; [the 22 November Windows + WSL inventory](mcp-ecosystem-readiness.md) is the current dependency and wider MCP registration status.

## Phase 9: Caido live Replay verified (Items 6 and 10 closed for controlled fixture)
- Caido desktop/backend was started on loopback port 8080 with stored local OAuth. The reviewed `caido-mcp-server v4.4.0` is copied to `tools/vendor/caido/v4.4.0/caido-mcp-server.exe`; SHA256 `5dc2e3c730728d276c3d4cfb9d5be95d95274f3810148921001cabb66f34557e`.
- Real `caido_send_request` fingerprint `402a6eb2d453db17a1eb71d9792c17687f9eb1d022beba19aabc853784f1ce42` pinned in `config/mcp.yaml` (generic parent remains disabled).
- Run `40ed9a27-ea8f-4844-9105-f29dc65a65ef`: GET `/phase9-proof` returned 404 (execution `8982081d-fc19-407d-9ac8-c320fea2dec6`, evidence `e7fd661d-48ad-43d0-9822-8421082cab75`), modified GET `/phase9-proof?marker=cyberai-local` returned 200 with expected JSON marker (execution `856e18eb-d4ce-4bfb-a594-3f208afccaf7`, evidence `d7a83650-7b86-46f2-9cbc-1a46fc433606`).
- Both operations used one standing-policy activation and no separate request prompts. The Gateway captured attempted input, server-reported parsed request/response, output, timestamps, hashes, and decisions in `state/phase9-local-replay.sqlite3` and `state/phase9-live-evidence/`.
- Reproduce against the owned ephemeral local fixture only: `.venv\Scripts\python.exe tools\qa\phase9_caido_local_fixture.py`. Requires a running authenticated Caido localhost instance. The separate HAR preview switch is not network Replay.

## Phase 10: HexStrike actual connection and monitoring verified
- Source commit `d689933ff579d839c676c82b231f8e98326c5f04` cloned in `tools/vendor/hexstrike/pinned/` (gitignored). Canonical source bytes were hash-verified (Git for Windows autocrlf disabled in that vendor checkout).
- Source SHA256 files: `hexstrike_mcp.py = 6274ad945e282ecd94c4ef58ba33f26b5ea79d1aec750af3594cdb118b31db2c`, `hexstrike_server.py = 590a31b5e2115331d8ef56abbd73880ebd98a1c66a64e8c8bc99a78c5907a675`, `requirements.txt = 16eaaad37d7f006a177ec5998836f902203c46a2156e5eeb454ddae1a378d633`.
- Two separate isolated venvs: `tools/vendor/hexstrike/mcp-env` has `mcp==1.24.0` with working upstream `FastMCP` import; `tools/vendor/hexstrike/backend-env` has backend dependencies. Both passed `pip check`. Prometheus's own `.venv` still pins `mcp==2.3.0`.
- `tools/qa/hexstrike_backend_loopback.py` generates a Windows-only compatibility runtime copy in ignored `state/hexstrike_runtime/` to replace Linux `/tmp/hexstrike_envs`, `/tmp/hexstrike_files`, and the `which` health check with stdlib `shutil.which`. On explicit launch it verifies the backend source hash and binds to `127.0.0.1:8888`. Its HTTP filter permits only the health and cache-statistics GET routes for the local host. Stop the fixture after use. Original pinned source remains unchanged. The backend is NOT left running.
- The real backend returned HTTP 200 to `GET /health`. The original HexStrike MCP client negotiated via Prometheus MCP Gateway SDK v2.3 and advertised 150 tool schemas. `config/mcp.yaml` contains exact fingerprint pins for two permitted monitoring tools: `server_health=2e79b1cb4fb7bc4bc539a90bf5ca280a8842ce9fa00c4b240392dd71c6827b01`, `get_cache_stats=17f8c05db46ec4033d22eefe1f878632109b8e803569be7a90ea58692af38345`. MCP runtime server version reported `hexstrike-ai-mcp@1.24.0`; backend version `6.0.0`.
- Final fully separated runtime verification run `dbde3c01-3bfa-468d-b25b-6202b3ab7fd1` used `tools/qa/phase10_hexstrike_monitor.py`. Production Gateway connected with 150 advertised schemas, 2 enabled monitoring tools. `server_health` executed `52771c78-ed7e-4891-bcd8-aaf40413d73c`, evidence `f1a10393-c048-4212-a526-870290277fdf`; `get_cache_stats` executed `2327cd79-e191-435f-8a6a-6ec51fcb0cb5`, evidence `3b4bd311-d4cf-4200-a0e7-c70bcb249876`. No target-side/offensive commands were invoked. Evidence in `state/phase10-live-health.sqlite3` and `state/phase10-live-evidence/`.
- The global MCP server remains disabled by default. Use a specific operator-reviewed per-run policy to activate monitoring. Unreviewed active or arbitrary-shell tools are not automatically allowed simply by being advertised.

## Work remaining for broad HexStrike tool execution
- **150 advertised does NOT mean 150 operational**. Many platform-specific security-tool executables are absent on Windows; upstream health reported missing essential binaries. Catalogue the exact advertised arguments and external requirements, then add validated tool-specific policy metadata (targets/methods, activity classes, execution budgets) and local integration tests.
- The upstream backend includes unauthenticated command routes, so never expose it beyond loopback or keep it running outside a controlled assessment. Widen tool access only after the Gateway can enforce scope for the specific capability.
- The basic MCP install/import and live monitoring blockers are resolved. Finish the broader per-tool orchestration and external dependency installation without reverting to Phase 0 or reopening Phase 9.

## Checks
```powershell
# Run from the repository root.
.\.venv\Scripts\python.exe -m prometheus mcp status --config config/mcp.yaml
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m compileall -q src tests tools\qa
.\.venv\Scripts\python.exe -m pip check
tools\vendor\hexstrike\mcp-env\Scripts\python.exe -m pip check
tools\vendor\hexstrike\backend-env\Scripts\python.exe -m pip check
git diff --check
```


## 20 November 2026 follow-up — user-facing Replay CLI and verified HexStrike monitoring

- Re-verified the **actual Caido backend** and production MCP Gateway against the owned fixture: run `0e6f0fee-d70b-4ed1-ae54-3578b8dd7fd5`; original GET returned HTTP 404 (execution `5ad5cd6a-6419-4664-bb0e-f501ab582cb1`), modified GET returned HTTP 200 (execution `7b5e48d4-4c03-47d2-9d7c-6fd9ba0986ad`). No individual approval prompts; artifacts stored locally.
- Added the real user CLI `prometheus caido replay` with `--program`, `--run-id`, `--raw-file`, `--host`, `--port`, `--tls`, `--config`, and database/output options. It validates a previously activated, frozen assessment policy and uses the actual MCP Gateway; the disabled default profile is not permanently changed.
- End-to-end subprocess-driven CLI test against a temporary owned localhost fixture **PASS**: run `4069cb51-3d90-479f-b780-222ca5a4a758`; original returned 404 (evidence `cf852911-78f9-45fb-be86-3076d4a99a36`), modified returned 200 (evidence `02529833-9d53-4cf6-a27e-0895b356cb62`); script `tools/qa/phase9_caido_cli_fixture.py`. A Typer `CliRunner` integration attempt was unsuitable for spawning the stdio MCP process (mock stdout lacks fileno); the actual subprocess CLI test uses ordinary OS pipes and passes.
- Re-verified real HexStrike Gateway monitoring with backend bound to `127.0.0.1:8888`: run `f8fbad64-019e-4fbc-ada2-cd88acba0e31`; 150 schemas advertised and 2 monitoring tools completed without MCP errors. The loopback backend was terminated afterward.
- Generated operator-reviewable `config/mcp-authorized-local.example.yaml` and `config/programs/local-owned-target.example.yaml` from validated configurations. Both are *examples*, not authority to test unrelated targets.
- Generated an offline full schema/field inventory of all 150 advertised HexStrike tools in ignored `state/hexstrike-tool-inventory.json`, with a tracked summary in `docs/hexstrike-capability-readiness.md`. Only two monitoring capabilities are functionally verified; broad HexStrike tool execution still depends on per-tool review and often missing Windows binaries.
