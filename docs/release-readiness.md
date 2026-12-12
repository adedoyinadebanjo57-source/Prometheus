# Prometheus release readiness and operator quick-start

**Current public-source status (12 December 2026):** The separate public repository [rsihcahna/Prometheus](https://github.com/rsihcahna/Prometheus) exists but is empty. The history-free source archive is a local review candidate only; no source files have been pushed. The original repository history remains private. Native bundles remain outside the reviewed release scope because their third-party notice/source manifest is incomplete. See the [release audit](PUBLIC_RELEASE_AUDIT.md).

**Historical 30 November 2026 release review:** Rights were confirmed for the tracked planning artifacts and original commits. The old Git history contained an author email that must remain private. The current source archive excludes binary PRD exports and requires its own exact-tree review; see the [history-free source release procedure](PUBLIC_SOURCE_RELEASE.md).

This is a contributor-ready alpha, **not a production-readiness certification**, for **explicitly authorized** assessments. Kali/Debian is the primary target; the Windows portable folder is a secondary compatibility artifact. The current simple command is `prometheus recon run --target URL`: it derives a narrow scope from the pasted URL and prompts for a written permission source, exclusions, supported check selection, and confirmation. It is passive-only unless the operator explicitly selects checks permitted by the written rules. After successful local analysis it can run only the native header-observation, inert-marker XSS and bounded SQL syntax checks under the frozen policy. The checked-in `example-program` profile uses a reserved example domain and cannot authorize a real target. Complex programs still use an explicitly reviewed profile. See the [Kali/Debian install guide](installation-linux.md) (primary) and the [user guide](USER_GUIDE.md); [Windows first-run](first-run-windows.md) is secondary.

**27 November 2026 portable build (historical, secondary):** `dist\prometheus\prometheus.exe` is a self-contained Windows folder distribution. Copy its entire folder to a writable location on another Windows computer; the use computer needs no Python or virtual environment. The copied build completed first-use and saved-profile plan-only checks without `.venv` on this computer. Operation on a different computer, external services, and wider MCP tool coverage remain separate checks.

**22 November 2026 recheck:** The repository's 355 tests passed. Local Ollama 0.40.17 was started for the smoke check; all four configured chat/embedding models were installed. This recheck did not rerun the earlier model or knowledge benchmarks. Phase 12 is now skill-catalog and training-readiness work; model training is deferred to separately authorized Phase 13. The wider requested MCP ecosystem remains unregistered as detailed in the [Windows + WSL inventory](mcp-ecosystem-readiness.md).

**Later 22 November product-direction update:** PRD v1.5 authorizes development of complete pinned Caido/HexStrike coverage (Track 10B) and an operator-controlled Phase 13 training workflow. This release status is unchanged: the local Replay fixture and eight HexStrike monitoring reads are the verified MCP subset. Caido and HexStrike were not listening in the most recent local status check, and no public-target call or model training run was made by this documentation update.

## What is ready

| Workflow | State | Prerequisite |
| --- | --- | --- |
| Local profile validation, planning, run inspection, export, backup and restore | Available | Portable folder or Python source package; a real run requires reviewed authorization. |
| Bounded crawl, saved-artifact analysis, policy-selected header/XSS/SQL checks, evidence and report drafts | Available for supervised use | Activated frozen policy; checks require explicit written-rule allowance and operator selection; Ollama and configured models for analysis; human review of findings. |
| Local BGE-M3 knowledge indexing, retrieval and frozen evaluation | Available | Local Ollama models and licensed reference material. Indexing is retrieval, not model training. |
| Caido Replay through the MCP Gateway | Verified on an owned local fixture | Running local Caido/OAuth, exact schema pin, enabled tool and action class in a new frozen policy. Current sample policy does not authorize it for a real target. |
| HexStrike MCP | Eight loopback monitoring reads verified | Isolated reviewed backend and a policy that names each read tool. The other 142 advertised tools are not certified or enabled. The process-list live check had zero active processes. |
| Optional translation for retrieval | Advisory only | Explicit cloud-transfer confirmation. The held-out quality gate failed; translated text is ineligible for training. |

## First supervised use

1. On Kali/Debian follow the [source install](installation-linux.md) and run `prometheus --help`. The Windows portable route is secondary: follow [portable setup](first-run-windows.md) and run `.\prometheus.exe --help`. For the simple URL route, run `prometheus recon run --target https://YOUR-AUTHORIZED-HOST.example/` (or `.\prometheus.exe recon run ...` on the secondary Windows build) from the installed/copied location, then enter the written rules, exclusions, and supported checks those rules permit. Leave check selection blank for passive-only use. The example address is a placeholder, not an authorized target. The detailed profile workflow below remains available for complex programs.
2. Make a separate reviewed program profile for the exact authorized scope and allowed activity. Run `prometheus program validate --file config/programs/YOUR-REVIEWED-PROGRAM.yaml`; note both displayed hashes.
3. Start with `prometheus assessment start --program config/programs/YOUR-REVIEWED-PROGRAM.yaml --operator "researcher" --confirm-scope-hash SCOPE_HASH --confirm-policy-hash POLICY_HASH`. Keep the returned `RUN_ID`.
4. Use `prometheus recon run --program config/programs/YOUR-REVIEWED-PROGRAM.yaml --run-id RUN_ID --target https://AUTHORIZED-HOST.example/ --plan-only` before a permitted crawl. Then remove `--plan-only` for the actual authorized run. Inspect with `prometheus assessment status --run RUN_ID` and `prometheus assessment inspect --run-id RUN_ID`.
5. Analyze saved artifacts, inspect source-linked evidence, and draft reports using the [README commands](../README.md#analyze-a-saved-artifact). Confirm every finding with evidence and human review. Stop the run if the program changes, sensitive data appears, or the service is unstable.

The default `config/app.yaml` uses one model at a time, 8192 context tokens, 1200 maximum output tokens, 800-token source chunks with 100-token overlap, and `keep_alive=0`. The three-case synthetic benchmark used approximately 1576–1621 prompt tokens per case and at most 450 completion tokens for valid primary outputs. These settings leave room for larger real source chunks while releasing GPU memory between model calls. The CLI disables model thinking for structured analysis so the local output budget is used for JSON. No peak RAM/VRAM was captured in this run; rerun the benchmark before raising concurrency or context size on different hardware.

## Release evaluation

- Historical frozen three-case source benchmark ([tracked machine-readable synthetic result](../evaluation/release/phase11-model-benchmark-real.json)): on local Ollama 0.40.16, `qwen3.5:4b` returned schema-valid output on 3/3 synthetic positive, negative and ambiguous cases, with 100% synthetic recall, 0% negative false positives, and 8.72 s mean latency. `qwen2.5:3b-instruct` was valid on 1/3 (0% recall), and `gemma3:4b` on 2/3 (0% recall). Three toy cases are a smoke benchmark, not an accuracy estimate for real programs. The fallback remains configured but is unreliable for this analysis contract; review or rerun when the primary fails.
- Frozen knowledge corpus: 14 synthetic cases (13 English, one Spanish), primary Qwen3.5 plus BGE-M3, evaluation `376daaa7-d2a3-4ace-b33a-62230f394cfd`. Positive retrieval hit, cited chunk precision, citation validity, positive answer citation coverage, expected-term match and ambiguous abstention were 100%; negative false positives and positive false negatives were 0%; mean case latency was 7.04 s. Operator correction count was zero, with review pending. These metrics are synthetic and must be rerun on the **same fixture** after knowledge-source or candidate-model changes. Optional Phase 13 training cannot be adopted without the same frozen regression check.
- [Synthetic engagement walkthrough](samples/synthetic-engagement.md) and [sample report](samples/synthetic-report.md) demonstrate the local evidence-to-draft flow. The report is a **draft**, not a verified XSS finding. Its inert marker is shown as text and establishes no script execution or impact. The matching JSON is [here](samples/synthetic-report.json).

## Local data lifecycle

The assessment SQLite database and raw artifact tree contain potentially sensitive evidence. They are ignored by Git. `assessment export` writes one run's records and artifacts with hashes; `assessment backup` writes a consistent database copy and the entire artifact tree with a hash manifest. Use new destinations, store them with the same care as raw evidence, and back up the separate knowledge library with `prometheus knowledge backup`. Restore verifies the manifest and SQLite integrity and refuses existing destinations. A hash manifest detects accidental modification; it is not a signature.

```sh
prometheus assessment inspect --run-id RUN_ID
prometheus assessment export --run-id RUN_ID --destination backups/run-RUN_ID --confirm-run-id RUN_ID
prometheus assessment backup --destination backups/assessment-YYYYMMDD --confirm
prometheus assessment restore --bundle backups/assessment-YYYYMMDD --database state/restored.sqlite3 --data-root restored_recon_data --confirm
prometheus assessment delete --run-id RUN_ID --confirm-run-id RUN_ID
```

Delete requires an exact run ID and a created or stopped run. It removes local assessment records and the run's artifact directory; exports and backups remain separate. Confirm backup integrity and retention requirements before deleting. The app does not set an automatic retention period or erase external provider copies.

## Troubleshooting and limits

| Symptom | Check |
| --- | --- |
| Ollama/model unavailable | Start the local Ollama service, check `ollama list` against `config/app.yaml`, and run `prometheus models status`. Model downloads are a separate operator decision. |
| Analysis returns invalid structured output | Inspect the saved analysis status and model role. The primary passed the small release fixture; the backup and comparison models did not reliably satisfy the schema. No model output verifies a finding. |
| Profile or action denied | Revalidate the exact program profile and frozen hashes; inspect the policy decision. Do not widen scope in an active run. |
| Caido Replay denied | Confirm local Caido/OAuth, schema pin, MCP tool and frozen `active_validation`/`caido_mcp` permissions. See [Caido fixture instructions](../README.md#verified-live-caido-replay-and-hexstrike-mcp-integration-20-november-2026). |
| HexStrike tool unavailable | Eight monitoring tools passed; consult the [capability inventory](hexstrike-capability-readiness.md) and the [recorded Windows/WSL inventory](mcp-ecosystem-readiness.md). Discovery of 150 schemas does not mean the corresponding external binary or safe mapping is installed. |
| Translation gate failed | Use original-language material for retrieval and request human adjudication of exact translation pairs before any training use. |
| Backup or restore fails | Use a new destination; inspect missing or changed raw artifacts. Do not repair a hash mismatch by editing the manifest. |

The CLI does not submit bounty reports, automatically verify vulnerabilities, execute shell commands outside policy-gated allowlists and bounded templates, or grant permission from a model suggestion. Active actions still require the exact frozen policy and deterministic checks. Caido Replay expansion and HexStrike per-tool compatibility are the next operator-requested tasks after this release gate.
