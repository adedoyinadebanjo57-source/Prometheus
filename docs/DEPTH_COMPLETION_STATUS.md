# Prometheus depth completion tracker

Updated: 12 December 2026. This is the single tracker authorized by the operator.
Reuse this file for subsequent topics; historical reports remain unchanged.
Completion labels apply only to the scope and execution evidence stated here.

**Current working rule:** follow only the operator's ordered consolidation queue
(Steps 0-6); do not select another depth topic. The latest instruction requires
the full suite, Ruff, formatting and the CI type checks after each step.
Available-host regressions do not satisfy native Kali acceptance. Native Kali
installation and the operator lab run remain operator gates. Historical results
describe their original checkpoint, not subsequent edits. Update this file only
for status; do not create separate status reports.

## 0. Consolidation plan status

Authority: the attached `PROMETHEUS_CONSOLIDATION_PROMPT.md`, including Round 2,
and the operator's latest ordered queue. Reviewed against local HEAD `5c266a38`
on 11 December 2026. Step 0 is closed by operator instruction; local HEAD is
confirmed, while the reported remote push was not independently queried. **No
agent Git writes are authorized.** Commit commands are handed to the operator.

"Reported, unverified" identifies missing acceptance evidence, rather than a
new status value. Complete rows apply to the stated scope, not the whole product.

| Item | Status | Evidence (commit, test or log) | Remaining steps |
| --- | --- | --- | --- |
| Task 1 - clean test installation | Partial | `f07cb059`; test extra/markers; CLI/source-identity tests; fresh uv test-extra install in section 0.6 | Fresh ordinary pip install: Reported, unverified. Native Kali remains an operator gate; current available-host regression results are recorded below. |
| Task 2 - quality and CI | Partial | `637baceb`; `.github/workflows/compatibility.yml`; Ruff/format and CI types pass locally | No recorded CI job result; available-host suite remains non-green. Fixture failures and a non-reproduced native-proxy abort are detailed below. |
| Task 3 - callback boundary | Partial | `5ceef354`; `tests/test_callback.py`; origin guard, no redirects/proxy, bounded poll | `_fetch` is bounded, but `self_check` still uses eager `client.get` without the same size bound. Reported complete, broader limit unverified. |
| Task 4 - reusable engagements | Complete | `bc7801df`; `tests/test_engagement_profile.py`, `tests/test_engagement_cli.py`; lab transcript create/show/plan | Native Kali acceptance remains a separate gate. |
| Task 5 - analysis pipeline | Partial | `2c4bcd9d`; `tests/test_benchmark_v2_pipeline.py`; `7bb48b10` authored comparison | Operator-derived held-out set and independent comparison pending; existing agent-authored set is not accepted as R2.6 evidence. |
| Task 6 - repository/docs cleanup | Partial | `f23df6ed`; shortened README; no tracked bytecode; archive/layout changes present | Recorded Linux CI result remains unverified. The stale platform-guide vendor-fallback statement is corrected in Step 3. |
| Task 7 - package restructuring | Deferred (operator decision) | R2.1; earlier `f0bf1710` already moved modules using shims | Preserve history; no further restructuring. Existing shims differ from R2.1's eventual no-shim plan. |
| Task 8 - owned-lab acceptance | Partial | `1b8c71e5`; raw `tmp/lab-acceptance-3/` files and run detailed below | Custom live HTTP subset only. Model hypotheses, dossier, two-account AuthZ, Juice Shop and identified operator execution unverified. |
| R2.1 - defer restructuring | Deferred (operator decision) | Round 2 instruction; premature move `f0bf1710` retained | Resume only after R2.6 and Task 8, and operator selection. |
| R2.2 - remove vendor fallback | Complete | `2389bfd1`; `mcp_tools/launch.py`; `tests/test_platform_runtime.py` vendor/config tests | Step 3 strengthens no-fallback and installation-guidance regressions; live optional-server execution and native Kali remain separate gates. |
| R2.3 - benchmark step models | Complete | `tests/test_benchmark_v2_cli.py`, pipeline/runtime tests: 52 pass; section 0.5 | Requested CLI/mock contracts verified. Real-model comparison and operator-held-out acceptance remain separate Task 5/R2.6 gates. |
| R2.4 - uv lock | Complete | `uv.lock` (134 packages); offline/stale-lock checks; fresh test-extra sync; full regression in section 0.6 | Repository/available-host contracts verified; overall suite has two known fixture failures. Remote CI and native Kali remain unverified. |
| R2.5 - Tier 2 safety model | Complete | `tests/test_custom_probe_review.py`; 92 new cases pass; focused group 121 pass; section 0.3 | Requested code/mock contracts verified. Global suite still has two pre-existing fixture failures; no live state-change acceptance claimed. |
| R2.6 - held-out comparison | Waiting on operator | `7bb48b10` is agent-authored; no operator-provided Juice Shop captures identified | Operator supplies real captures; derive/freeze labels from published lab vulnerabilities before tuning. |
| R2.7 - operator lab preparation | Partial | `tools/lab/docker-compose.yml`, `tools/lab/acceptance.py`, `docs/LAB_SETUP.md` | Current script starts its custom fixture; full Juice Shop/dossier/two-identity flow and operator raw-output handoff are not demonstrated. |
| R2.8 - optional integrations | Deferred (operator decision) | Round 2 decision; no new optional work selected | Wait for lab gaps and explicit operator approval; uv remains required under R2.4. |
| Kali installation gate | Waiting on operator | `tools/qa/kali_install_check.sh`, stdlib helper, 16 focused cases; Debian CI job prepared; section 0.7 | Operator runs on native Kali and commits actual results. Linux/Bash execution and Debian CI remain unverified here. |

### 0.1 Task 8 raw-output provenance

`docs/LAB_ACCEPTANCE.md` (committed in `1b8c71e5`) describes the **third
custom-fixture run**, assessment `aa9313dc-c7cb-463b-9dd3-29c243051b3e`,
fixture `http://127.0.0.1:26953/`, on 10 December 2026. Its source files remain
local and ignored, **not tracked raw captures**:

- `tmp/lab-acceptance-3/transcript.json`: ten recorded subprocess commands,
  exit codes and stdout; all exit zero. This is the direct source of the CLI
  results, including discovery, status, finding inspection and blocked draft.
- `tmp/lab-acceptance-3/transcript.md`: rendered form of that same transcript,
  not independent corroboration.
- `tmp/lab-acceptance-3/fixture.log`: live custom-server access log, including
  the readiness GET, seven assessment GETs and two HEAD observations.
- `tmp/lab-acceptance-3/home/state/prometheus.sqlite3`: read-only inspection
  confirms nine assessment requests (seven GET, two HEAD) and three analysis
  rows, all **`skipped` with `model_name = NULL`**. This run does not establish
  an Ollama inference, model hypotheses or model quality.

**Who ran it:** the recorded runner is `tools/lab/acceptance.py` driving
`.venv/Scripts/python.exe -m prometheus`; the stored operator label is
`lab-operator`. The transcript does not identify the initiating human or agent.
Neither the Git author nor that label establishes who personally ran it.
Attribution to a specific operator is therefore **Reported, unverified**.

The report's live HTTP/evidence/blocked-draft subset is supported by these local
outputs; no result is upgraded from mock tests or from the presence of a CLI
command. The source tree is described by the report as `f0bf1710` plus the
reporting correction, but the transcript itself has no source-hash attestation.
The exact archived source identity is therefore also reported rather than
independently verified. The draft finding shown in the actual transcript is
`input-4c00b3df8bdddb86c6e7572c2032991f`; the report table's abbreviated
`input-4806...` does not match it. No old report or evidence was rewritten.

No dossier or two-account `authz-diff` command appears in the transcript.
Juice Shop was not run. An actual operator-run full lab workflow, attributed
and committed with raw outputs, is still required for Task 8/R2.6 acceptance.
The earlier `tmp/lab-acceptance/` attempt has sequence exit 2; the second run
is not substituted for the third run's claims.

Raw SHA-256 identities (checked without changing bytes):

```text
6cb231538bad152f7e1d8556d62d32f5f4354cb17bad1cc509e778c1c0ce8be1  tmp/lab-acceptance-3/transcript.json
867a22f7e70b639ad59c7ad4f7e4d994f5bb5124fb4afdab591525c01bc68f17  tmp/lab-acceptance-3/transcript.md
6b4f23336f56efa7a265b95f6e4a195ffaf9e7dfd8b482e9534de7d0063bdd8b  tmp/lab-acceptance-3/fixture.log
```

### 0.2 Ordered queue verification

Step 1 status/provenance reconciliation is complete (documentation scope).
Fresh full regression: **1,309 executed, 1,307 passed, 2 failed, 0 skipped**,
in **311.49 seconds**. Both failures are the existing symlink fixture creation
restriction (`WinError 1314`); no application source or tests were changed in
Step 1. Ruff, format check (277 files) and the five-module CI mypy command passed.
Commands: `.venv/Scripts/python.exe -m pytest -q --tb=short --junitxml=tmp/phase20-2026-12-10/consolidation-2026-12-11/step1/full.xml`,
`python -m ruff check src tests`, `python -m ruff format --check src tests`,
and `python -m mypy src/prometheus/network.py src/prometheus/scope.py src/prometheus/policy.py src/prometheus/workflow_models.py src/prometheus/validators.py`,
all using the existing virtual environment. Results remain under
`tmp/phase20-2026-12-10/consolidation-2026-12-11/step1/`.
The full suite is not claimed green. Step 2 follows only after this checkpoint.
The old sandbox-only Git failure is historical, not a request to fix the
operator's Git installation. No agent stage/commit/push operation is attempted.

Step 1 log SHA-256:

```text
1f2707ab85f8c44d7714b8cf5ef265fad39c4fc4a7597e48da098346768df5cf  step1/full.log
a4443afdcfb6d7363adb285762515ccf7cf50473b1a05c20c1a50f6bed4d26b0  step1/ruff.log
abec125cf15b0b059c186bcbf8282b5cac17924d2db236b05a137daec8f5ffaa  step1/format.log
718df785efbbd4b57e63b5f64aff2c5b5592e433447681f759b307f97a3ec96a  step1/mypy.log
```

### 0.3 Step 2 / R2.5 implementation and verification

Implemented the queued correction in `validators.py`, `action_preview_display.py`
and the shared renderer in `action_report_cli.py`:

- Custom probes no longer inherit the read-only class. Methods and the
  one-request ceiling are unchanged; their own stop contract includes unexpected
  application, privilege, ownership and identity changes.
- PUT/PATCH and body-bearing POST warnings, plus stronger role/permission/admin,
  ownership, email/password and identity-identifier notices, precede consent.
- JSON, nested JSON, form and text field inspection is advisory only. Exact
  nonsensitive request fields are displayed; sensitive values are masked in a
  separate copy. Stored previews, dispatch bodies and approval hashes do not
  change. Existing outer-whitespace canonicalization is preserved.
- Regex patterns remain unchanged. `docs/ARCHITECTURE.md` and `docs/USER_GUIDE.md`
  explain that this denylist is a backstop only, rather than proof of safety.
- Per-action approval, policy, scope/DNS, budgets, stops and hashing remain
  authoritative. Operators must stop/review unexpected business-state effects;
  no universal automatic state monitor or rollback is introduced.

Test-first checkpoint: four expected failures (read-only inheritance and absent
warnings). The first focused run found one test comparing raw trailing whitespace
to the already canonicalized preview; the corrected assertion checks the immutable
request used by dispatch. Historical model/hash contracts were not changed.

Final focused command (existing virtual environment):
`python -m pytest tests/test_custom_probe_review.py tests/test_payload_synthesis.py tests/test_action_serialization.py tests/test_action_approval_integrity.py -q --tb=short`:
**121 passed in 4.78 seconds**. This group overlaps the full suite; do not add its
count to full-suite totals. Coverage includes all reviewed denylist patterns on
URL/body/header surfaces, risk before the CLI consent seam, redaction, historical
hashes, missing/wrong approvals and an operator stop before transport construction.
All target interactions in this group are mocked or absent.

Full suite and quality commands match Step 1, with results under
`tmp/phase20-2026-12-10/consolidation-2026-12-11/step2/`. The new display module
also passes `python -m mypy --follow-imports=silent src/prometheus/action_preview_display.py`.
Final full regression: **1,401 collected/executed, 1,399 passed, 2 failed,
0 errors, 0 skipped**, in **320.87 seconds**. The only failures are the same
existing `test_recovery_preserves_conflicting_and_nonregular_output` symlink
fixtures (`WinError 1314`), present before R2.5. All **92 new R2.5 cases** pass;
the 121 focused cases are included in that full run. **The overall regression
suite is not green**; Task 2 remains Partial. No assertion, threshold or host
protection was changed to mask those failures.

Ruff, formatting (279 files), CI mypy (five modules) and the display module's
focused mypy check pass. The source/test manifest stayed unchanged throughout
this final run. `workflow_models.py`, `action_serialization.py` and the golden
fixture were not modified. R2.5 is Complete for its requested code/mock safety
contracts; no broader live-target or platform acceptance is implied.

Exact final commands (repository root):

```powershell
.venv\Scripts\python.exe -m pytest tests/test_custom_probe_review.py tests/test_payload_synthesis.py tests/test_action_serialization.py tests/test_action_approval_integrity.py -q --tb=short --junitxml=tmp/phase20-2026-12-10/consolidation-2026-12-11/step2/focused-final.xml
.venv\Scripts\python.exe -m pytest -q --tb=short --junitxml=tmp/phase20-2026-12-10/consolidation-2026-12-11/step2/full.xml
.venv\Scripts\python.exe -m ruff check src tests
.venv\Scripts\python.exe -m ruff format --check src tests
.venv\Scripts\python.exe -m mypy src/prometheus/network.py src/prometheus/scope.py src/prometheus/policy.py src/prometheus/workflow_models.py src/prometheus/validators.py
.venv\Scripts\python.exe -m mypy --follow-imports=silent src/prometheus/action_preview_display.py
git --no-optional-locks diff --check
```

No agent Git writes, commits or push were attempted. Operator commit commands
are supplied in the conversation. No Step 3-6 implementation is included here.



Step 2 retained log SHA-256:

```text
4a41130cc6de95f0256b5ce7f27fb91e501a433ffc4befcc44c72b0be1f157b5  step2/red.log
a3e1ca6a7d019ad5486147869083d0bcb46caccee4ed47e8b5ba47ad364506c9  step2/focused.log
9c5ac573850f4e88be705b69de6a2f1ddf027db1aa8c617fd1accc6f5e8f8e14  step2/focused-final.log
eb1782299d9db6475331c794f4db86e2c6ad3533391e07bdb972fad36833117b  step2/full.log
a4443afdcfb6d7363adb285762515ccf7cf50473b1a05c20c1a50f6bed4d26b0  step2/ruff.log
30a48d37f352a2f1e07a3cbdaadec11262d34b4bbd3a7656966fb58d4b40ff29  step2/format.log
718df785efbbd4b57e63b5f64aff2c5b5592e433447681f759b307f97a3ec96a  step2/mypy.log
8e63ae22e8213e327a5e9cbd584067681681bd8ef7f25c869877887ccdcfc4ff  step2/mypy-display.log
```

### 0.4 Step 3 / R2.2 verification

**Status: Complete for the host-only resolver contract.** The fallback removal
remains `2389bfd1`. This step preserves resolution behavior and permissions;
its only runtime change improves missing-launcher diagnostics.

- Expanded the regression to four cases: legacy vendor or repository environment
  paths, each with/without an authoritative override. Mock discovery would accept
  any substituted command, making accidental fallback fail the test. Only the
  selected missing host command is queried; the inert fixture is never executed.
- Check that errors identify the missing command, PATH/override guidance and
  configured installation requirements. Missing-tool fixtures do not depend on
  optional software actually being absent from the operator's host.
- Found one confirmed diagnostic gap: with no command configured, the old error
  omitted install requirements and the override name. Two tests failed before
  correction. Errors now provide configured installation guidance and name the
  command override when present. No executable or fallback is substituted.
- Corrected the current `docs/PLATFORM_SUPPORT.md` vendor-fallback statement.
  Historical platform results and Kali acceptance were not upgraded.
- Earlier uncommitted R2.5 source/tests and protected hash fixtures remain
  unchanged. The tree is based on `5c266a38` plus earlier changes and this step;
  no agent Git write or new commit is claimed.

Initial focused group: **153 passed in 27.67 seconds**. Initial full checkpoint:
**1,404 executed, 1,401 passed, 3 failed**, in **364.19 seconds**. Besides the two
known symlink-creation failures (`WinError 1314`), the local test
`tests/test_native_system.py::test_system_proxy_rejection_and_changed_binary_are_explicit_failures`
raised **`WinError 10053`** while reading a loopback proxy response expected to
be 403. The original traceback is retained in `step3/full.log`; it is not
reclassified as a passing test or an MCP fallback defect.

That exact native test passed a permitted isolated rerun (**1 passed in 1.60
seconds**) and is included in the final focused group, which passed **175 tests
in 30.17 seconds**. Its host connection-abort cause is **unresolved**; no firewall,
security review, network control, assertion or native implementation was changed.
A passing recheck is not a claim that the intermittent issue has been fixed.

The final focused command includes `tests/test_platform_runtime.py`,
`tests/test_mcp_gateway.py`, `tests/test_native_tools.py` and
`tests/test_native_system.py`. These are contract/mock and controlled-loopback
fixtures, not native Kali or real external MCP-server acceptance.

Final full regression after the diagnostic correction: **1,406 collected and
executed, 1,404 passed, 2 failed, 0 errors, 0 skipped**, in **309.42 seconds**.
Only the two existing symlink privilege failures remain in this final run.
The native-proxy test passed here too; its earlier abort is still unresolved,
not declared fixed. **The overall suite is not green.** Final focused tests are
included in this full total; this step adds five cases to the earlier inventory.

Final Ruff, formatting (279 files), CI mypy (five safety modules) and focused
launcher mypy pass. The final source/test manifest remained unchanged throughout
execution, including the earlier uncommitted R2.5 work. No denial assertions,
permissions or host protections were changed to obtain these results.

Changed files for this step: `src/prometheus/mcp_tools/launch.py`,
`tests/test_platform_runtime.py`, `docs/PLATFORM_SUPPORT.md` and this tracker.
No dependency, model, assessment-policy or evidence-data changes.

Exact final commands (existing virtual environment, repository root):

```powershell
.venv\Scripts\python.exe -m pytest tests/test_platform_runtime.py tests/test_mcp_gateway.py tests/test_native_tools.py tests/test_native_system.py -q --tb=short --junitxml=tmp/phase20-2026-12-10/consolidation-2026-12-11/step3/focused-final.xml
.venv\Scripts\python.exe -m pytest -q --tb=short --junitxml=tmp/phase20-2026-12-10/consolidation-2026-12-11/step3/full-final.xml
.venv\Scripts\python.exe -m ruff check src tests
.venv\Scripts\python.exe -m ruff format --check src tests
.venv\Scripts\python.exe -m mypy src/prometheus/network.py src/prometheus/scope.py src/prometheus/policy.py src/prometheus/workflow_models.py src/prometheus/validators.py
.venv\Scripts\python.exe -m mypy --follow-imports=silent src/prometheus/mcp_tools/launch.py
git --no-optional-locks diff --check
```

The initial failed run and diagnostic red tests remain retained. No Git write,
staging, commit or push was attempted by the agent. Commit commands are handed
to the operator; the next queued item remains R2.3, not another depth topic.
Results: `tmp/phase20-2026-12-10/consolidation-2026-12-11/step3/`.
Focused, checkpoint, rerun and full counts overlap; never sum them as distinct.

Step 3 retained log SHA-256:

```text
8bbbe3d5178fc645804e49df9d15c76d1767c7023e92d344f22733944e28462a  step3/diagnostic-red.log
37ec61b05bd02f7d2ddf2e2d58e34aea53ef75f19e5333a971e6e3bc9d682e79  step3/focused-final.log
ac2b1058cde121e21f3a176f85383a06b93a21e384c4cab3d05c7a612e36c49f  step3/focused.log
30a48d37f352a2f1e07a3cbdaadec11262d34b4bbd3a7656966fb58d4b40ff29  step3/format-final.log
30a48d37f352a2f1e07a3cbdaadec11262d34b4bbd3a7656966fb58d4b40ff29  step3/format.log
9f9091c7e2dd4ebc8a170cbb328c0b9e1133fc5dba9be7bcc2ebf19c80206837  step3/full-final.log
ea16d1bc314d744a5e21f08abc3bcc74cd39dfdea492cfe4547943edcecd0bd6  step3/full.log
718df785efbbd4b57e63b5f64aff2c5b5592e433447681f759b307f97a3ec96a  step3/mypy-final.log
8e63ae22e8213e327a5e9cbd584067681681bd8ef7f25c869877887ccdcfc4ff  step3/mypy-launch-final.log
718df785efbbd4b57e63b5f64aff2c5b5592e433447681f759b307f97a3ec96a  step3/mypy.log
58625b1ecd52202299085e2ded08192abe9965263e9dd5131894971f642622a9  step3/native-recheck.log
a4443afdcfb6d7363adb285762515ccf7cf50473b1a05c20c1a50f6bed4d26b0  step3/ruff-final.log
a4443afdcfb6d7363adb285762515ccf7cf50473b1a05c20c1a50f6bed4d26b0  step3/ruff.log
```

### 0.5 Step 4 / R2.3 benchmark model selection

The existing `--pipeline` mode now accepts repeatable `--model STEP=MODEL`
assignments. `skills` maps to `select_skills`, and `capability` maps to
`choose_capability`; canonical step names and all three dedicated model flags
remain supported. Unknown steps, malformed/empty values, embedded model
whitespace, control characters, duplicate canonical steps and conflicting mode flags fail with
readable argument errors before configuration loading, client creation or output
directory creation. Per-step overrides require `--pipeline`.

The final CLI summary exposes the actual runner's resolved `pipeline_models`
and `analysis_pipeline`. The existing runner continues saving these choices in
`identity.json`; its defaults are not resolved a second time by the CLI. A
selected model need not receive an inference call when an existing deterministic
pre-check resolves that step. No model defaults, inference pipeline, assessment
permissions, execution contracts or evaluation cases were changed.

Example (requires the named models already installed; does not download them):

```sh
prometheus benchmark-v2 run --output /tmp/prometheus-benchmark-run --pipeline --model classify=qwen3:8b --model skills=qwen3.5:4b
```

Test-first checkpoint: two expected failures for the previously unsupported
repeatable option. The first focused run had **49 passed, 1 failed** because a
test expected an error phrase on one line; the terminal renderer wraps it.
The assertion now checks an intact, meaningful part of the same error. Two
additional control-character cases were added. Final focused verification:
**52 passed in 14.35 seconds**. These tests include the public application CLI
calling the production evaluator with mocked model responses: three selected
models are used in order, cleanup occurs, and persisted identity matches the
printed selection. Invalid selections cannot open assessment storage or model
clients. This is contract verification, not genuine Ollama inference or model
quality evidence; no operator-held-out data was authored or evaluated.

Final full regression: **1,426 collected/executed, 1,424 passed, 2 failed,
0 errors, 0 skipped**, in **310.20 seconds**. Both failures are the existing
`test_recovery_preserves_conflicting_and_nonregular_output[symlink-report.md]`
and `[symlink-report.json]` fixtures: creating a symlink raises `WinError 1314`
before their application assertions. They are not suppressed, skipped or
reclassified as passes. No benchmark regression failed. The earlier native-proxy
test passed in this run; its prior intermittent abort remains unresolved.
The 20 new CLI cases are included in the full inventory; the 52 focused tests
overlap it and must not be added to it. No full-suite test was left unexecuted.
**The overall suite is not green.** Task 2 remains Partial.

Ruff, formatting (279 source/test files), the existing five-module CI mypy check
and `git diff --check` pass. All 279 source/test hashes remained unchanged during
final verification, including the earlier uncommitted safety/launcher changes.
R2.3 is Complete for the requested CLI and deterministic/mock contracts; no
real-model, model-quality, native Kali or broader platform acceptance is implied.

Changed files: `src/prometheus/benchmark_v2/cli.py`,
`tests/test_benchmark_v2_cli.py`, `tests/test_benchmark_v2_pipeline.py` (existing
mock report aligned with the real report contract), and this tracker. Results
are retained under `tmp/phase20-2026-12-10/consolidation-2026-12-11/step4/`.
No agent Git writes are authorized or attempted. R2.4 remains the next queued
item; it is not implemented in this step.

Exact final commands (existing virtual environment, repository root):

```powershell
.venv\Scripts\python.exe -m pytest tests/test_benchmark_v2_cli.py tests/test_benchmark_v2_pipeline.py tests/test_benchmark_v2_runtime.py -q --tb=short --junitxml=tmp/phase20-2026-12-10/consolidation-2026-12-11/step4/focused-final.xml
.venv\Scripts\python.exe -m pytest -q --tb=short --junitxml=tmp/phase20-2026-12-10/consolidation-2026-12-11/step4/full.xml
.venv\Scripts\python.exe -m ruff check src tests
.venv\Scripts\python.exe -m ruff format --check src tests
.venv\Scripts\python.exe -m mypy src/prometheus/network.py src/prometheus/scope.py src/prometheus/policy.py src/prometheus/workflow_models.py src/prometheus/validators.py
git --no-optional-locks diff --check
```

Step 4 retained evidence SHA-256 (earlier failed checkpoints preserved):

```text
79ae57b1509c55768dddb4616d8a10b1d4aac7a8b7af1e1ae42bd6122d355798  step4/red.log
6432b64392c6b8ababc1abe91b4608b7d359676c62ba9a7dd842b503afa8db7f  step4/focused.log
b4d4ac199c301f60c1c91285ec7313e620059db2a79c3d2431b94379531a1593  step4/focused-final.log
6e5ab98395a5b6fd3b3f3e442b5d91812e982284f5e7509e3a04c3fb22063e44  step4/full.log
a4443afdcfb6d7363adb285762515ccf7cf50473b1a05c20c1a50f6bed4d26b0  step4/ruff.log
30a48d37f352a2f1e07a3cbdaadec11262d34b4bbd3a7656966fb58d4b40ff29  step4/format.log
718df785efbbd4b57e63b5f64aff2c5b5592e433447681f759b307f97a3ec96a  step4/mypy.log
93f9e5d8feee0b9688ebe698079f3890f5b37942723986ca87a9baadd66214b7  step4/source-manifest.json
5b932a8a0174c556b59f801cdb894594e44c3ce437609a613c8e986a03140621  step4/verification-results.json
```

### 0.6 Step 5 / R2.4 reproducible dependencies (12 December 2026)

Generated `uv.lock` with **uv 0.13.14** from unchanged `pyproject.toml`:
134 packages, including the declared optional extras, with resolutions across
the existing Python >=3.11,<3.15 range. Package indexes/artifact URLs were
checked: PyPI and `files.pythonhosted.org` only, with hashes and no private
registry credentials or machine-absolute source path. The project source is
relative (`editable = "."`). No application dependency constraints changed.

Added an Ubuntu CI job using pinned uv 0.13.14 and
`uv lock --check --offline --no-python-downloads`. The existing pip-based
regression matrix remains unchanged. README documents optional
`uv sync --locked --extra test` (plus `--extra lint` for quality tools) alongside
pip. Ordinary pip installation remains the supported core route; uv is optional.
No remote CI run, native Kali install or additional platform acceptance is claimed.

Verification:

- The real lockfile and an unchanged copied project pass the offline check
  with an empty metadata cache. An intentionally changed project version in
  the copy is rejected, explicitly because the lock records the old version.
  The first stale-copy diagnostic assertion failed because an empty offline
  cache prevented re-resolution before the expected diagnostic. The populated
  resolver cache produced the specific stale-lock error; both logs remain.
- uv was absent from the runner. Its pinned PyPI wheel was installed only into
  the ignored QA directory, with no global install or modification of the
  existing virtual environment. The first isolated sync failed in setuptools
  editable-wheel construction with `ValueError: invalid variable` naming a
  sandbox-generated identifier. The same sync succeeded with process-local
  TMP/TEMP pointing to a task-owned directory. No sandbox protection, system
  variable, privilege, firewall or telemetry setting was changed.
- The successful `uv sync --locked --extra test` installed 62 packages into
  a separate temporary environment. Its actual `python -m prometheus --help`
  passed, and `uv pip check` confirmed all 62 packages compatible. That extra
  check initially omitted the task-cache option and failed with access denied
  while writing uv's default sandbox cache; the same check passed using the
  existing task-owned cache. The error remains recorded; no permission was
  changed. A normal pip `install --dry-run --no-deps --ignore-installed .`
  metadata/build-requirement check passed; this is not a fresh pip installation.
- Ruff, formatting (279 files) and the existing five-module CI mypy command
  passed. The full suite used the freshly locked test environment, not the
  original virtual environment. The execution connection temporarily
  disconnected at the 10% checkpoint; the same test process continued and
  completed, so no replacement run or partial pass is substituted.

Final full regression: **1,426 collected/executed, 1,424 passed, 2 failed,
0 errors, 0 skipped, 0 unexecuted**, in **617.37 seconds**. The unchanged
inventory adds no new pytest cases in this dependency/configuration step.
Both failures are the existing
`test_recovery_preserves_conflicting_and_nonregular_output[symlink-report.md]`
and `[symlink-report.json]`: fixture symlink creation raises `WinError 1314`
before application assertions are reached. No other regression failed; the
historically intermittent native-proxy test passed, without a claim that its
earlier abort was fixed. **The overall suite is not green.** No permission,
skip, assertion or protection was changed to mask these failures.

All 283 frozen source/test/packaging files still match their pre-run hashes,
including all earlier uncommitted work. The primary environment's installed
package/version inventory and `pyproject.toml` hash also remain unchanged.
`git diff --check` passes. R2.4 is Complete for repository implementation and
the stated available-host lock/install contracts; the fresh ordinary pip and
native Kali installation gate remains unverified. The earlier build/cache
failures remain recorded separately from the final pytest counts.

Changed files: `uv.lock`, `.github/workflows/compatibility.yml`, `README.md`
and this tracker. All source, policy, model configuration and historical
artifacts are preserved. Logs and manifests remain under
`tmp/phase20-2026-12-10/consolidation-2026-12-12/step5/`.
No Git writes are attempted. The next queued item is Kali installation-gate
preparation, not a new depth topic; the native Kali gate stays Waiting on operator.

Verification commands (repository root; uv executable prefix was
`tmp/phase20-2026-12-10/consolidation-2026-12-12/step5/tool-runtime/bin/uv.exe`):

```text
uv lock --python .venv/Scripts/python.exe --no-python-downloads --cache-dir tmp/phase20-2026-12-10/consolidation-2026-12-12/step5/uv-cache
uv lock --check --offline --no-python-downloads --cache-dir tmp/phase20-2026-12-10/consolidation-2026-12-12/step5/empty-check-cache
uv sync --locked --extra test --python .venv/Scripts/python.exe --no-python-downloads --cache-dir tmp/phase20-2026-12-10/consolidation-2026-12-12/step5/uv-cache
uv pip check --python tmp/phase20-2026-12-10/consolidation-2026-12-12/step5/sync-env/Scripts/python.exe --offline --cache-dir tmp/phase20-2026-12-10/consolidation-2026-12-12/step5/uv-cache
tmp/phase20-2026-12-10/consolidation-2026-12-12/step5/sync-env/Scripts/python.exe -m pytest -q --tb=short --junitxml=tmp/phase20-2026-12-10/consolidation-2026-12-12/step5/full-locked.xml
.venv/Scripts/python.exe -m pip install --disable-pip-version-check --dry-run --no-deps --ignore-installed .
.venv/Scripts/python.exe -m ruff check src tests
.venv/Scripts/python.exe -m ruff format --check src tests
.venv/Scripts/python.exe -m mypy src/prometheus/network.py src/prometheus/scope.py src/prometheus/policy.py src/prometheus/workflow_models.py src/prometheus/validators.py
git --no-optional-locks diff --check
```

For sync, only the child process received `UV_PROJECT_ENVIRONMENT` pointing to
the absolute QA `sync-env` path, and TMP/TEMP pointing to QA `build-temp`.
The absolute effective arguments and initial failure exit codes are retained in
`step5/commands.json`; the copied-project positive/stale checks are recorded in
`step5/lock-checks.json`. All installs and metadata fetches used the normal runner.

Step 5 retained SHA-256 evidence:

```text
19354796c46eb15ec020d8011260908e9e64f0fd74dad4fb7104fab83503d9d5  uv.lock
b81fb4a3d95e25ec7af4399a7fba5395dcf7da46c8d382193d3cde2fb1353054  step5/lock-generate.log
c744da281f838ac142c606260cda421b73f772549628c71908735428fa930a79  step5/lock-check.log
9b43c811b1f75667bee429a1c4620b5a3c86038f4472ec155ea515230e03a5a0  step5/lock-stale-rejected.log
5775cf7fde1b06d42b8b7757be58b3448fe29c3dbc59182e126308348f5a6e4f  step5/lock-stale-cached.log
17a21e9728dcaba6895f3a0beba9eb2b5a504c477bc07c834998fe8f06bb588c  step5/sync-test.log
5dbfe4213e06b1a7c46ff6261d92e959cceb4605912203b0791cfa3b680af1f6  step5/sync-local-temp.log
3783d7bd1271616bfa15818261d0be43f751114b1d6e7d199e5bdd99dc80d09f  step5/locked-pip-check.log
7d2d18e55f27e6156966fe11d0d7132e082994106c70f9ae30af74770960c9ad  step5/locked-pip-check-task-cache.log
25d2b1f04186da8ff9012cd853bacbe879fa7ad87a79968431b02b7dc4496a55  step5/full-locked.log
a9e05abb6d05b21d311a02b9470e186ba1b7e5a96fb2dfa1bcf824beb9fb7a1a  step5/full-locked.xml
eaa583131c773851f9edafd25104208ae012f46ceb2dbe19aa01ba6b84b45170  step5/quality.json
1da043acb67c5277811917a4fd5d2fe9abb086eeabe4321f9c4641622a985852  step5/source-manifest.json
dda9426119a48ee45dfe4b8f914a20aa4ca82ccca707d7c4c6a38a6d80092562  step5/commands.json
e36a3f142567003867b6c3d9e8435514b479f5364df7abc635e299a1f8b6bf2b  step5/verification-results.json
```

### 0.7 Step 6 / Kali installation-gate preparation (12 December 2026)

**Preparation implemented; native gate remains Waiting on operator.** Added
`tools/qa/kali_install_check.sh` and its stdlib-only Python helper. This is QA
instrumentation, not a new application environment or installer requirement.
Core installation still uses ordinary pip with no uv, test/dev extras, Docker,
Ollama or security-tool requirement.

The script prepares an external temporary venv and a byte-matched snapshot of
the current declared package inputs (including packaged defaults and licenses).
It runs normal **non-editable `pip install <snapshot-path>`**, without extras.
Staging is necessary because setuptools builds can write metadata into their
source directory; these writes are confined to the temporary snapshot. No source
or package-data substitution is made. It rejects a workspace inside the real
checkout before creating it. All results/logs remain outside the checkout.

After installation it invokes the actual installed console entry point from
a separate directory: help, license, engagement list, native status, MCP status
and Caido help. An installed-package probe confirms non-editable loading from
the venv, packaged config availability, absent optional Python SDKs and absence
of all selected optional executables on a deliberately empty child PATH.
Temporary HOME/XDG data locations isolate operator data; PROMETHEUS_HOME is not
used to mask default-path behavior. Metadata snapshots detect checkout/runtime
directory mutations without reading private assessment evidence contents.

The QA-only startup audit hook records and rejects network/DNS and child-tool
launches. A denial fails the gate even when the CLI catches its exception or
exits zero; a missing guard bootstrap also fails. External subprocesses are
explicitly denied, not assumed to inherit socket restrictions. This hook is
applied only to offline CLI children, never production or pip. Services are not
stopped and host ports are not probed: the claim is absence from the isolated
tool PATH and no dependency/service contact by the listed offline commands,
not proof that the operator's host has no running optional service.

Added CI job **Kali-equivalent (Debian, Python 3.14)** using the official
`python:3.14-slim-trixie` container. It checks Debian/Python identity, Bash syntax,
then runs the same script and retains its result/log artifacts on failure too.
Python 3.14 follows the published Kali `python3-defaults` package family
(3.14.7/3.14.8 in the [official pool](https://http.kali.org/kali/pool/main/p/python3-defaults/),
checked 12 December 2026). Runtime results record the actual Python/distribution
and installed package versions; this job is labelled equivalent, **not Kali**.
No local image provisioning, WSL, scanner installation or mandatory core
container environment was introduced.

Initial verification checkpoint: **15 focused tests passed in 1.28 seconds**. These
are portable deterministic contracts, not a completed installation acceptance.
They cover byte preservation, build-source boundaries, plain pip arguments,
failure reporting, caught network/tool denials, guard bootstrap, environment
isolation and mutation detection. The initial focused run had 11 pass/1 failure
in its broad subprocess mock; platform diagnostics are now isolated in that
fixture. A first extra QA type check found six JSON-dictionary inference errors;
explicit JSON result types fixed them. The first full checkpoint completed with
**1,441 executed, 1,439 passed, 2 failed, 0 skipped**, in **563.57 seconds**;
its unchanged source manifest and raw output remain retained. The failures were
the two existing report-recovery symlink-creation fixtures (`WinError 1314`).

Review then established a QA boundary defect: `tempfile.gettempdir()` can create
probe files before validating a TMPDIR/CWD candidate. A test-first diagnostic
confirmed this ordering (`step6/temp-boundary-red.log`). The helper now selects
the explicit work parent, TMPDIR or Linux `/tmp`, validates its resolved boundary,
and only then creates a temporary workspace. Default temporary-directory probing
is no longer invoked during that selection. **16 focused tests passed in 1.39
seconds** after this correction. The fresh final full suite completed against
the corrected source: **1,442 collected/executed, 1,440 passed, 2 failed,
0 errors, 0 skipped, 0 unexecuted**, in **535.73 seconds**. Both failures remain
the existing `test_recovery_preserves_conflicting_and_nonregular_output`
symlink cases for `report.md` and `report.json`: fixture creation raises
`WinError 1314` before application assertions. No new preparation regression
failed; no skip, assertion or permission was changed to hide these failures.
The historically intermittent native-proxy test passed, without a claim that
its earlier abort was fixed. **The overall suite is not green.**

The final 16 focused cases are included in the full inventory, which adds
16 cases to the preceding 1,426-test inventory. The initial/final full runs
overlap; their totals must not be added together. Final Ruff, formatting
(281 files), five-module CI mypy, QA-helper mypy and `git diff --check` pass.
All 286 final source/test/packaging manifest entries stayed unchanged during
the final run. Earlier implementation files, `pyproject.toml`, `uv.lock`, README
and the primary environment's installed package/version inventory also remain
unchanged; CI wiring is the intentional existing-file change in this step.

**Unexecuted Linux checks:** native Kali and the Debian container job have not
run in this task. The available host's Bash could not start for even `bash -n`:
`NtCreateDirectoryObject(\\BaseNamedObjects\\msys-2.0S5-1888ae32e00d56aa): 0xC0000022`.
That is a startup denial, not a successful syntax check or a shell-script defect.
It was not retried through WSL, Docker, another executor or elevated permissions.
The retained tool-result diagnostic is `step6/shell-diagnostic.json`.
No packaging defect was established by the completed portable checks; the real
Linux installation may still expose one, which must be fixed through packaging
metadata/data rather than a mandatory extra environment.

Operator command from the repository on native Kali:

```sh
bash tools/qa/kali_install_check.sh "$PWD"
```

It prints the retained `/tmp/prometheus-install-*/results.json` path and returns
nonzero on failure. Keep other repository writers paused during the check.
Inspect its status, distribution, source digest, command output and mutation
checks; preserve the referenced raw logs. Copy the actual result into a chosen
tracked evidence location and commit it (the evidence directory is ignored, so
use an explicit `git add -f` for that result). Do not replace it with unit-test
fixtures or Debian output. The native gate can be reviewed only after that run.

Changed files: `tools/qa/kali_install_check.sh`, `tools/qa/kali_install_check.py`,
`tests/test_kali_install_check.py`, `.github/workflows/compatibility.yml` and this
tracker. Existing application source, dependencies, models, policy permissions
and earlier uncommitted work are unchanged. No new standalone status document
or agent Git write is made. Results remain under
`tmp/phase20-2026-12-10/consolidation-2026-12-12/step6/`.
This is the last implementation item in the selected queue; no new depth topic
is selected automatically.

Final verification commands (existing venv, repository root):

```text
.venv/Scripts/python.exe -m pytest tests/test_kali_install_check.py -q --tb=short --junitxml=tmp/phase20-2026-12-10/consolidation-2026-12-12/step6/focused-boundary-final.xml
.venv/Scripts/python.exe -m pytest -q --tb=short --junitxml=tmp/phase20-2026-12-10/consolidation-2026-12-12/step6/full-final.xml
.venv/Scripts/python.exe -m ruff check src tests tools/qa/kali_install_check.py
.venv/Scripts/python.exe -m ruff format --check src tests tools/qa/kali_install_check.py
.venv/Scripts/python.exe -m mypy src/prometheus/network.py src/prometheus/scope.py src/prometheus/policy.py src/prometheus/workflow_models.py src/prometheus/validators.py
.venv/Scripts/python.exe -m mypy --follow-imports=silent tools/qa/kali_install_check.py
git --no-optional-locks diff --check
```

Step 6 retained SHA-256 evidence (both full checkpoints and the red diagnostic
remain preserved; none is substituted for a native Kali result):

```text
c64d3f939f19a90266ba5b6156ffc5409209d77039a760ec4c8e2c1ba5cc647c  step6/focused.log
406a94f6798cb4b3aa9d6ee313f639d214244da4c3fc4b10f3665c52169a37b0  step6/focused-complete.log
ac959522c38a6f9d42b69dcda90597fae859967499e07f160dfc62dae7f0684d  step6/temp-boundary-red.log
d3cc5cce4c139441a1520b566f0a3690d897ec38264d7242319ada86629134ab  step6/focused-boundary-final.log
dd0bc8f02c03e577488e5e181fca22be2b37932e45a4e3094273d29a0b2b0f2d  step6/full.log
4d298f9dd0c43a161f273bbb3bd19c0858eca03eea7daaf426ff54992420eabf  step6/full-final.log
4ba6dc26b219e4f893ddc5ad5170e5f259807b0fbd254cb89bd58158c1a2d54c  step6/full-final.xml
6831265e2c61da77aebb2ec0dbba7446142a58add25d35f5a4b74b6e287273fd  step6/quality-final.json
789ff39096a98601d366a7a5d49595afd7d68b6572bf66217c061e3380d8d0ce  step6/source-final-manifest.json
99d25e1c2d400bdf75f650a526754194b663cfd50bbe9ae215af76b9d3233dd1  step6/shell-diagnostic.json
146ea8949f3f83f8ecca0249e7ac339dfb79e600dc5475aaaacd1e366d5270d2  step6/verification-results.json
```

### Historical sandbox checkpoint - superseded by operator closure

**Historical only.** The operator closed Step 0 at `5c266a38` and instructed
the agent to skip it. The errors below describe the earlier sandbox attempt.
The consolidation attachment, including Round 2, has been read completely.
No Step 1-6 implementation had started at that earlier checkpoint.

The normal command `git add -- src/prometheus/recon_cli.py src/prometheus/run_overview.py tests/test_run_overview.py`
failed with a local Git index-lock permission error.
Nothing was staged or committed by the agent in that attempt. The operator
subsequently committed the working tree. Do not attempt more Git writes; supply
clear local commit commands to the operator after each step.

- Reviewed the five pre-existing modified files and evidence/report changes.
  Planned commit groups: result-count corrections; empty MCP overrides;
  evidence/report integrity and recovery; retained verification evidence.
- Copied the three requested historical artifacts to `docs/evidence/2026-12-11/`
  byte-for-byte. Added a narrow `.gitattributes` exception so Git does not
  normalize their bytes. They are local retained copies; the agent has not made a commit for them.
- Current full available-host regression: **1309 collected/executed, 1307 passed, 2 failed**, zero errors or skips.
  The two failures are symlink fixture construction (`WinError 1314`), not
  observed failures of the report-recovery assertions. No host privileges were
  changed and no skip fix was applied after the Git blocker. Kali symlink
  acceptance remains outstanding.
- Focused `tests/test_report_integrity.py`: **45 passed, 2 failed** in 32.97 seconds
  with the same fixture restriction.
- Commands actually run: `.venv\Scripts\python.exe -m pytest -q --tb=short --junitxml=tmp/phase20-2026-12-10/consolidation-2026-12-11/step0/full.xml`,
  `.venv\Scripts\python.exe -m pytest tests/test_report_integrity.py -q --tb=short`,
  `.venv\Scripts\python.exe -m ruff check src tests`,
  `.venv\Scripts\python.exe -m ruff format --check src tests`, and
  `.venv\Scripts\python.exe -m mypy src/prometheus/network.py src/prometheus/scope.py src/prometheus/policy.py src/prometheus/workflow_models.py src/prometheus/validators.py`.
  Ruff and formatting pass (277 files); the CI type check passes (5 modules).
- Current-run output remains under
  `tmp/phase20-2026-12-10/consolidation-2026-12-11/step0/`.

Current-run log SHA-256:

```text
7eecd30c56bb31d46b53f04c93ea2ddc95af10f7df05f73bd7e59aadb7fb7949  full.log
0c59d0abb0109c5e6df9d31b548ad3c2b391e74ed246b66249df85d4fcbd6290  focused.log
718df785efbbd4b57e63b5f64aff2c5b5592e433447681f759b307f97a3ec96a  mypy.log
```

## Installation requirement — Kali first

Operator clarification, 11 December 2026: download the repository, install the
declared requirements, install the package. No extra provisioning workflow.
This is a product requirement, not a claim that clean installation has passed.

| Part | Required behavior | Current verification / remaining steps |
| --- | --- | --- |
| Standard package installation | Ordinary Python dependency and package installation on Kali must be sufficient to install and start the core application. All required dependencies must be declared up front. | `pyproject.toml` declares core dependencies and the `prometheus` entry point. Verify a normal, non-editable installation on clean native Kali, without development extras; current README examples use editable installation. |
| No additional mandatory environment | No required Docker, WSL, VM, repository-managed tool environment or separate provisioning stage for the core application. | Verify installation, startup and core commands with those components absent. Optional lab instructions must not become application installation prerequisites. |
| Optional tools and services | Use host-installed executables or explicit operator paths. Missing optional integrations must not prevent installation or core startup; report the missing dependency and applicable installation guidance when its feature is selected. | README identifies Ollama/models, Caido and HexStrike as separate optional installations. Verify graceful absence; do not claim AI inference or tool-specific features work without their actual dependencies. |
| Installed application independence | The installed package must locate its packaged defaults and use appropriate writable data locations without relying on the checkout or current working directory. | Launch the installed command from outside the repository, exercise core commands and confirm no undeclared source-tree or developer-environment dependency. |

**Status: REQUIREMENT RECORDED — clean native Kali acceptance pending.**
Keep this gate separate from Windows regression passes. Resolve any confirmed
packaging defects through the normal package/dependency configuration rather
than adding another mandatory execution environment.

## 1. Evidence integrity and local report lifecycle

**Previous local integrity checkpoint: COMPLETE - VERIFIED with controlled Windows fixtures.**
The recovery work in section 1.5 is newer and has not been executed.

**Remaining topic work: incomplete** for primary-platform acceptance, genuine
operator acceptance and abrupt-termination recovery, as detailed in section 1.4.
This label does not mark the entire project or a previous phase complete.

Scope: exact evidence/report identity, affirmative operator sign-off, local
report generation/export, concurrent database writes and failure cleanup.
All verification uses temporary databases and synthetic assessment evidence.
No production evidence, execution permissions, model settings, dependencies,
license or historical assessment artifacts are changed.

### 1.1 COMPLETE — Local integrity contracts

| Part | Confirmed defect | Correction / verification |
| --- | --- | --- |
| Source evidence | A complete source-file record could claim a content hash different from its artifact hash. A copied model could bypass required range bounds. | Enforce complete-artifact hash equality and require both byte/line bounds at ledger insertion. |
| Report provenance | JSON identities could disagree with canonical finding/evidence/report rows. | Bind report and finding identity to the canonical run/scope; validate evidence identity, request and source-artifact references. |
| Operator sign-off | Persisted false or coercible confirmations, or a different report ID with the same content hash, could remain accepted. | Require four strictly boolean affirmative confirmations and the exact report ID/hash. No automatic verification authority added. |
| Concurrent changes | Canonical data could change between content checking and export. | Check, sign-off and export use existing SQLite transactions/savepoints; a second connection cannot change the source snapshot during export. |
| File ownership | A collision after the existence check could cause cleanup to delete another writer's file. | Use exclusive creation and remove only outputs successfully created by this operation. |
| Interrupted writes | Cancellation and database failures could leave inconsistent export output. Buffered-close failure also reproduced a leftover file. | Cleanup now includes buffered flush/close errors. Write/close failures, cancellation and database rollback have passing focused coverage. |

The defects were reproduced before correction. Failure checkpoints are retained
alongside final results; they are not relabeled as successful runs.

### 1.2 Implementation and regression scope

Changed source: `src/prometheus/evidence.py`, `src/prometheus/report_models.py`,
`src/prometheus/reports.py`. Regression coverage: `tests/test_evidence.py` and
`tests/test_report_integrity.py`.

The public Typer CLI fixture exercises draft, unsigned-export rejection, four
sign-off confirmations, export, reconstruction of services from the saved
database, check and repeated-export rejection. Only the confirmation UI is
simulated. This is **not an independent human review or a real vulnerability
verification**. Existing non-interactive sign-off rejection remains mandatory.
No target requests are introduced by report generation or export.

### 1.3 Verification

- Windows / Python 3.14.6 is the available execution environment.
- Final focused run: **93 passed in 85.33 seconds**, zero failures or skips.
- Final full run: **1,278 collected, 1,278 distinct tests executed and passed**
  in **525.72 seconds**; zero failures, errors, skips, not-executed or blocked tests.
- The final 93-test focused set is a subset of those 1,278 tests, not an
  additional count. Nineteen regression cases were added in this topic.
- Pre-close-correction checkpoint: 1,277 passed in 523.62 seconds. The new
  close-failure regression failed before its correction, then both write/close
  cases passed. That historical checkpoint is not substituted for the final run.
- Focused type checks: evidence, report models and report service pass.
- CI-selected five-module type check passes.
- Whole-project type check: **245 errors in 49 files**; this is not a clean
  project-wide type-check result. The earlier tree had 267 errors in 51 files.
- Final Ruff, formatting (277 files), compilation, dependency consistency and
  diff checks pass. Final selected and CI-module type checks also pass.

Commands executed from the repository root (using the existing virtual environment):

```powershell
.venv\Scripts\python.exe -m pytest --collect-only -q
.venv\Scripts\python.exe -m pytest tests/test_report_integrity.py tests/test_reports.py tests/test_evidence.py tests/test_findings.py tests/test_finding_review_cli.py tests/test_cli.py -q --tb=short
.venv\Scripts\python.exe -m pytest -q --tb=short
.venv\Scripts\python.exe -m ruff check src tests
.venv\Scripts\python.exe -m ruff format --check src tests
.venv\Scripts\python.exe -m compileall -q src tests
.venv\Scripts\python.exe -m pip check
.venv\Scripts\python.exe -m mypy --follow-imports=silent src/prometheus/evidence.py src/prometheus/report_models.py src/prometheus/reports.py
.venv\Scripts\python.exe -m mypy --follow-imports=silent src/prometheus/network.py src/prometheus/scope.py src/prometheus/policy.py src/prometheus/workflow_models.py src/prometheus/validators.py
.venv\Scripts\python.exe -m mypy src/prometheus
git diff --check
```

Pytest also writes JUnit XML using `--junitxml` in the evidence directory below.

Retained verification artifacts: `docs/evidence/2026-12-11/full-final.xml`,
`docs/evidence/2026-12-11/focused-complete.xml`, and
`docs/evidence/2026-12-11/verification-results.json`. These are byte-for-byte
copies of the original checkpoint, before interrupted-export recovery. The
original files and logs remain in
`tmp/phase20-2026-12-10/depth-evidence-2026-12-11/`.
`full-final.log` records the full run; `focused-complete.log` records the focused run.
The final runtime manifest remained unchanged throughout verification. The five
pre-existing modified files were preserved byte-for-byte; only this tracker was
added to the documentation at that checkpoint. The new consolidation queue
authorizes local commits; no push or publication is authorized.

Completed gates:

- [x] Correct confirmed integrity defects with test-first regression coverage.
- [x] Exercise the public CLI lifecycle against temporary saved records.
- [x] Verify collision, cancellation, partial-write and database-failure cleanup.
- [x] Complete focused/full tests and selected quality checks; report global type failures.
- [x] Record unfinished assurance gates and specific steps below.

### Retained checkpoint log hashes

Logs remain in `tmp/phase20-2026-12-10/depth-evidence-2026-12-11/`.
SHA-256 hashes preserve their identities without committing large logs:

```text
2be2b202c776d7682a12b363b6d60c89d3bb025028671d0ad1f03ed9cb3eba97  close-failure-red.log
bdd0659389eece7274a9062e4ea4959a50e824bc7a6a330ea7ae76a870de8d14  close-regression-red.log
11e2f71d71a9f1a0d79ad4cfde61102d3cd9523d7986a8d92f52ea9fb65d493e  collection-final.log
b0e8216baa5eeaa5b9d591880b7308898dae6bf1fc63948d285e1201758f1271  collection.log
5213a08660fd70e03e5870638821d0c2b82dd285bf13f4cf878b2d9621088729  diff-complete.log
4cb5abfb6b2520e34e664eaf3afe444fe35bc40a16bd7e14800e4ce3658ca4f7  focused-complete.log
2eb9705e5908e1f56d16954b5c660523b2641c9f83ad6c4b3625cb87436b935a  focused-exit.log
1e2cdeeba42459b621aa778a0b3e16b62b59654aa8a5d132cc1e4a283deec745  focused-final.log
fc83d5f3ff0c524575107709a3e410b524331584ea0d7942241509336db5f805  focused.log
abec125cf15b0b059c186bcbf8282b5cac17924d2db236b05a137daec8f5ffaa  format-complete.log
998710946e36b91d8f111110b090e3c1278c0ed9c2ad68805db2e6f8b11f8b59  full-final.log
fd74694423af2a4d23978de43ad449ebff74113f8eeebcca18d4fdf5e9dbe27f  full.log
718df785efbbd4b57e63b5f64aff2c5b5592e433447681f759b307f97a3ec96a  mypy-ci-complete.log
718df785efbbd4b57e63b5f64aff2c5b5592e433447681f759b307f97a3ec96a  mypy-ci.log
d5d6ea4ee0cdd6bd7a7f7274abf74a4ce2f492cb535f1b02b01796f695463a73  mypy-complete.log
a751b7697d72e576dcb71372065243b3beb24d3937b234f0c67326e162e288a4  mypy-focused.log
175a62e5ddcd5265c9412d30b0326c5c692f2c0b8cd842af7db6f5f2b7da39c5  mypy-full.log
281a094c39385b4d7b53e5db635f52158036861433c2a4975b9039e77a627a24  mypy-selected-complete.log
672aec65a45bed50e70229c70934a7eebf0462595c459b83023027645d57cccf  pip-complete.log
5a89b4bd400b3cdef1be1abfa9f33b38c818262157a56eb0b8bd2b3eaae998dc  provenance-red.log
a4443afdcfb6d7363adb285762515ccf7cf50473b1a05c20c1a50f6bed4d26b0  ruff-complete.log
```

### 1.4 Incomplete verification and concrete next steps

| Part | Why incomplete / assurance boundary | Steps to complete |
| --- | --- | --- |
| Primary Kali/Debian runtime | The operator will run Kali acceptance after substantial implementation work. It is not a reason to substitute Windows tests or pause depth work. | Operator runs the temporary-database fixtures and complete suite on Kali and supplies the results for reconciliation. |
| Secondary-platform compatibility | Deferred under the operator's current depth-first instruction. | No Windows or macOS testing is planned in this work. Revisit only if the operator selects compatibility work later. |
| Real operator acceptance | Synthetic confirmations test application contracts, not a person's review or identity. | An operator reviews an owned assessment's saved evidence through the existing workflow, completes the actual interactive confirmations and exports locally. Do not fabricate verification or reviewer approval. |
| Abrupt termination / power loss | Explicit recovery for exact saved signed output is now implemented in section 1.5, but not executed. Filesystem writes and SQLite commits remain separate resources; partial/conflicting output is preserved. | Run the authored child-exit and reconciliation cases on Kali. Assess real power-loss durability separately; never discard unknown output or claim full crash atomicity. |
| Whole-project typing | 245 errors remain beyond this selected topic. | Triage the recorded diagnostics by module and fix them in a separately selected depth topic, preserving runtime behavior. |

Integrity checks detect inconsistent references and stale content. They do not
cryptographically authenticate operator identity or defend arbitrary wholesale
rewriting of the local database. No claim of those protections is made.

### 1.5 Interrupted export recovery

**Status: IMPLEMENTED — NOT FULLY VERIFIED.**
No application tests, pytest collection, lint or type checks were run for this
change, in accordance with the operator's instruction to leave execution to
their later Kali run. Source review and `git diff --check` were performed.
The 1,278-test result and quality results in section 1.3 are historical; they
do not verify the newer source tree. The updated test count is not measured.

Confirmed code limitation: a process exit after writing export files but before
the SQLite commit leaves a signed `ready` row and existing output. Ordinary
export correctly refuses to overwrite it, but has no reconciliation path.

Implemented through the existing service and CLI:

- `ReportService.export(..., recover=True)` and `prometheus report export --recover`.
- Ordinary export keeps its refusal to overwrite existing output; recovery is
  explicitly selected, never silently activated.
- Recovery reuses existing canonical identity, source freshness and affirmative
  sign-off checks inside the existing SQLite transaction. It grants no sign-off,
  finding verification or assessment execution authority.
- Existing output must be regular files with the exact expected signed bytes.
  Reads are bounded; POSIX no-follow/non-blocking open flags and file identity
  checks protect the inspection from link/type substitution.
- Both existing paths are inspected before any missing output is created, and
  reused output is checked again before the final ledger update.
- Cleanup owns only newly created output. Reused files survive failure and
  database rollback. Original report content and sign-off remain unchanged.
- No new dependencies, schema migration, executor, network request, model
  configuration or assessment permission changes.

| Saved state | Implemented handling |
| --- | --- |
| Signed `ready` report; one exact output file | Create the missing companion, recheck the pair, then commit `exported`. |
| Signed `ready` report; both exact output files | Reconcile the existing pair with the ledger without rewriting files. |
| Already `exported`; both exact files | Return the existing result without changing timestamps or files. |
| Unsigned, stale or invalid source/sign-off | Refuse recovery before writing output. |
| No saved export files | Refuse recovery and direct the operator to ordinary export. |
| Partial, changed, appended or non-regular file | Preserve it, refuse recovery and direct the operator to review/create a fresh draft. |
| Already `exported`; output missing | Preserve remaining output and require review; do not silently regenerate a committed artifact. |

Changed source: `src/prometheus/reports.py` and
`src/prometheus/action_report_cli.py`. Cases were authored first in the existing
`tests/test_report_integrity.py`; none have been executed for this update.
They cover all rows above, invalid persisted confirmations in recovery mode,
file substitution, concurrent file changes, rollback, the public CLI and child
process exit after each completed output write but before the database commit.
The child harness only uses temporary report files and the local database;
it is not assumed to inherit Python-level network interception.

**Remaining steps:** after installing the package and its declared development
test dependencies on Kali, the operator runs the focused and complete suites
and quality checks, retaining actual output. Suggested commands, **not executed
in this update**:

```sh
python -m pytest tests/test_report_integrity.py tests/test_reports.py tests/test_evidence.py tests/test_finding_review_cli.py tests/test_cli.py -q
python -m pytest -q
python -m ruff check src tests
python -m ruff format --check src tests
python -m mypy --follow-imports=silent src/prometheus/evidence.py src/prometheus/report_models.py src/prometheus/reports.py src/prometheus/action_report_cli.py
```

Record failures and the actual current test inventory here before marking this
part complete. A child exit between complete writes does not simulate disk
corruption, a torn write or physical power loss. This implementation offers
explicit, conservative reconciliation rather than automatic cross-resource
crash atomicity. Real operator acceptance remains outstanding.

## 2. Subsequent depth topics

No unqueued depth topics may be selected. Follow only the operator's ordered
consolidation queue above. Broad catalogs, registered schemas and historical passes are not evidence
that every associated runtime path is complete. Future results and leftovers
will be added as sections in this file, rather than separate completion reports.
