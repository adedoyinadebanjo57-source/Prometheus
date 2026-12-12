# Contributing to Prometheus

Prometheus is an actively developed local Python application for authorised security assessments. Contributions are welcome, especially small changes that make a documented limitation measurable or fixable. Read the [feature register](docs/FEATURE_STATUS.md), [codebase guide](docs/CODEBASE_GUIDE.md), [roadmap](ROADMAP.md) and [security policy](SECURITY.md) before proposing behavior changes. A PR must not silently expand target execution permissions.

## Copyright and licensing

Contribute only work you have the right to submit. Original contributions to AGPL-covered project files are expected under this repository's applicable `AGPL-3.0-only` terms; do not copy third-party code, documentation, data or model material without checking its license and attribution. Preserve existing copyright and license headers. Add SPDX identifiers to new original Python files, and identify significant changes and dates in the pull request or another durable change record as the license requires. If a file contains separately licensed material, disclose its source and terms before submitting it.

Contributors keep copyright in their own work. No copyright assignment or Contributor License Agreement is imposed here. Maintainers should credit legitimate contributors in commit history and project notices where appropriate; the original creator's attribution does not erase later authorship. Earlier MIT-licensed revisions remain available under the rights already granted for those copies. See [AUTHORS.md](AUTHORS.md), [NOTICE](NOTICE), [LICENSE](LICENSE), and the [AGPL guide](docs/AGPL_COMPLIANCE.md).

## Getting started

Fork the repository on GitHub and clone your fork. Use a focused branch, for example `git switch -c docs/improve-installation`. Python 3.11–3.14 is declared; **Kali Linux/Debian is the primary target**. Recorded evidence and outstanding platform gates are listed in [Platform support](docs/PLATFORM_SUPPORT.md); a native Kali/Debian clean install and regression run is still required. For a contributor environment, install the same extras used by CI:

```sh
python -m pip install -e ".[rag,mcp,test,lint]"
python run_prometheus.py --check-dependencies
python run_prometheus.py --help
python run_prometheus.py program validate --file config/programs/example-program.yaml
python run_prometheus.py recon run --program config/programs/example-program.yaml --target https://app.example.test/ --plan-only
python -m pytest -q --cov=prometheus --cov-report=term-missing
python -m ruff check src tests tools/qa/kali_install_check.py run_prometheus.py
python -m ruff format --check src tests tools/qa/kali_install_check.py run_prometheus.py
python -m mypy src/prometheus/network.py src/prometheus/scope.py src/prometheus/policy.py src/prometheus/workflow_models.py src/prometheus/validators.py
python -m pip check
git diff --check
```

The example domain is reserved and `--plan-only` sends no request. Ollama, models, Caido, HexStrike, Google Cloud and a GPU are **not** required for the offline suite. Install optional services only for a task that needs them; do not download model checkpoints or contact an external security target for a development test. New network-capable behavior must use synthetic/mock or owned-loopback fixtures and exercise scope denial, budgets, stop conditions and evidence. See the OS-specific [install guides](docs/PLATFORM_SUPPORT.md).

## Development workflow

1. Choose a real gap from [CONTRIBUTOR_TASKS.md](docs/CONTRIBUTOR_TASKS.md) or open a focused issue. State the current behavior and acceptance result before implementing.
2. Change the smallest relevant module, configuration sample and documentation. Read `AGENTS.md`, `PRD.md` and `IMPLEMENTATION_PLAN.md`; the PRD describes intent, not proof of implementation.
3. Add a meaningful synthetic or owned-localhost regression for behavior changes. A new target-capable feature needs denial, scope, budget and stop-condition checks. Documentation-only changes do not need artificial tests.
4. Run the relevant tests plus the Ruff, mypy, dependency, and diff checks above. CI runs the full offline suite and configured quality gates; report exact commands, outcomes, and any unavailable OS/service. If the suite fails on a platform, report the failure accurately instead of changing or skipping a test only to make CI green.
5. Submit a small PR using [the template](.github/PULL_REQUEST_TEMPLATE.md). Do not include local state, vendor binaries, model weights or live engagement data.

## Coding conventions

Use Python type hints, `pathlib` for paths, small modules, explicit Pydantic contracts, dependency injection where applicable, and short docstrings that explain responsibility and side effects. Follow nearby formatting; do not reformat an unrelated file. Catch expected failures at the service/CLI boundary and give actionable messages; do not convert an analysis failure into a negative vulnerability result. Structured logs and evidence references must redact credentials and unnecessary personal data. Runtime config lives in `config/` and Pydantic models; secrets come from environment variables or ignored local `.env`. Add dependencies to the appropriate optional extra in `pyproject.toml` and explain Kali/Debian (and, where relevant, secondary Windows) impact. Keep network access through the scope-aware client, raw evidence immutable, and policy checks independent of model output.

## Pull request description

Explain **what** changed, **why**, affected files, exact test commands/outcomes, OS/CPU/Python version, configuration migration, new/changed dependencies, native-platform impact, external tool integration, documentation updates, and any remaining risk. For policy, schema, tool or target-contact changes, explain the accepted and denied cases and the owned fixture used. CI success alone is not acceptance for a real tool. Use the appropriate [issue template](.github/ISSUE_TEMPLATE/) when reporting a problem.

## Places to help

- **Beginners and documentation contributors:** installation corrections, error messages, docstrings and synthetic result wording.
- **Python developers:** configuration validation, migration reliability, CLI/report usability and portable process management.
- **AI engineers:** held-out model schema/citation evaluation, multilingual retrieval and translation quality.
- **Security researchers:** licensed synthetic positive/negative fixtures, validator evidence rules and review of side effects.
- **Kali/Debian and other Linux developers:** actual host-native bundle, package and optional-tool compatibility evidence.
- **Test automation contributors:** GitHub matrix execution and isolated service fixtures that never contact public targets.

Do not post secrets, private program rules, raw target responses, assessment databases or unpublished vulnerability details in an issue or PR. Use [SECURITY.md](SECURITY.md) for a vulnerability in Prometheus itself. Tool installation/discovery never grants target authorization.


## Phase 17 / 17.1 current status — 9 December 2026

**PARTIALLY IMPLEMENTED.** This is the current checklist. Earlier appended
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
| Regression | CURRENT FULL REGRESSION: 900 passed in 321.12s (0:05:21); 900 collected and distinct executed, zero failures/errors/skips/blocked or unexecuted pytest cases; 241 inputs stable. | Independent verification categories are not summed into pytest counts |

Improving all 48 skills, a durable scheduler, the entire Benchmark V2 and Windows
ports of every optional tool are not Phase 17.1 exit requirements. No manual-only
restriction, assessment permission, model assignment or license was changed.
The unresolved planner/feedback work is missing implementation, not merely a
model-review interruption or a project authorization prohibition.

Current detail: [Phase 17.1 report](docs/PHASE17_INTEGRATION_COMPLETION.md). Current receipt: [verification receipt](docs/evaluation/phase17_1-verification-2026-12-09.json).
Historical checkpoints: [exact archived documents](docs/archive/history/phase17-checkpoints-before-17_1-2026-12-09/INDEX.md).

The independent-review package is evaluation/phase17_1_focused_review/. Give models
only inputs.json/context.json; draft answers and adjudication remain separate.
Do not mark reviewer fields approved from matching authored expectations. See
docs/SKILLFILE_DEVELOPER_GUIDE.md for existing metadata/provenance requirements.
