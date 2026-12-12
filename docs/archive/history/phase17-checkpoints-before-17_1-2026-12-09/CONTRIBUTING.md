# Contributing to Prometheus

Prometheus is an actively developed local Python application for authorised security assessments. Contributions are welcome, especially small changes that make a documented limitation measurable or fixable. Read the [feature register](docs/FEATURE_STATUS.md), [codebase guide](docs/CODEBASE_GUIDE.md), [roadmap](ROADMAP.md) and [security policy](SECURITY.md) before proposing behavior changes. A PR must not silently expand target execution permissions.

## Copyright and licensing

Contribute only work you have the right to submit. Original contributions to AGPL-covered project files are expected under this repository's applicable `AGPL-3.0-only` terms; do not copy third-party code, documentation, data or model material without checking its license and attribution. Preserve existing copyright and license headers. Add SPDX identifiers to new original Python files, and identify significant changes and dates in the pull request or another durable change record as the license requires. If a file contains separately licensed material, disclose its source and terms before submitting it.

Contributors keep copyright in their own work. No copyright assignment or Contributor License Agreement is imposed here. Maintainers should credit legitimate contributors in commit history and project notices where appropriate; the original creator's attribution does not erase later authorship. Earlier MIT-licensed revisions remain available under the rights already granted for those copies. See [AUTHORS.md](AUTHORS.md), [NOTICE](NOTICE), [LICENSE](LICENSE), and the [AGPL guide](docs/AGPL_COMPLIANCE.md).

## Getting started

Fork the repository on GitHub and clone your fork. Use a focused branch, for example `git switch -c docs/improve-installation`. Python 3.11–3.14 is declared; local execution evidence currently covers Windows and Ubuntu WSL, with macOS pending. In a development environment on your OS:

```text
python -m pip install -e ".[rag,mcp,dev]"
prometheus --help
prometheus program validate --file config/programs/example-program.yaml
prometheus recon run --program config/programs/example-program.yaml --target https://app.example.test/ --plan-only
python -m pytest -q
python -m pip check
git diff --check
```

The example domain is reserved and the plan sends no request. Ollama, models, Caido, HexStrike, Google Cloud and a GPU are **not** required for the offline suite. Install optional services only for a task that needs them; do not download model checkpoints or contact an external security target for a development test. See the OS-specific [install guides](docs/PLATFORM_SUPPORT.md).

## Development workflow

1. Choose a real gap from [CONTRIBUTOR_TASKS.md](docs/CONTRIBUTOR_TASKS.md) or open a focused issue. State the current behavior and acceptance result before implementing.
2. Change the smallest relevant module, configuration sample and documentation. Read `AGENTS.md`, `PRD.md` and `IMPLEMENTATION_PLAN.md`; the PRD describes intent, not proof of implementation.
3. Add a meaningful synthetic or owned-localhost regression for behavior changes. A new target-capable feature needs denial, scope, budget and stop-condition checks. Documentation-only changes do not need artificial tests.
4. Run relevant existing tests, `python -m pip check`, and `git diff --check`. Report what actually ran and any unavailable OS/service. No formatter, linter or type checker is currently mandated by `pyproject.toml`; avoid imposing a new one without discussion.
5. Submit a small PR using [the template](.github/PULL_REQUEST_TEMPLATE.md). Do not include local state, vendor binaries, model weights or live engagement data.

## Coding conventions

Use Python type hints, `pathlib` for paths, small modules, explicit Pydantic contracts, dependency injection where applicable, and short docstrings that explain responsibility and side effects. Follow nearby formatting; do not reformat an unrelated file. Catch expected failures at the service/CLI boundary and give actionable messages; do not convert an analysis failure into a negative vulnerability result. Structured logs and evidence references must redact credentials and unnecessary personal data. Runtime config lives in `config/` and Pydantic models; secrets come from environment variables or ignored local `.env`. Add dependencies to the appropriate optional extra in `pyproject.toml` and explain Windows/Linux/macOS impact. Keep network access through the scope-aware client, raw evidence immutable, and policy checks independent of model output.

## Pull request description

Explain **what** changed, **why**, affected files, exact test commands/outcomes, OS/CPU/Python version, configuration migration, new/changed dependencies, native-platform impact, external tool integration, documentation updates, and any remaining risk. For policy, schema, tool or target-contact changes, explain the accepted and denied cases and the owned fixture used. CI success alone is not acceptance for a real tool. Use the appropriate [issue template](.github/ISSUE_TEMPLATE/) when reporting a problem.

## Places to help

- **Beginners and documentation contributors:** installation corrections, error messages, docstrings and synthetic result wording.
- **Python developers:** configuration validation, migration reliability, CLI/report usability and portable process management.
- **AI engineers:** held-out model schema/citation evaluation, multilingual retrieval and translation quality.
- **Security researchers:** licensed synthetic positive/negative fixtures, validator evidence rules and review of side effects.
- **Windows/Linux/macOS developers:** actual host-native bundle and optional-tool compatibility evidence.
- **Test automation contributors:** GitHub matrix execution and isolated service fixtures that never contact public targets.

Do not post secrets, private program rules, raw target responses, assessment databases or unpublished vulnerability details in an issue or PR. Use [SECURITY.md](SECURITY.md) for a vulnerability in Prometheus itself. Tool installation/discovery never grants target authorization.


## Phase 17 advisory skill intelligence (9 December 2026)

Status: PARTIALLY IMPLEMENTED against the complete Phase 17 specification. A
backward-compatible analysis metadata schema, 48-file structural/catalog audit,
10 author-reviewed analysis extensions, bounded evidence-linked recommendations,
existing-inventory persistence, public assessment skill-review CLI and optional
non-executable local-model explanations are implemented. All 45 manual-only flags
remain unchanged; the other 38 files are unchanged. Registry references are not
execution permissions. Advisory records are excluded from executable planning.

Eight author-defined development cases matched their expected outputs. Real
owned passive HTTP capture plus actual CLI/local Qwen advisory acceptance passed,
with no vulnerability operation, duplicate review record or verified finding.
Final Windows regression: **871 collected/executed/passed**, zero failures, errors, skips, blocked or unexecuted pytest cases; 261.38 s. Fresh collection matches XML, all previous 834 test identities remain, and 235 recorded inputs stayed stable. See docs/PHASE17_SKILLFILE_INTELLIGENCE.md and docs/evaluation/phase17-analysis-verification-2026-12-09.json. This does not establish full PDF acceptance.

The full PDF's automatic investigation/dispatch workflow, independent editorial
adjudication/held-out evaluation, new RAG review integration and broader feedback
remain open. See docs/PHASE17_SKILLFILE_INTELLIGENCE.md and
docs/SKILLFILE_DEVELOPER_GUIDE.md (relative to repository root). No dependencies,
model assignments, existing assessment permissions or license were changed.


### Phase 17 advisory follow-up checkpoint (9 December 2026)

Implemented optional cited local BGE retrieval before review chat, bounded
per-endpoint match caching, selected-skill guidance, saved explanation history and
`prometheus assessment skill-history`. `skill-review --refresh-inventory --save`
uses existing captured-record normalization without target requests. Configuration,
permissions, model roles and manual-only restrictions are preserved. The intermediate 891-test regression passed before a newly discovered capture-evidence association correction. The corrected final Windows regression passed **894/894** in 307.05 s, zero failures/errors/skips/blocked or unexecuted pytest cases. All prior 871 identities remain and 240 recorded inputs stayed stable. See docs/evaluation/phase17-followup-verification-2026-12-09.json. New real RAG+chat acceptance is blocked by normal
execution review after Ollama startup attempted cloud metadata refresh; it is not
reported as passed. See docs/PHASE17_SKILLFILE_INTELLIGENCE.md and the concrete
local-only proposal in docs/PHASE17_LOCAL_MODEL_REVIEW_REQUEST.md. The full PDF
phase remains PARTIALLY IMPLEMENTED; independent expected-outcome review and
executable planner/feedback acceptance remain open. No automatic vulnerability-
testing orchestration was added.

The follow-up also fixes canonical capture evidence association through existing
artifact/request provenance. Three regressions reproduced and now cover this gap.
The corrected model-free owned normalizer/public-CLI acceptance passed with two
passive responses, saved review history, no duplicate requests/questions and
stopped-save denial. The new real RAG/model acceptance remains blocked; this
model-free result does not replace it.
