# Prometheus Benchmark V2

Version 2.0, author draft 5. Sixty synthetic cases, 20 positive, 20 negative and
20 inconclusive, grouped by family into development 30, validation 15, holdout 15.
**Independent review: 0/60.** See [reviewer guide](../../docs/BENCHMARK_REVIEWER_GUIDE.md).

| Path | Role | Sent to model |
| --- | --- | --- |
| `cases/` | Opaque application contracts and observations | Yes, selected bounded cases only |
| `labels.draft.json` | Author expectations and rationales | No; scoring after inference |
| `metadata.json` | Category, difficulty, family, split, source rights | No |
| `manifest.json` | Version, case ordering, file hashes | Identity only |
| `reference.md` | Neutral evidence/uncertainty guidance | Only through explicit isolated `--rag` |
| `schemas/` | Public case, label, prediction and durable result contracts | Prediction schema only |
| `review/pending.json` | Empty independent-review checkpoint | No |
| `results/` | Ignored local experiment outputs | No |

Run `prometheus benchmark-v2 audit` offline. For installed configured local
models, `prometheus benchmark-v2 run --output NEW_DIRECTORY` defaults to the
development partition. Other options are `--role primary|fallback|comparison`,
`--mode integrated|raw`, `--split development|validation|holdout|all`, repeated
`--case OPAQUE_ID`, `--rag`, `--maximum-cases N`, and explicit `--resume`.
Resume requires matching corpus, runtime, prompt, skill, configuration and model
digests. Completed or failed case attempts are not automatically replayed.
Use a fresh directory for a deliberate repeat. Never tune against holdout results.

`benchmark-v2 report --run RUN --output NEW_REPORT` scores saved attempts.
`benchmark-v2 compare --run A --run B --output NEW_REPORT` requires matched cases
and inputs. Repeated `--case` selects an explicit shared subset; `--ablation`
allows same-model context/RAG differences and labels them separately. HTML is
self-contained and escaped. Reports always disclose draft-label status.

The runner has no executor, model tool interface or assessment dispatch. It uses
temporary synthetic engagement databases for existing skill/planner/preflight
context. Exhausted-budget fixtures requiring saved ledger evidence are rejected
explicitly rather than manufacturing request history. Historical benchmarks and
the twelve Phase 17.1 evaluation cases remain separate and unchanged.
