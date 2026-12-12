# Prometheus Benchmark V2 — frozen held-out corpus

Twenty author-drafted synthetic cases for one pre-declared comparison:
the legacy single-prompt analysis versus the deterministic-plus-narrow-calls
pipeline. See [FROZEN.md](FROZEN.md) for the freeze rules and the manifest hash,
and [COMPARISON.md](COMPARISON.md) for the recorded results.

| Path | Role | Sent to model |
| --- | --- | --- |
| `cases/` | Opaque contracts and observations | Yes, bounded |
| `labels.draft.json` | Author expectations | No; scoring only |
| `metadata.json` | Category, difficulty, family, split, rights | No |
| `manifest.json` | Version, ordering, file hashes | Identity only |
| `reference.md` | Neutral evidence/uncertainty guidance | Only through explicit `--rag` |
| `tools/qa/build_benchmark_holdout.py` | Deterministic builder | No |

Run offline with:

```sh
prometheus benchmark-v2 audit --dataset evaluation/benchmark_v2_holdout
prometheus benchmark-v2 run --dataset evaluation/benchmark_v2_holdout \
  --split holdout --output NEW_DIRECTORY --single-prompt
prometheus benchmark-v2 run --dataset evaluation/benchmark_v2_holdout \
  --split holdout --output NEW_DIRECTORY --pipeline
```

`--pipeline` runs deterministic authorization checks first and then up to three
narrow schema-bound calls. `--single-prompt` is the explicit legacy design used
only for this comparison. Per-step models can be pinned with
`--classify-model`, `--skill-model` and `--capability-model`.

No case in this corpus is used to develop a prompt. A design change requires a
new frozen corpus.
