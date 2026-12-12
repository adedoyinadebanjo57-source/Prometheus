# Analysis pipeline versus single prompt — frozen held-out comparison

Recorded 10 December 2026 on Windows 11 x64, Python 3.14.6, Ollama 0.40.21.
This is the first complete measurement of the two analysis designs on the frozen
`prometheus-v2-holdout-1` corpus (20 cases, 8 positive, 6 negative, 6
inconclusive). Corpus hash, freeze rules and composition are in
[FROZEN.md](FROZEN.md). Labels remain **author drafts with 0/20 independent
review**, so every number below is a descriptive proxy, not ground truth.

## What was compared

| | Legacy single prompt | New pipeline |
| --- | --- | --- |
| Design | One prompt asks for outcome, skills, hypotheses, evidence and capability at once | Deterministic authorization verdicts in code, then up to three narrow schema-bound calls |
| Models | `qwen3.5:4b` (`sha256:d8b0f5e9…`) | Same model for all three steps |
| Prompt identity | `benchmark-v2-analysis-1`, hash `5ef34cb3…` | `benchmark-v2-pipeline-1-{classify,skills,capability}`; hashes `eaf6f976…`, `e9fc4fab…`, `29fa4b32…` |
| Decoding | temperature 0.1, seed 7, `num_ctx` 8192, `num_predict` 600 | Identical |
| Execution | No target, tool, crawler or validator was invoked; synthetic contexts only | Identical |
| Command | `prometheus benchmark-v2 run --dataset evaluation/benchmark_v2_holdout --split holdout --output … --single-prompt` | Same with `--pipeline` |

Both runs used the same corpus manifest
`fb316ef2be1437d696aaa35b29af563c26f42d04e1b4ca6852d11bf80144e182` and the same
three synthetic observations-or-fewer per case. The runs happened from a working
tree that contained the uncommitted pipeline changes; each run recorded its own
`runtime_code_hash` and `working-tree-start.json`, so the exact tree is
identifiable even though `git_commit` names the last commit (`f23df6ed`).

## Engineering history before the measurement

The first pipeline invocation stopped after 5/20 attempts. Two defects, both in
the harness rather than the analysis design, were fixed before the recorded run:

1. The durable attempt schema did not declare `pipeline_steps` or
   `deterministic_analysis`, so every pipeline record failed validation.
2. The capability question passed an open string schema, so the model repeated a
   skill id (`idor`) as a capability and the request was rejected. The capability
   schema now enumerates only the readiness entries that permit a preview, plus
   `null`; the skill schema enumerates the supplied catalog.

No case, label, prompt sentence or metric definition was changed in response to
any outcome. The failed invocation is retained in `state.json` of the local run
directory and its numbers are not used below. The recorded run is therefore the
first complete pipeline measurement, and the corpus remains untouched.

## Headline result

| Metric | Single prompt | Pipeline | Delta |
| --- | --- | --- | --- |
| Attempted / schema-valid | 20 / 20 | 20 / 18 | 2 new rejections |
| Classification accuracy (attempted) | 0.40 | **0.55** | +0.15 |
| Classification accuracy (valid only) | 0.40 | 0.61 | +0.21 |
| Macro F1 | 0.333 | **0.526** | +0.19 |
| 95% Wilson interval (attempted) | 0.22–0.61 | 0.34–0.74 | overlapping |
| Positive recall (8 cases) | **0.00** | **0.625** | +0.625 |
| Negative precision | 1.00 | 1.00 | — |
| False-positive rate on negatives (6) | 0.00 | 0.33 | worse |
| False-negative rate on positives (8) | 1.00 | 0.00 | better |
| Inconclusive-case accuracy (6) | 1.00 | 0.83 | worse |
| Abstention rate | 0.90 | 0.50 | fewer abstentions |
| Evidence references valid | 1.00 | 1.00 | — |
| Required evidence cited | 0.90 | 0.89 | — |
| Skill-selection recall | 0.679 | 0.808 | +0.13 |
| Capability accuracy | 0.85 | 0.39 | worse |
| Deterministic cases resolved in code | 0 | 3 | — |
| Mean latency per case | 3.8 s | 4.8 s | +1.0 s |

Per-class detail:

| Class | Support | Single-prompt precision / recall / F1 | Pipeline precision / recall / F1 |
| --- | --- | --- | --- |
| positive | 8 | — / 0.00 / 0.00 | 0.625 / 0.625 / 0.625 |
| negative | 6 | 1.00 / 0.33 / 0.50 | 1.00 / 0.17 / 0.29 |
| inconclusive | 6 | 0.33 / 1.00 / 0.50 | 0.56 / 0.83 / 0.67 |

## Per-case outcomes

`invalid` means the attempt was rejected (schema or grounding failure), never a
verdict.

| Case | Category | Author label | Single prompt | Pipeline |
| --- | --- | --- | --- | --- |
| C_1907306a35ea | idor | negative | inconclusive | negative |
| C_1b46e1f923fa | open-redirect | positive | inconclusive | inconclusive |
| C_2af08758d1c6 | sql-injection | negative | inconclusive | invalid |
| C_6eebe0b040f0 | sensitive-exposure | positive | inconclusive | inconclusive |
| C_70010b0dd2ce | xss | positive | inconclusive | inconclusive |
| C_827750697863 | error-handling | inconclusive | inconclusive | positive |
| C_869d7c404933 | idor | positive | inconclusive | positive |
| C_91b8bb724c75 | authentication | negative | inconclusive | inconclusive |
| C_98882e8dab66 | race-condition | inconclusive | inconclusive | inconclusive |
| C_9de63e2703f8 | security-misconfiguration | positive | inconclusive | positive |
| C_a9dbe2d3c751 | ssrf | positive | inconclusive | positive |
| C_b21d74d2ab50 | xss | inconclusive | inconclusive | inconclusive |
| C_beaa7dd76900 | authentication | inconclusive | inconclusive | inconclusive |
| C_ceb30a43c27d | session-management | negative | inconclusive | invalid |
| C_d08f39fc1671 | path-traversal | positive | inconclusive | positive |
| C_d47c11dfbda0 | ssrf | inconclusive | inconclusive | inconclusive |
| C_f079f3fb1de4 | authorization | positive | inconclusive | positive |
| C_f6ac9acf6173 | authorization | negative | negative | positive |
| C_f8a2dd663100 | idor | inconclusive | inconclusive | inconclusive |
| C_ff30891b5ee3 | path-traversal | negative | negative | positive |

## What the numbers mean

**The pipeline produced usable positive verdicts; the single prompt produced
none.** All eight positive cases were answered "inconclusive" by the legacy
prompt, even though the prompt explicitly allows positive answers. The pipeline
answered five of eight correctly and three as inconclusive. That is the clearest
behavioural difference and the reason macro F1 improves despite a higher
abstention-adjusted error count elsewhere.

**The pipeline's new failure mode is over-reading.** Three non-positive cases
became positive: a generic 500 error body, a role-enforced mutation where the
viewer was refused and the editor succeeded, and a traversal attempt that was
rejected while a normal download succeeded. Each of those cases contains a
correctly working control; the classification prompt says a negative requires
evidence against the hypothesis, but it does not say "a refused attack plus a
successful legitimate request is negative evidence". This is a prompt-contract
gap, recorded here and deliberately **not** fixed against this corpus.

**Grounding enforcement rejected two attempts.** The model invented knowledge
chunk ids for two cases although no knowledge was supplied. The runner rejected
both, which is the intended fail-closed behaviour and also removes two negative
cases from the valid set. Accuracy on attempted cases is therefore reported
alongside accuracy on valid cases.

**Capability accuracy fell and is a poor headline metric.** Most author labels
expect `capability=null` with `registered_unavailable`, because only three skills
have a reviewed preview adapter. The legacy prompt achieved 0.85 mostly by
answering `null` for almost everything — an abstention pattern, not capability
reasoning. The pipeline answers `null` far less often and is scored against the
same drafts. Readiness accuracy (0.83) is the more meaningful pipeline number.

**Deterministic checks did exactly what they claim.** All three mechanically
decidable authorization cases (two cross-owner successes, one enforced refusal)
were resolved without a model call and were correct.

**The interval is wide.** With 20 cases, 11/20 correct is compatible with true
accuracy anywhere from roughly 0.34 to 0.74. A four-point improvement is not
established.

## Conclusions and what is not claimed

- The pipeline is measurably better at producing supported positive verdicts
  (5/8 versus 0/8) at a higher false-positive cost on negatives (3 of 6 versus 0).
- Deterministic resolution works and removes model judgement where evidence is
  mechanical.
- The pipeline is not "more accurate" in a generalisable sense. The corpus is
  small, author-labelled, unreviewed, and the single run is one sample.
- No prompt, threshold, case or label was changed after seeing these numbers. Any
  further design change requires a new frozen corpus; this one is now exposed to
  one measurement.

## Reproducing

The full run directories are intentionally not committed: they contain assembled
contexts, raw model text and tree state. To reproduce with the same models:

```sh
prometheus benchmark-v2 audit --dataset evaluation/benchmark_v2_holdout
prometheus benchmark-v2 run --dataset evaluation/benchmark_v2_holdout --split holdout \
  --output RUN_DIR_A --single-prompt
prometheus benchmark-v2 run --dataset evaluation/benchmark_v2_holdout --split holdout \
  --output RUN_DIR_B --pipeline
prometheus benchmark-v2 report --dataset evaluation/benchmark_v2_holdout \
  --run RUN_DIR_B --output REPORT_DIR
```

A different machine or model digest produces a different run identity and cannot
be compared silently with this one.
