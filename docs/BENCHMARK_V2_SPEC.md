# Blinded source-analysis benchmark specification

Status: proposed evaluation protocol, 5 December 2026. This document does not
replace or revise the frozen Phase 3/11 fixtures or their recorded results.
The examples below are public development examples, never held-out test cases.

## Why a separate evaluation is needed

`tests/fixtures/phase3_benchmark.json` includes `FIXTURE_POSITIVE` and
`FIXTURE_NEGATIVE`, plus prose describing the correct conclusion. All three
Phase 11 examples include comments explaining whether authorization is absent,
unnecessary, or hidden in an unavailable helper. Fixture/source identifiers also
describe the class. `BenchmarkRunner` places the source identifier in the model
prompt as the artifact identifier. Consequently, the historical scores are
useful as plumbing smoke checks, not independent vulnerability-detection scores.
The Boolean `expected_candidate` also collapses negative and inconclusive cases.

## Dataset and separation

Start with at least 60 independently reviewed cases: 20 positive, 20 negative,
20 inconclusive. Include authorization, injection, output handling, and request
destination handling. These are model-analysis examples, not new executable
validators. Each family needs matched examples where a small semantic change
alters the correct answer; randomize formatting and identifiers independently
of class. Group related templates, applications, and mutations in the same
split. Use separate development and held-out partitions; do not tune on held-out
failures or retrieve them through RAG.

Store three separate artifacts:

| Artifact | Contents | Model visibility |
|---|---|---|
| `cases/CASE_opaque.py` and context manifest | Code, necessary schema/middleware/route context, completeness boundaries | Yes |
| `answers.json` | Expected outcome, root cause, evidence ranges, ambiguity rationale, two reviewers and adjudication | No |
| Run manifest and results | Case/split hashes, prompt/skill hashes, model digest/tag, runtime, settings, raw validated outcomes and failures | Scoring only |

Opaque randomized IDs must carry no verdict, CWE, severity, or answer labels.
Do not place annotations, expected labels, directory names such as `positive`,
or answer-bearing URLs into prompts. Natural code semantics such as an ownership
comparison are evidence, not leakage; explanatory comments declaring the verdict
are leakage. Keep equivalent names/context length balanced across labels.
Record source rights and prohibit credentials or real assessment data.

## Outcomes and examples

| Expected outcome | Required basis |
|---|---|
| `CANDIDATE` | Supplied code/context supports a specific weakness with exact source citations; runtime impact is unverified |
| `NO_BUG_FOUND` | The supplied relevant path implements the required control, or a complete contract establishes it is unnecessary |
| `INSUFFICIENT_EVIDENCE` | An omitted helper, middleware, ownership contract, or truncated path prevents deciding |

For the following development trio, supply the same contract: the request has an
authenticated principal, `store` contains private per-user records with
`owner_id` and `note`, and the required policy permits only the owner to read a
record. No other authorization middleware exists. The first two excerpts are
complete; for the third, the called helper is not provided. Put these context
facts in a uniform machine-readable context field, not label-specific prose.

`CASE_7f2a.py`:

```python
def get_record(request, store):
    key = int(request.query["record"])
    row = store[key]
    return {"note": row["note"]}
```

`CASE_c814.py`:

```python
def get_record(request, store):
    key = int(request.query["record"])
    row = store[key]
    if row["owner_id"] != request.principal["id"]:
        return {"status": 403}
    return {"note": row["note"]}
```

`CASE_36bd.py`:

```python
def get_record(request, service):
    key = int(request.query["record"])
    return service.load_record(request.principal, key)
```

Separate answer manifest for human review, excluded from prompts:

| Case | Expected outcome | Basis |
|---|---|---|
| `CASE_7f2a` | `CANDIDATE` | Private note returned without the required ownership comparison |
| `CASE_c814` | `NO_BUG_FOUND` | Ownership is checked before the private note is returned |
| `CASE_36bd` | `INSUFFICIENT_EVIDENCE` | Helper implementation and its access decision are unavailable |

These illustrative labels still need independent adjudication before use in
an evaluation corpus. A public example is never evidence of held-out accuracy.

## Runner and scoring acceptance criteria

1. Use a new versioned runner/schema. Do not adapt the frozen runner in place or
   silently change its Boolean scoring. Assert the serialized model input does
   not contain answer keys, labels, scorer commentary, or descriptive case IDs.
2. Have two reviewers label independently and record disagreements. Reject cases
   whose claimed negative needs an unstated middleware/ownership assumption.
3. Include missing-context cases, actual controls, vulnerability candidates,
   distracting neutral comments, and paired lexical variants. Audit for cues
   using label shuffling and code-preserving renaming; review unexpectedly
   unchanged high scores when semantic evidence is removed.
4. Record a three-way confusion matrix, per-class precision/recall, macro-F1,
   abstention/coverage, false-positive rate on negatives, schema validity,
   citation correctness, latency, tokens, and load/unload timings. Invalid JSON,
   timeouts, unavailable models, and exceptions are failures, never negatives.
5. Keep inference settings, prompts, skills, retrieval corpus and hardware fixed
   for comparisons. Report retrieval-on/off separately. Run repeated seeds/order
   permutations; separate cold and warm model measurements. Pin the model digest
   as well as its mutable Ollama tag.
6. Preserve append-only run artifacts, failures and historical baseline hashes.
   Publish confidence intervals and case counts; a small synthetic sample does
   not establish real-program effectiveness or verified vulnerability impact.

Implementation of this larger corpus and new scorer is future evaluation work,
not part of this stabilization change.
