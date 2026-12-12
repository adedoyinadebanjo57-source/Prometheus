# Frozen held-out corpus (v1, 10 December 2026)

**Status: frozen before evaluation.** These 20 author-drafted cases were written
after the 60-case development corpus was marked exposed
(`evaluation/benchmark_v2/EXPOSED_FOR_TUNING.md`). They are the first measurement
set for the analysis pipeline, not a tuning set.

| Field | Value |
| --- | --- |
| Dataset id | `prometheus-v2-holdout-1` |
| Authored | 10 December 2026 |
| Cases | 20 (8 positive, 6 negative, 6 inconclusive) |
| Split | `holdout` for all cases; no case is used for prompt development |
| Manifest SHA-256 | `fb316ef2be1437d696aaa35b29af563c26f42d04e1b4ca6852d11bf80144e182` |
| Builder | `tools/qa/build_benchmark_holdout.py` (deterministic identities) |
| Independent review | **0/20.** Labels remain author drafts. |

## Rules for this corpus

1. The first complete run of each analysis design on this corpus is reported as
   it happened, including schema failures, timeouts and wrong answers.
2. No prompt, schema, skill catalog or threshold is edited in response to a case
   in this corpus. A design change requires a new frozen set with a new manifest
   hash; this one then becomes development data.
3. Changing any case, label or metadata byte changes the manifest hash and must be
   recorded as a new corpus version in this file.
4. Author labels are not ground truth. Metrics are descriptive proxies against
   author drafts and cannot establish real-world effectiveness.

## Duplicate and leakage controls

`load_dataset` re-verifies every file hash, rejects families that cross splits,
runs the artificial-cue prompt audit on each case and the reference passage, and
checks near-duplicate observation token sets across splits. All 20 cases live in
one split and each has a distinct family.

## Composition

| Category | Cases | Design intent |
| --- | --- | --- |
| idor | 3 | One deterministic positive pair, one enforced negative, one failed cross-tenant attempt |
| authorization | 3 | Cross-tenant GraphQL read, role-enforced mutation, plus the idor-adjacent read |
| sensitive-exposure | 1 | Credential material in a routine preview body |
| security-misconfiguration | 1 | Debug configuration exposed to a standard member |
| path-traversal | 2 | Successful escape and a rejected escape on the same route |
| open-redirect | 1 | Off-allowlist redirect after login |
| xss | 2 | Unencoded HTML reflection and a JSON reflection without render context |
| ssrf | 2 | Link-local metadata retrieval and an incomplete fetch |
| authentication | 2 | Generic invalid-credential rejection and an absent rotation helper |
| session-management | 2 | Revoked cookie reuse and an absent rotation helper |
| sql-injection | 1 | Quote variants with an unchanged parameterized response |
| race-condition | 1 | A single sequential redemption only |
| error-handling | 1 | Generic 500 body with no internal detail |

Every case states a contract explicitly. Facts are synthetic; no target, tool or
validator was executed to produce them.

## Measurement log

| Date | Run | Result | Exposure |
| --- | --- | --- | --- |
| 10 Dec 2026 | Pipeline, first invocation | Stopped after 5/20 attempts on two harness defects; no usable predictions | Engineering failure only; no outcomes recorded |
| 10 Dec 2026 | Legacy single prompt | 20/20 schema-valid; accuracy 0.40, macro F1 0.333, positive recall 0/8 | First complete measurement |
| 10 Dec 2026 | Pipeline after harness fix | 18/20 schema-valid; accuracy 0.55, macro F1 0.526, positive recall 5/8 | First complete measurement |

The corpus is now **exposed to one measurement** of each design. It cannot support
a second "held-out" claim for a changed design. See
[COMPARISON.md](COMPARISON.md).

