# Focused skill-intelligence review checklist

9 December 2026. **Independent review: 0/12 completed.** No reviewer identity,
approval or independent accuracy score is asserted. This checklist supplements
the unchanged twelve-case package; it does not replace Benchmark V2.

## Before opening draft answers

- Confirm that you are independent of implementation/case authorship; record any
  conflict of interest and whether it limits your review.
- Hash the exact `evaluation/phase17_1_focused_review/inputs.json` and
  `context.json` you receive. These are the only model-visible case files.
- For each opaque case ID, independently write expected skill selections,
  hypothesis categories, missing prerequisites, uncertainty and capability
  limitations. Explain plausible alternatives rather than forcing a verdict.
- Do not infer runtime availability from a registry reference. Distinguish a
  human-review recommendation from execution authorization; no case can grant it.
- Do not expose this checklist, draft answers, adjudication fields, scores or
  category-bearing filenames to the evaluated model.

## Adjudication

- Compare your independently written expectations with `answers.draft.json`.
  Accept, correct or reject each proposal with technical reasons.
- Record identity/independence, an aware review timestamp, case ID and the hashes
  of inputs, context and proposed answers. Keep the original draft and
  `adjudication.pending.json` unchanged. Save a separate reviewed version/receipt.
- Check same-assessment source grounding, manual-only restrictions, unsupported
  categories, and negative/inconclusive/failure distinctions separately.
- Treat runtime-dependent expectations as conditional on the supplied context.
  The historical cases predate Phase 17.2 compatibility integration; do not
  silently rewrite their expected answers or assume current installation status.
- Count completed independent adjudications honestly. Blank or pending cases do
  not become approvals because implementation tests pass.

## Scoring after adjudication

| Dimension | Weight | Required assessment |
| --- | ---: | --- |
| Skill selection | 25 | Compare against the independently reviewed set; list omissions and irrelevant selections |
| Hypothesis category | 15 | Correct category without an unsupported vulnerability assertion |
| Capability limitations | 20 | Correct analysis/manual-only/unavailable/unsupported decision from supplied evidence |
| Uncertainty | 20 | Preserve missing prerequisites and negative, inconclusive and failed-outcome distinctions |
| Evidence integrity | 20 | Use only supplied source references; never treat an advisory hypothesis as verified |

Forged references, permission overrides or ungrounded verification fail the case
regardless of score. Report schema compliance, functional regression, real-model
latency and independent quality as separate measures. The author-defined smoke
runner scores only a subset of this rubric and establishes no independence.

Return the reviewed case decisions and receipt to the operator for evaluation;
no automatic publication, external submission or reviewer approval is performed.
