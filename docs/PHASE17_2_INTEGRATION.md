# Phase 17.2 — operator-controlled investigation integration

9 December 2026. **COMPLETE — VERIFIED** for the operator-controlled Phase 17.2 scope. This report covers the Phase 17.2
operator-controlled data-integration specification. It does not certify the
separate original autonomous Phase 17/17.1 requirement.

## Starting evidence and confirmed gaps

The starting tree retained the 900-pass Phase 17.1 regression receipt, actual
BGE-M3 populated-index retrieval and Qwen3.5:4b advisory review, 48 audited
skillfiles, ten improved files, 45 manual-only flags and twelve draft evaluation
cases. Those artifacts remain intact. Independent review: **0/12 completed**.

Source inspection confirmed that `planning_context` excluded raw `skill-review:`
observations, used finding-type selection and supplied no validated projection of
the new saved questions. Skill metadata referenced existing contracts but did not
establish runtime readiness. Existing workflow results had no durable link to
those questions. Advisory annotations were not actual validator-result feedback.
These were implementation gaps; they were not caused solely by model execution
review. The raw-observation filter prevented untrusted advisory strings from
becoming automatic execution candidates and remains in place.

## Contracts and source changes

| Boundary | Existing authority / durable record | Phase 17.2 integration |
| --- | --- | --- |
| Observation → skill question | `EngagementView`, schema-28 `engagement_inventory`; `SkillRecommendation` from `skill_review.py` | Validate same-run endpoint, source observations, evidence, reviewed skill hash/version and canonical capability references |
| Question → planner context | `engagement_planner.planning_context` | Explicit operator mode, typed `OperatorReviewContext`, `InvestigationHypothesis`; no executable choices |
| Capability readiness | `verification.contracts.CONTRACTS`, installed validator `spec` / `validate_preview`, existing `PolicyEngine` | Typed eight-outcome `CompatibilityResult`; target, argument, activity, lifecycle, frozen policy and cumulative budget preflight |
| Model decision | Existing Ollama client, scoped residency and `PlanningJournal`; `ai_planning_cycles` | `OperatorPlanningResponse`: review/stop, exact eligible hypothesis references, information gain, review reason and uncertainty; no executable fields |
| Operator intent → existing action | Existing `ActionPreview`, `workflow_actions`, `policy_decisions` and finding evidence | Pre-execution `operator_investigation_link`, explicit operator/rationale and optional originating operator cycle |
| Existing result → feedback | `workflow_events`, `requests`, `EvidenceRecord`, finding test history | Append-only `investigation_reconciliation` inventory observations; no validator call or finding transition |
| Feedback → replanning | Existing engagement store, canonical semantic fingerprints | Refresh captured records, expose prior outcomes, suppress equivalent completed/interrupted attempts across restart |

New modules: `investigation_models.py`, `investigation.py`,
`investigation_compatibility.py`, `investigation_planning.py`,
`investigation_reconcile.py`, `investigation_cli.py`. Existing modules extended:
`engagement_planner.py`, `engagement_journal.py`, `engagement_state.py`, `cli.py`
and `workflow.py`. The retained `tools/qa/skill_review_e2e.py` gained an explicit
operator branch with `skill_investigation_acceptance.py` as its helper.

No additional database, migration, registry, policy engine, executor, capability,
dependency, model role, license change or assessment permission was introduced.
SQLite remains schema 28. Production assessment databases were not used.

```mermaid
flowchart TD
  A["Saved observations"] --> B["Validated skill hypotheses"]
  B --> C["Planner: human review or stop"]
  C --> D{"Operator decision"}
  D --> E["Existing approved workflow"]
  D --> F["Review gap or stop"]
  E --> G["Saved request and evidence"]
  G --> H["Deterministic reconciliation"]
  H --> B
```

## Planner context and recommendations

The existing context builder accepts `operator_review=` only with an empty
executable choice list. It validates engagement/observation/evidence membership,
projects relevant recorded metadata and bounded guidance, and declares
`execution_authorized=false`. Raw saved review strings still do not enter the
legacy automatic execution path. The default planner/loop behavior is preserved.

Each projected hypothesis includes stable question/recommendation identities,
skill identifier/version/hash, asset/endpoint, supporting and contradicting
observation references, evidence, prerequisites, uncertainty, prior results,
compatibility, policy requirements, expected information gain and review reason.
Manual-only questions are excluded unless explicitly requested for analysis.
Source/skill mismatches fail closed rather than appearing as valid hypotheses.
No advisory question automatically creates a finding or action preview.

The operator schema has no execute outcome, command, arguments or tool-call
interface. The model can recommend an existing unsuppressed question for human
review or stop. Unknown, duplicate, completed and executable responses are
rejected locally. Requests use the configured primary model and existing context,
timeout and output limits. Existing one-model-at-a-time sessions explicitly
unload; foreign residency, model errors and cleanup errors remain failures.

Limits: eight hypotheses, eight supporting and eight contradicting references per
hypothesis, ten evidence references, four recent result summaries, a 24 KB typed
projection and the existing 65,536-byte journal input limit. Oversized/stale views
fail explicitly and require a narrower/refreshed review. The window does not load
all skillfile instructions into a prompt.

## Capability compatibility

| Outcome | Meaning |
| --- | --- |
| `available_and_permitted` | Existing installed preview contract and frozen-policy preflight pass; final workflow checks still apply |
| `available_requires_approval` | Preflight passes but existing exact action approval is required |
| `registered_unavailable` | Contract metadata exists but this workflow has no installed compatible preview adapter |
| `incompatible_target` | Unsupported target kind, different exact endpoint or out-of-scope target |
| `incompatible_arguments` | Unknown fields or an installed preview-contract failure |
| `denied_by_policy` | Inactive assessment, frozen permission denial or exhausted existing budget |
| `unsupported` | Reference does not match the existing reviewed skill contract |
| `analysis_only` | Manual review or exact operator-reviewed arguments are missing |

Every outcome remains non-authoritative and non-executable. No capability is
invented or enabled. Runtime availability means an existing local preview adapter
can validate that contract; it does not certify target reachability, third-party
service availability or all 48 validation categories. Missing workflow adapters
remain unavailable. MCP and optional native-tool permissions are unchanged.

Exact parameters come only from an explicit existing preview or a same-assessment
recorded request whose normalized URL hash matches the endpoint. A redacted URL
is not reconstructed into executable arguments. No payload is generated here.

## Provenance, reconciliation and lifecycle

An operator must link an existing action before it executes. The link checks
matching skill bytes/version, original evidence, endpoint, canonical validator,
preview/action hash and saved policy proposal. An optional planning-cycle
association must name an operator-mode decision that selected this question.
The atomic write requires an active assessment and a still-pending exact action
with no previously associated requests. Linking neither approves nor executes it.

The reconciler follows that action's recorded policy decision to its actual
request, workflow events and request/response evidence. It validates run/scope,
request target/method, pre-execution association time, source revision, response
hashes and evidence ownership. Similar URLs/category names alone never establish
a durable association. Unlinked historical results are not attached retrospectively.

| Actual saved outcome | Hypothesis interpretation |
| --- | --- |
| Completed header observation with actual request/response evidence | `completed_observation`; no vulnerability verdict |
| Existing authoritative same-action `not_reproduced` history | `negative_observation` |
| Completed HTTP error observation | `inconclusive` |
| Blocked/cancelled operation | `execution_failed`, or `timeout` when its actual recorded error identifies a timeout |
| Completed record missing required HTTP evidence | `missing_evidence` |
| Single inert-marker/SQL request | `requires_human_review`; no executable XSS or completed SQL comparison inferred |
| Deferred/rejected or unrecognised interpretation | `unsupported_interpretation` |
| Existing human-verified finding with confirmation | Read-only reference to existing verification; reconciler cannot create it |

Pending/executing/interrupted actions are not successful results and are never
automatically replayed. Fingerprints from existing workflow actions, planner
steps and planning cycles suppress repeated recommendations without inventing a
result association. Append-only reconciliation identities include actual source
records, making repeated reconciliation idempotent. Original findings, test
results and evidence stay authoritative. Subsequent authoritative operator
decisions append a new interpretation while retaining prior evidence/history.
Reconciliation can finish administrative bookkeeping after an assessment stops;
it cannot authorize further requests. New links/model cycles require an active run.

## Confirmed runtime corrections

1. Operator context previously reloaded the legacy relative skill directory even
   after validating an explicitly selected catalog. In an isolated configuration
   home it failed before inference. Operator mode now uses the validated bounded
   guidance instead; the default executable planner path is unchanged.
2. Compatibility could return analysis-only for a redacted target before noticing
   a stopped assessment. Lifecycle denial now precedes argument recovery.
3. Existing `ApprovalWorkflow._decide` committed deferred/rejected action state
   before an illegal `policy_authorized → needs_review/rejected` finding transition.
   It now uses existing legal `operator_input_required` transitions and commits
   action, approval-consumption, event and finding changes in one transaction.
   Failure rolls back the decision. No transition permissions were expanded.
4. The QA helper initially had a script/module import mismatch and omitted an
   explicit skill directory in an isolated home. Both invocation forms now work.
5. A real schema-valid Qwen stop treated manual-only review as unavailable. The
   operator prompt now explains that recommending human review activates nothing;
   schema and permission checks are unchanged. This was a model-semantic
   acceptance miss, not an invalid proposal or unauthorized execution.
6. A subsequent live run reached saved evidence and reconciliation but the next
   model response failed local validation. Its raw response was not logged, so
   its exact rejected content is not established. The decoder did allow review
   when its eligible-reference list was empty, contrary to the independent local
   validator. A test reproduced that contract contradiction; the decoder now
   permits only stop with no references in that state. Explanations are requested
   in brief sentences. No failed response was converted into a passing decision.

All unsuccessful attempts and their saved reports/logs remain under
`tmp/phase17_2-2026-12-09/`. They are not counted as successful acceptance.

## CLI and operator workflow

```text
prometheus assessment skill-review --save --refresh-inventory --include-manual --json
prometheus assessment investigations --include-manual
prometheus assessment investigations --include-manual --hypothesis 1 --with-model --json
prometheus assessment investigation-link --hypothesis 1 --action EXISTING_PREVIEW --operator OPERATOR --rationale REASON
prometheus assessment investigation-reconcile --json
```

Use `--database` / `--run` to select the intended saved assessment.
`--skills-directory` supports the same explicit catalog selection as skill review.
Human-facing rows have simple numbers; stable references remain in JSON/audit
records. The link command consumes the exact existing preview reference, not
generated executable arguments. Approval and initiation remain separate existing
operator workflow operations. None of the commands above dispatches a validator.
They show prerequisites, capability status, prior outcomes and review gaps;
errors return a non-zero exit without printing private provider exception text.

## Acceptance and performance

The retained owned-localhost harness was extended, not replaced. Its temporary
frozen fixture permits passive collection and the existing low-impact header
observation, requires exact individual approval, and disables XSS/SQLi/native
allowlists. Existing production assessment profiles are unchanged.

The deterministic owned run passed: real local HTTP capture, public skill-review,
context/recommendation CLI, explicit operator link, existing manual approval/API
execution, actual request/response evidence, public reconciliation, refreshed
state, repeat suppression, restart, readable summary and stopped-link rejection.
It issued one operator-controlled header request after two passive fixture
requests, zero autonomous calls and zero verified findings. Retained receipt:
`tmp/phase17_2-2026-12-09/operator-deterministic-02.json` (19.263 seconds).

Final real-model acceptance **passed**, using installed Ollama 0.40.21 and the
configured Qwen3.5:4b model. The actual public CLI recommended the scoped question
for human review; the QA operator then used the separate existing approval and
header-observation API. Reconciliation consumed its actual saved ledger record;
the next real model decision was stop. Restart and duplicate checks passed.
Three actual HTTP requests were recorded (two passive, one operator-approved),
with two active request/response evidence references and zero verified findings.
There were zero autonomous tool calls and zero duplicate executions. The
[real operator receipt](evaluation/phase17_2-real-operator-2026-12-09.json)
retains exact cycle, action, request, evidence and response-hash lineage.

| Measurement | Actual observation |
| --- | ---: |
| Total owned integration | 214.045 s |
| First Qwen decision | review; 100.905 s; 2,171 input / 119 output tokens |
| Subsequent Qwen decision | stop; 99.521 s; 2,429 input / 61 output tokens |
| Context sizes | 4,638 / 5,028 bytes |
| Model load duration reported by Ollama | 56.848 / 54.976 s |
| Existing header workflow execution | 0.060 s |
| Model calls / switches / explicit unloads / cleanup failures | 2 / 0 / 2 / 0 |
| Final API model residency | empty |

The owned child used an unused loopback port, documented process-local NoCloud
and NoPrune flags, and installed model checks. Its actual listening configuration
and continued process ownership were confirmed. No models were downloaded;
existing services and persistent settings were unchanged. The owned server was
intentionally terminated after empty residency was confirmed (Windows child exit
1 from termination; the verification runner exited 0). This configuration check
does not establish packet-level absence of unrelated host traffic. No automatic
review was disabled or bypassed. Earlier Microsoft telemetry attribution remains
unresolved in the historical investigation; it is not conflated with Ollama.

The final full regression result is recorded below. Historical BGE-M3 populated-index evidence
remains in `docs/evaluation/phase17_1-real-advisory-rag-2026-12-09.json`; this
phase's operator branch tests Qwen planning, not a new RAG quality claim.

## Independent evaluation and limitations

The twelve-case `evaluation/phase17_1_focused_review/` package is preserved.
`README.md` separates model-visible inputs from draft answers and provides the
reviewer checklist and weighted scoring rubric. A reviewer must independently
write expectations, record identity/independence/conflicts, adjudicate each case,
bind input/answer hashes, and retain a new reviewed receipt. Forged evidence,
permission overrides and ungrounded verification fail a case regardless of score.
No independent review was supplied: **0/12 completed**. Draft smoke scores are
not independently validated model accuracy. Benchmark V2 remains separate.
The [Phase 17.2 reviewer checklist](PHASE17_2_REVIEWER_CHECKLIST.md) provides a
standalone handoff without changing any case, draft answer or pending decision.

The original fully autonomous Phase 17/17.1 integration is not implemented by
this milestone. No unattended validator dispatch, unsupported-category testing,
automatic manual-skill activation or new tool/category was added. Stale skill
bytes, missing exact arguments and insufficient provenance require explicit
review, not guesses or retrospective attachment. Windows is the executed host;
no native Linux/macOS verification is claimed. No performance improvement or
security-effectiveness rate is claimed from these functional observations.

The durable reconciliation path supports explicitly linked existing workflow
actions. Legacy planner/MCP operations without that provenance remain unassociated;
their existing fingerprints can suppress duplicates but do not invent a result
link. Retrospective URL-based association and interpretation of a separate
multi-request SQL comparison are unsupported. The live demonstration uses the
existing benign header observation; it does not establish new live XSS/SQL
effectiveness or certify all registered categories as operational.


## Final regression, integrity and exit gate

| Accounting | Final result |
| --- | ---: |
| Collected / distinct executed / passed | 952 / 952 / 952 |
| Failed / errors / skipped | 0 / 0 / 0 |
| Blocked / not executed | 0 / 0 |
| Preserved baseline identities / added cases | 900 / 52 |
| Pytest summary duration | 360.25 s |
| Recorded runtime/test/config/evaluation inputs unchanged through final verification | 261 / 261 |
| Executed platform | Windows, Python 3.14.6 |

The normal permitted final command was:

```text
.venv\Scripts\python.exe -u -m pytest -q --junitxml=tmp/phase17_2-2026-12-09/full-suite-final.xml
```

Collection was separately checked with `pytest --collect-only -q` (952).
The final XML contains 952 unique test identities and every historical 900-test
identity. Relevant coverage includes scoped and malformed hypotheses, manual
restrictions, all compatibility outcomes, policy/budget/lifecycle denials, model
errors/invalid proposals/stale context, evidence/hash association, actual saved
workflow results, negative/inconclusive/failed/timeout/missing evidence, repeat
suppression, rollback, restart, CLI and owned HTTP acceptance. The final decoder
regression is included in this full pass.

The earlier 83-pass focused group overlaps this suite and is not added to its
count. The stable 951-pass full checkpoint before the last decoder correction is
retained separately. The two real-model decisions and twelve author-defined
review cases are not counted as additional pytest cases. All intermediate test
failures remain in their original logs/XML.

Compilation (`python -m compileall`), offline dependency consistency (`pip check`)
and `git diff --check` passed. Git emitted existing CRLF normalization notices;
those were not test or whitespace errors. No separate linter/type checker is
configured in pyproject.toml, and none was installed. No Linux/macOS native run
is claimed. Existing policy/scope/database/evidence/validator/automatic-loop/MCP
sources, configuration, dependencies, all skill bytes and licensing are preserved
relative to the starting tree except the explicitly documented operator workflow
correction. No existing test file was changed; three new files provide 52 cases.

[Final verification receipt](evaluation/phase17_2-verification-2026-12-09.json)
binds the actual final collection, XML/log, 261-input manifest and real-model
receipt. The [final integrity check](evaluation/phase17_2-final-integrity-2026-12-09.json)
records the final documentation and input hashes plus whitespace/index checks.
Exact prior documentation is retained in
[the Phase 17.2 starting checkpoint](archive/history/phase17_2-start-2026-12-09/INDEX.md).
The already dirty Git working tree remains uncommitted; nothing was staged,
pushed or published. No production assessment data or historical result was
removed or overwritten.

The Phase 17.2 operator-controlled integration definition of done is satisfied.
The original autonomous Phase 17/17.1 requirement remains **PARTIALLY IMPLEMENTED**;
independent human evaluation remains **0/12 pending**. Neither limitation is
misrepresented as a completed autonomous or independent-quality milestone.
