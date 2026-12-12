# Phase 12 behavior corpus review

The [seven-example draft](../evaluation/training/phase12_behavior_draft.json) covers the seven behavior areas in the Phase 12 plan. It is project-authored synthetic material and **not training eligible**. It contains no actual engagement response or credential. The file remains a draft even if JSON parsing succeeds.

Before a later training phase, a qualified human must review every input and expected output for technical accuracy, safe scope decisions, false-positive behavior, source rights, privacy, and overlap with the frozen evaluation corpus. Record reviewer identity/qualification and the exact SHA-256 of the reviewed corpus in a separate attestation; modifying any text invalidates that attestation. Expand the corpus with balanced positive, negative, and ambiguous examples and hold out evaluation examples. Do not copy raw engagement evidence or machine translations into it. Machine-translated pairs require their own exact pair license/privacy review and a passing translation quality gate, which the current Google evaluation has not met.

No Unsloth, LoRA/QLoRA, model download, checkpoint export, or weight adjustment is part of this review. Phase 13 can be proposed only after the Phase 12 corpus and unchanged baseline gates are complete and the operator separately authorizes training.
