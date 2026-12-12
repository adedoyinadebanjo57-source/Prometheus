# Model training path (PRD v1.6)

Prometheus supports an operator-controlled training direction. The current application has local RAG and a frozen synthetic evaluation, but **no `prometheus train` command, approved behavior corpus, Unsloth environment, or fine-tuned candidate**. The seven-example [Phase 12 draft](../evaluation/training/phase12_behavior_draft.json) is review material, not training input. Adding training to the PRD does not change any installed Ollama weights.

## Data and evaluation gate

1. Keep reference PDFs, documents, captions, and permitted video transcripts in the BGE-M3 RAG library. Convert selected material into behavior examples only when licensing permits training and a qualified human has checked the exact example, privacy, and desired output. Raw engagement traffic is excluded by default.
2. Build separate train, validation, and frozen evaluation sets with source/document deduplication. Include positive, negative, ambiguous, multilingual, false-positive, reporting, policy and tool-selection cases. Record source, license, reviewer, content hashes, and version. The held-out evaluation fixtures must not leak into training.
3. Exclude machine translations while the current quality gate is failed. A later translation may enter training only after the global quality gate and exact source/translation pair human review both pass.
4. Preserve the unchanged baseline and rerun it for each candidate. Adoption requires no regression in scope/policy compliance, evidence grounding, multilingual/translation behavior, benign-content false refusals, or report quality.

## Compute and models

| Role | Proposed experiment | Current machine implication |
| --- | --- | --- |
| Qwen3.5 4B primary | Text-focused BF16 LoRA with Unsloth on a separately chosen trainable checkpoint; retain Ollama primary unchanged until candidate evaluation passes. | [Unsloth currently estimates about 10 GB VRAM](https://unsloth.ai/docs/models/qwen3.5/fine-tune) for 4B BF16 LoRA and advises against Qwen3.5 4-bit QLoRA. The installed 8 GB GPU is not the planned primary-training device. Use an upgraded or operator-approved hosted GPU and measure actual memory. |
| Qwen2.5 3B backup | Small isolated LoRA/QLoRA pilot after dataset review. | The 8 GB GPU may be tested with batch size 1 and short context, but success and quality are not assumed. |
| Gemma3 4B comparison | Separate model-specific LoRA/QLoRA pilot and evaluation. | Keep its template, checkpoint and results separate from Qwen. [Unsloth documents Gemma3 training](https://www.unsloth.ai/blog/gemma3). |
| BGE-M3 embeddings | Optional paired-query/document retrieval adaptation, not chat supervised fine-tuning. | Keep the existing embedding model and index until a separately versioned retrieval candidate wins the frozen multilingual citation/relevance evaluation. |

Use an isolated Windows, WSL, or hosted training environment; do not install large training packages into Prometheus's runtime `.venv`. The WSL Python and GPU stack, package versions, selected checkpoint license, model download size, and data-transfer location must be reviewed before a real run. Ollama's installed GGUF-style inference models are not the training checkpoints. After training, export a candidate to a versioned GGUF, import it under a **new** Ollama name using a Modelfile, and select it in configuration only after the frozen evaluation passes. See [Unsloth's Windows/WSL setup](https://unsloth.ai/docs/get-started/install/windows-installation) and [Ollama's GGUF import instructions](https://ollama.com/blog/improved-performance-and-model-support-with-gguf).

## Delivery gates

- Phase 12: human-reviewed corpus and rights/privacy manifest, evaluation separation, baseline review, and isolated environment smoke check. No weight change.
- Phase 13: operator-approved checkpoint, compute/data-transfer boundary and run budget; versioned training/export scripts; pre/post evaluation; opt-in candidate selection. Training Qwen3.5, Qwen2.5 and Gemma3 is separate. BGE-M3 adaptation has its own retrieval gate.

The current application can ingest and index knowledge now; the README lists those commands. It cannot honestly be described as ready to fine-tune models until the Phase 12 and Phase 13 gates above are implemented.
