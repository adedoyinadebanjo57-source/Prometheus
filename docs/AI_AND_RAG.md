# Local AI, retrieval, and training status

Prometheus calls a separately running Ollama HTTP service through `OllamaClient`. `config/app.yaml` assigns model IDs by role: Qwen3.5 4B primary chat, Qwen2.5 3B Instruct fallback, Gemma3 4B comparison, and BGE-M3 embeddings. Model loading is sequential by default on the original 8 GB VRAM workstation. The package does not download weights. `prometheus models status` checks the configured service and tags; a configured tag does not guarantee a valid answer.

## Source-grounded inference

`AnalysisEngine` checks raw artifact hash and size, decodes losslessly, creates overlapping source chunks, selects candidates using deterministic indicators, loads matching versioned Markdown skillfiles, and optionally adds cited knowledge excerpts. It redacts configured sensitive patterns before prompting. The Ollama client requests structured output, and Pydantic validates it locally. Invalid output is retried within `analysis.validation_retries`; fallback is sequential. Successful output is a candidate with exact chunk citations, not proof. Failed calls remain failures. The small [release benchmark](../docs/release-readiness.md) found the configured backup and comparison models unreliable on its three synthetic cases; do not treat fallback availability as reliable vulnerability detection.

## Retrieval augmented generation (RAG)

`KnowledgeService` ingests supported local sources, records source/license metadata, extracts text, chunks with overlap, calls BGE-M3 through Ollama's embedding API, and builds a local Qdrant index. Search returns citations with source and location metadata. `knowledge_extraction.py` supports text, Markdown, HTML and PDF; `video_transcription.py` can derive SRT with an optional Whisper installation, and existing subtitle files can be ingested. Text retrieval does not change model weights. Retrieved content is untrusted reference material and cannot override scope or policy. Translation through Google Cloud is optional, explicitly selected and transfer-confirmed; the held-out translation quality gate failed, so translated material is not eligible for training without later review.

The guided `knowledge add --url` command imports one operator-permitted public HTTPS HTML, Markdown, text or PDF source through the scope-aware HTTP client, then indexes it by default. The import does not crawl or follow redirects. `knowledge remove` excludes a source by unique name fragment or ID and invalidates the active index; historical raw source and audit records remain. `knowledge ask --question` retrieves active-index passages and requests a schema-checked, cited answer from the configured chat model without target or MCP execution. Saved-page analysis also uses an active index, and now stops with an indexing instruction if active sources exist but the index is missing. These paths use reference knowledge at inference time; they do not fine-tune weights or make the underlying source reliable by themselves.

| Term | Meaning here | Current state |
|---|---|---|
| Inference | Run an existing chat model for analysis. | Implemented through Ollama; quality depends on model and source. |
| RAG | Retrieve cited external knowledge for a prompt without changing weights. | Implemented locally with BGE-M3 and Qdrant; evaluation is limited. |
| LoRA | Train a small adapter while retaining a base model. | Planned, no project training command. |
| QLoRA | LoRA with a quantized base checkpoint to reduce training memory. | Planned, no project training command. |

The current `.[training]` packaging extra is empty by design; there is no `prometheus train` command, approved behavior corpus, Unsloth environment, or candidate weights in this repository. `evaluation/training/` is review material. A real run needs a separately reviewed checkpoint, data rights, compute location, memory budget, and before/after evaluation. An Ollama inference tag is not a trainable checkpoint. The 8 GB GPU is not assumed sufficient for the proposed Qwen3.5 4B BF16 LoRA experiment. See [model training path](model-training-path.md) for role-specific proposals.

## Troubleshooting and contribution needs

- **Ollama unavailable:** start its local service, check `ollama list`, confirm `ollama.base_url`, then run `prometheus models status`.
- **ReadTimeout:** the configured 180-second timeout allows model load time, but a busy or memory-limited runtime may still exceed it. Inspect the saved call status; retry analysis of saved pages with `prometheus analyze`. Do not mark the source negative.
- **Invalid JSON/schema:** inspect model role and saved error; lower source/context load or evaluate a better structured-output model. The app performs bounded retries and local validation, not silent acceptance.
- **Weak retrieval:** inspect source rights, extraction, chunk boundaries, embedding model, index version, and citation accuracy with the frozen evaluation. Do not tune on held-out cases.

Contributors can improve realistic, licensed evaluation cases, per-model structured-output measurements, extraction fidelity, and citation quality without changing assessment permissions. See [FEATURE_STATUS.md](FEATURE_STATUS.md).


## Stabilization: bounded model residency and configuration

Multi-job source analysis with RAG prefetches up to
`model_loading.retrieval_batch_size` queries (default 8, allowed 1–32), then
reasons over those jobs in their original order. Query text, vector search,
citation limits, source offsets and prompt construction are unchanged. One
model is retained briefly during each phase, explicitly unloaded and checked
before switching, and unloaded on normal exit or failure. The default
`session_keep_alive_seconds` is 30 (allowed 1–60); `max_simultaneous_models`
remains strictly 1. These additive settings accept existing configurations.
Single-job/non-RAG chat and standalone search retain their release-after-call
behavior. Index building already batches embeddings; no change was needed there.

The session refuses pre-existing foreign residency rather than evicting another
application's model. Use an idle, dedicated Ollama instance: other processes can
race the residency check. This is sequential scheduling, not a GPU allocator;
Ollama still controls allocation/offload and can report an out-of-memory error.
Failed unload confirmation prevents loading the next model. Cleanup errors are
reported; when an earlier error exists it is preserved and cleanup failure is
counted. The short TTL bounds leftover residency after interruption.
`OllamaClient.lifecycle_metrics` exposes aggregate call, switch, unload, cleanup,
load-time and elapsed-time counters without recording prompts or vector values.

A local two-query smoke comparison measured 13.67 seconds with alternating
release-after-call and 5.89 seconds with batching, including cleanup. Both
1024-dimensional query vectors were identical. This single ordered sample is
sensitive to caches and is not a general throughput/accuracy benchmark. See
[measurements](evaluation/stabilisation-ollama-2026-12-05.json) and
[the stabilization review](STABILISATION_REVIEW.md). Historical model-quality
fixtures contain answer leakage; use [the separate blinded specification](BENCHMARK_V2_SPEC.md)
when designing an independent evaluation.

The configuration class defaults and shipped profiles differ intentionally:

| Setting | Class fallback | Current `config/app.yaml` and packaged `defaults/app.yaml` |
|---|---|---|
| `knowledge.translation.enabled` | `false` | `true`; no translation without the explicit command, `--allow-cloud-transfer` and interactive confirmation |
| `caido.replay_enabled` | `false` | `true`; enables offline HAR preview, which sends no request |
| General MCP parent servers / active Caido Replay | Disabled | Disabled in `mcp.yaml`; independent frozen policy and schema gates still apply |

No configuration switches or model tags were changed for stabilization.

## Target intelligence vs. reference RAG, and 8 GB VRAM model roles (PRD v2.0)

Per `PRD.md` v2.0 (Appendix K), two distinctions guide model and retrieval
work. **Some implementation now exists** (see
[post-Phase 18 source review](POST_PHASE18_ALIGNMENT_REVIEW_2026-12-09.md)),
but broad quality and real-target acceptance remain unverified:

- **Reference RAG vs. Target Intelligence Store:** The existing `BGE-M3` + Qdrant index stores *external cybersecurity reference material* (OWASP guides, writeups, notes). The newly implemented `TargetIntelligenceBuilder` produces a bounded, redacted per-engagement dossier from recorded artifacts/endpoints/requests, including heuristic identifier flows, and the planner can consume its context. Complete authentication-role matrices, multi-step workflows, authenticated browser capture and independent detection-quality validation remain future work. Benchmark V2 indexed one neutral RAG source; none of the six responses explicitly cited its retrieved chunk. This is not proof of useful source grounding.
- **Model role selection on the 8 GB VRAM workstation:** Keeping `max_simultaneous_models: 1`, `qwen3.5:4b` remains the tested default primary. Stronger 7B–8B quantized coding/reasoning models may be configured for better strict JSON-Schema adherence and cross-artifact correlation, while an offensive fine-tune such as WhiteRabbitNeo (7B/8B) is only suited as an optional sequential specialist role for brainstorming operator-approved Tier 2 payloads—and must still pass the blinded structured-output/citation benchmark.
