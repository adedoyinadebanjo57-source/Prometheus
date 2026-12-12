# SPDX-License-Identifier: AGPL-3.0-only
"""Small, local-only measurement using already installed configured models.

No targets, private data, model downloads, or assessment database are involved.
Timing includes switch/cleanup costs. This is a smoke measurement, not a model
quality benchmark or a statistically controlled performance experiment.
"""
from __future__ import annotations

import argparse
from contextlib import nullcontext
import json
import math
from pathlib import Path
import time
from urllib.parse import urlsplit

from prometheus.config import load_app_config
from prometheus.ollama import OllamaClient


def measure(case_count: int = 2) -> dict:
    app = load_app_config()
    if urlsplit(app.ollama.base_url).hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise ValueError("This measurement requires a loopback Ollama origin")
    result = {"case_count": case_count, "models": {
        "reasoning": app.models.chat.primary, "embedding": app.models.embeddings.model,
    }, "context_size": app.analysis.context_size, "maximum_output_tokens": 32, "modes": {}}
    all_vectors = {}
    for mode in ("alternating_release", "batched_single_residency"):
        with OllamaClient(app.ollama) as client:
            health = client.health()
            if not health.available:
                raise RuntimeError("Local Ollama is unavailable")
            result["ollama_version"] = health.version
            installed = set(client.list_models())
            if not set(result["models"].values()).issubset(installed):
                raise RuntimeError("Required configured models are not already installed")
            if client._request_json("GET", "/api/ps").get("models") != []:
                raise RuntimeError("Measurement requires an idle Ollama instance")
            rows, vectors, resident_samples = [], [], []

            def observe():
                models = client._request_json("GET", "/api/ps")["models"]
                resident_samples.append({"count": len(models), "size_vram_bytes":
                                         sum(item.get("size_vram", 0) for item in models)})
                if len(models) > 1:
                    raise RuntimeError("More than one resident model observed")

            def embed(index):
                response = client.embed(app.models.embeddings.model,
                    f"Synthetic local documentation retrieval example {index}.")
                vectors.append(response.embeddings[0])
                rows.append({"kind": "embedding", "index": index,
                             "elapsed_ms": response.elapsed_ms, "load_duration_ms": response.load_duration_ms})
                observe()

            def chat(index):
                response = client.chat(app.models.chat.primary,
                    [{"role": "user", "content": "Reply with the single word OK."}],
                    options={"temperature": 0, "num_ctx": app.analysis.context_size, "num_predict": 32},
                    think=False)
                rows.append({"kind": "chat", "index": index, "elapsed_ms": response.elapsed_ms,
                             "load_duration_ms": response.raw_metadata.get("load_duration", 0) / 1e6})
                observe()

            started = time.perf_counter()
            session = client.model_session(
                keep_alive_seconds=app.model_loading.session_keep_alive_seconds
            ) if mode == "batched_single_residency" else nullcontext()
            with session:
                if mode == "alternating_release":
                    for index in range(case_count):
                        embed(index)
                        chat(index)
                else:
                    for offset in range(0, case_count, app.model_loading.retrieval_batch_size):
                        for index in range(offset, min(case_count, offset + app.model_loading.retrieval_batch_size)):
                            embed(index)
                        for index in range(offset, min(case_count, offset + app.model_loading.retrieval_batch_size)):
                            chat(index)
            wall_seconds = time.perf_counter() - started
            observe()
            all_vectors[mode] = vectors
            result["modes"][mode] = {"wall_seconds": wall_seconds, "calls": rows,
                "lifecycle_metrics": client.lifecycle_metrics, "residency_samples": resident_samples}
    comparisons = []
    for original, batched in zip(all_vectors["alternating_release"], all_vectors["batched_single_residency"]):
        dot = sum(a * b for a, b in zip(original, batched))
        norm = math.sqrt(sum(a * a for a in original) * sum(b * b for b in batched))
        comparisons.append({"dimensions": len(original), "cosine_similarity": dot / norm,
                            "maximum_absolute_difference": max(abs(a - b) for a, b in zip(original, batched))})
    result["embedding_comparisons"] = comparisons
    result["limitations"] = "Single small sequential sample; OS caches/order affect timing. No general throughput or accuracy claim."
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cases", type=int, choices=range(1, 9), default=2)
    args = parser.parse_args()
    measured = measure(args.cases)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(measured, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(measured, indent=2))
