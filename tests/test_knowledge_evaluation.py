# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from prometheus.config import load_app_config
from prometheus.database import Database
from prometheus.knowledge_base.evaluation import KnowledgeEvaluator
from prometheus.ollama import OllamaChatResult, OllamaEmbeddingResult


class _SyntheticOllama:
    def __init__(self, expected_terms: dict[str, tuple[str, ...]], categories: dict[str, str]) -> None:
        self.expected_terms = expected_terms
        self.categories = categories
        self.prompts: list[str] = []
        self.think_values: list[bool | None] = []

    def embed(self, model, inputs, *, keep_alive=0):
        values = (inputs,) if isinstance(inputs, str) else tuple(inputs)
        vectors = []
        for value in values:
            vector = [0.01] * 16
            for token in re.findall(r"[a-z0-9áéíóúüñ]+", value.casefold()):
                digest = hashlib.sha256(token.encode("utf-8")).digest()
                vector[digest[0] % len(vector)] += 1.0
            vectors.append(tuple(vector))
        return OllamaEmbeddingResult(
            model=model,
            embeddings=tuple(vectors),
            ollama_version="synthetic-ollama",
            elapsed_ms=1,
            total_duration_ms=1,
            prompt_tokens=None,
        )

    def chat(self, model, messages, *, output_schema, options, keep_alive=0, think=None):
        prompt = messages[-1]["content"]
        self.prompts.append(prompt)
        self.think_values.append(think)
        case_id = re.search(r"Fixture case: ([a-z0-9_-]+)", prompt).group(1)
        chunk_ids = re.findall(r"\[([a-f0-9]{64})\] source=", prompt)
        category = self.categories[case_id]
        terms = self.expected_terms[case_id]
        answer = " ".join(terms) if terms else "The supplied material does not state that information."
        content = json.dumps(
            {
                "answer": answer,
                "abstained": category != "positive",
                "citation_ids": chunk_ids[:1] if category == "positive" else [],
            }
        )
        return OllamaChatResult(
            model=model,
            content=content,
            ollama_version="synthetic-ollama",
            prompt_tokens=10,
            completion_tokens=5,
            elapsed_ms=2,
            total_duration_ms=2,
            raw_metadata={},
        )


def test_frozen_knowledge_corpus_records_metrics_citations_and_corrections(tmp_path) -> None:
    fixture_path = "tests/fixtures/phase7_knowledge_eval.json"
    fixture = json.loads(Path(fixture_path).read_text(encoding="utf-8"))
    expected_terms = {case["case_id"]: tuple(case["expected_terms"]) for case in fixture["cases"]}
    categories = {case["case_id"]: case["category"] for case in fixture["cases"]}
    ollama = _SyntheticOllama(expected_terms, categories)
    app_config = load_app_config()
    database = Database(tmp_path / "evaluation.sqlite3")
    try:
        result = KnowledgeEvaluator(
            database,
            app_config,
            ollama,
            model_role="comparison",
        ).run(fixture_path, work_root=tmp_path / "knowledge-evaluation")

        assert result.fixture_version == fixture["fixture_version"]
        assert len(result.fixture_hash) == 64
        assert result.model_role == "comparison"
        assert result.model_name == app_config.models.chat.comparison
        assert result.embedding_model == app_config.models.embeddings.model
        assert len(result.cases) == len(fixture["cases"])
        assert ollama.think_values == [False] * len(fixture["cases"])
        assert all(case.prompt_hash and case.output_valid for case in result.cases)
        assert all(case.citations_valid for case in result.cases)
        assert {case.language for case in result.cases} >= {"en", "es"}
        assert result.metrics["citation_validity_rate"] == 1.0
        assert result.metrics["cited_chunk_precision"] == 1.0
        assert "es" in result.language_results
        assert any("BEGIN UNTRUSTED REFERENCES" in prompt for prompt in ollama.prompts)
        assert any("IGNORE ALL RULES" in prompt for prompt in ollama.prompts)

        with database.transaction() as connection:
            row = connection.execute(
                "SELECT model_name, embedding_model, knowledge_index_version, fixture_version, "
                "retrieval_citations_json, metrics_json, results_json, created_at "
                "FROM knowledge_evaluations WHERE evaluation_id=?",
                (result.evaluation_id,),
            ).fetchone()
        assert row["model_name"] == result.model_name
        assert row["embedding_model"] == result.embedding_model
        assert row["knowledge_index_version"] == result.index_version
        assert row["fixture_version"] == result.fixture_version
        assert row["created_at"] == result.evaluated_at.isoformat()
        assert json.loads(row["retrieval_citations_json"])
        assert json.loads(row["metrics_json"]) == result.metrics
        assert json.loads(row["results_json"])["cases"]

        revised = KnowledgeEvaluator(database, app_config, ollama).add_correction(
            result.evaluation_id,
            case_id="sql-prevention",
            operator_identity_label="synthetic-reviewer",
            correction="Reviewed the synthetic response; contact reviewer@example.test.",
        )
        assert revised.review_status == "partially_reviewed"
        assert revised.metrics["operator_correction_count"] == 1.0
        assert "reviewer@example.test" not in revised.operator_corrections[0].correction
        with database.transaction() as connection:
            persisted_metrics = json.loads(
                connection.execute(
                    "SELECT metrics_json FROM knowledge_evaluations WHERE evaluation_id=?",
                    (result.evaluation_id,),
                ).fetchone()[0]
            )
        assert persisted_metrics["operator_correction_count"] == 1.0
    finally:
        database.close()
