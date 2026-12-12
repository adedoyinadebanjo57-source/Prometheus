# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import hashlib
import json
import re

import httpx
import pytest

from prometheus.analysis import AnalysisEngine, AnalysisFailed
from prometheus.config import AppConfig, RedactionConfig, load_app_config, load_program_config
from prometheus.database import Database
from prometheus.knowledge_base.models import KnowledgeCitation
from prometheus.models import ArtifactRecord
from prometheus.ollama import OllamaClient
from prometheus.reports import ReportInputs, ReportService
from prometheus.scope import create_run_snapshot


def test_rag_windows_preserve_queries_citations_prompts_and_job_order():
    """Compare window=1 to window=8 through the actual analysis engine."""
    base = load_app_config()
    text = "".join(f"fetch('/api/profile?user_id={i}');\n" for i in range(40))
    source = _source("fixture", "0" * 64, text)
    observations = []
    for batch_size in (1, 8):
        data = base.model_dump()
        data["analysis"].update(chunk_max_tokens=32, chunk_overlap_tokens=0)
        data["model_loading"]["retrieval_batch_size"] = batch_size
        app_config = AppConfig.model_validate(data)
        state = {"resident": None, "loads": 0}
        queries, prompts = [], []

        def handler(request, state=state, prompts=prompts):
            path = request.url.path
            if path == "/api/version":
                return httpx.Response(200, json={"version": "fixture"})
            if path == "/api/ps":
                return httpx.Response(
                    200, json={"models": [] if state["resident"] is None else [{"name": state["resident"]}]}
                )
            body = json.loads(request.content)
            if path == "/api/generate":
                state["resident"] = None
                return httpx.Response(200, json={"done": True})
            assert state["resident"] in {None, body["model"]}
            state["loads"] += int(state["resident"] is None)
            state["resident"] = body["model"]
            if path == "/api/embed":
                payload = {"model": body["model"], "embeddings": [[1.0, 0.0]]}
            else:
                prompt = body["messages"][-1]["content"]
                prompts.append(prompt)
                payload = {
                    "model": body["model"],
                    "message": {"content": _response_for_prompt(prompt, candidate=False)},
                }
            if body["keep_alive"] == 0:
                state["resident"] = None
            return httpx.Response(200, json=payload)

        with OllamaClient(app_config.ollama, _test_transport=httpx.MockTransport(handler)) as client:

            def retrieve(query, queries=queries, app_config=app_config):
                client.embed(app_config.models.embeddings.model, query)
                queries.append(query)
                return (
                    KnowledgeCitation(
                        chunk_id=f"{len(queries):064x}",
                        source_id="fixture-reference",
                        source_name="reference.txt",
                        source_path="fixture/reference.txt",
                        source_hash="b" * 64,
                        domain="web_application_security",
                        attribution="Owned fixture",
                        license_note="Synthetic local test",
                        start_offset=0,
                        end_offset=29,
                        offset_basis="source_text_characters",
                        excerpt="Check object-level ownership.",
                        score=1.0,
                    ),
                )

            execution = AnalysisEngine(app_config, client, knowledge_retriever=retrieve).analyze_source(
                source, text.encode(), skill_id="idor"
            )
            assert state["resident"] is None
            assert len(execution.records) > 8
            observations.append(
                (
                    queries,
                    prompts,
                    [r.knowledge_citations for r in execution.records],
                    [r.source_chunk_ids for r in execution.records],
                    state["loads"],
                )
            )
    assert observations[0][:4] == observations[1][:4]
    jobs = len(observations[0][0])
    assert observations[0][4] == 2 * jobs
    assert observations[1][4] == 2 * ((jobs + 7) // 8)


def _response_for_prompt(prompt: str, *, candidate: bool = True) -> str:
    chunk_id = re.search(r"Chunk ID: ([a-f0-9]+)", prompt).group(1)
    payload = {
        "candidate_detected": candidate,
        "outcome": "CANDIDATE" if candidate else "NO_BUG_FOUND",
        "title": "Potential identifier authorization gap" if candidate else "No candidate identified",
        "vulnerability_type": "IDOR_BOLA" if candidate else "unknown",
        "summary": "Synthetic source refers to an object identifier; impact is not established.",
        "confidence_label": "low",
        "confidence_score": 0.2,
        "confidence_rationale": "A deterministic indicator is only a selection signal.",
        "claims": (
            [
                {
                    "claim_id": "C-1",
                    "text": "The source uses an object identifier in an API route.",
                    "chunk_ids": [chunk_id],
                    "epistemic_state": "inferred",
                }
            ]
            if candidate
            else []
        ),
        "missing_evidence": ["Authorized test evidence"],
    }
    return json.dumps(payload)


def _source(run_id: str, scope_hash: str, text: str, artifact_id: str = "artifact-analysis") -> ArtifactRecord:
    import hashlib

    return ArtifactRecord(
        artifact_id=artifact_id,
        run_id=run_id,
        scope_hash=scope_hash,
        content_hash=hashlib.sha256(text.encode()).hexdigest(),
        original_url="https://app.example.test/app.js",
        normalized_url="https://app.example.test/app.js",
        media_type="application/javascript",
        size_bytes=len(text.encode()),
        storage_path="example/run/raw/app.raw",
    )


def test_analysis_redacts_prompt_validates_citations_and_persists_calls(tmp_path) -> None:
    base_config = load_app_config()
    app = AppConfig.model_validate(
        {
            **base_config.model_dump(),
            "redaction": {"pii_patterns": [r"PERSON-[A-Z]+-[0-9]+"]},
        }
    )
    source_text = (
        "fetch('/api/profile?user_id=7');\n"
        "// Authorization: Bearer very-secret-token-value\n"
        "if (owner_id === user_id) return profile;\n"
        "// contact label: PERSON-ALPHA-123"
    )
    seen_prompts: list[str] = []
    seen_system_prompts: list[str] = []
    response_queue = ["not json"]

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "0.9.0-test"})
        payload = json.loads(request.content)
        assert payload["think"] is False
        user_prompt = payload["messages"][-1]["content"]
        assert "For non-candidate outcomes, return an empty claims array" in user_prompt
        assert "confidence_score must be between 0 and 1" in user_prompt
        seen_system_prompts.append(payload["messages"][0]["content"])
        seen_prompts.append(user_prompt)
        if response_queue:
            content = response_queue.pop(0)
        else:
            content = _response_for_prompt(user_prompt)
        return httpx.Response(
            200,
            json={
                "model": payload["model"],
                "message": {"role": "assistant", "content": content},
                "prompt_eval_count": 90,
                "eval_count": 35,
                "total_duration": 500000000,
            },
        )

    program = load_program_config("config/programs/example-program.yaml")
    snapshot = create_run_snapshot(program)
    database = Database(tmp_path / "phase3.sqlite3")
    run_id = database.create_run(snapshot)
    text_hash = _source("unused", snapshot.scope_hash, source_text).content_hash
    artifact_id, _ = database.save_artifact(
        run_id=run_id,
        scope_hash=snapshot.scope_hash,
        request_id=None,
        content_hash=text_hash,
        storage_path="example/run/raw/app.raw",
        media_type="application/javascript",
        size_bytes=len(source_text.encode()),
        source_url="https://app.example.test/app.js",
        normalized_url="https://app.example.test/app.js",
        parent_artifact_id=None,
        discovery_method="test_fixture",
        depth=0,
    )
    source = _source(run_id, snapshot.scope_hash, source_text, artifact_id)
    ollama = OllamaClient(app.ollama, _test_transport=httpx.MockTransport(handler))
    try:
        engine = AnalysisEngine(app, ollama, database=database)
        result = engine.analyze_source(source, source_text.encode())
        assert result.status == "analyzed"
        assert len(result.records) == 1
        record = result.records[0]
        assert record.status == "candidate"
        assert record.output.claims[0].chunk_ids == record.source_chunk_ids
        assert record.output.claims[0].epistemic_state == "inferred"
        assert not hasattr(record.output, "verified")
        assert len(seen_prompts) == 2  # bounded repair after malformed JSON
        assert all("very-secret-token-value" not in prompt for prompt in seen_prompts)
        assert all("PERSON-ALPHA-123" not in prompt for prompt in seen_prompts)
        assert all("Selected skill: idor version 0.2.0" in prompt for prompt in seen_prompts)
        assert all("Skill name/type: Insecure Direct Object Reference" in prompt for prompt in seen_prompts)
        assert all("BEGIN UNTRUSTED SKILL REFERENCE" in prompt for prompt in seen_prompts)
        assert all("Global safety" in prompt and "takes precedence" in prompt for prompt in seen_system_prompts)
        with database.transaction() as connection:
            calls = connection.execute(
                "SELECT status, prompt_text, response_text, prompt_tokens, completion_tokens "
                "FROM llm_calls WHERE run_id = ? ORDER BY created_at, attempt",
                (run_id,),
            ).fetchall()
            results = connection.execute(
                "SELECT status, result_json, skill_id, skill_version, skill_hash "
                "FROM analysis_results WHERE run_id = ?",
                (run_id,),
            ).fetchall()
            findings = connection.execute(
                "SELECT finding_id, status, skill_id, skill_version, skill_hash, record_json "
                "FROM findings WHERE run_id=?",
                (run_id,),
            ).fetchall()
            evidence = connection.execute(
                "SELECT kind, epistemic_state, start_line, end_line, artifact_hash FROM evidence WHERE run_id=?",
                (run_id,),
            ).fetchall()
        assert len(calls) == 2
        assert {row["status"] for row in calls} == {"invalid_output", "validated"}
        assert all("very-secret-token-value" not in row["prompt_text"] for row in calls)
        assert all("PERSON-ALPHA-123" not in row["prompt_text"] for row in calls)
        assert all(row["prompt_tokens"] == 90 and row["completion_tokens"] == 35 for row in calls)
        assert len(results) == 1 and results[0]["status"] == "candidate"
        assert results[0]["skill_id"] == "idor"
        assert results[0]["skill_version"] == "0.2.0"
        assert len(results[0]["skill_hash"]) == 64
        assert len(findings) == 1 and findings[0]["status"] == "candidate"
        assert findings[0]["skill_hash"] == record.skill_hash
        assert record.output.claims[0].claim_id in findings[0]["record_json"]
        assert len(evidence) == 1 and evidence[0]["kind"] == "source_range"
        assert evidence[0]["epistemic_state"] == "observed"
        assert evidence[0]["artifact_hash"] == source.content_hash
    finally:
        ollama.close()
        database.close()


def test_explicit_manual_skill_analyzes_source_without_generic_signal() -> None:
    app = load_app_config()
    body = b"db.query(make_query(request_body))"
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "test"})
        payload = json.loads(request.content)
        seen.append(payload["messages"][-1]["content"])
        return httpx.Response(
            200,
            json={
                "model": payload["model"],
                "message": {"role": "assistant", "content": _response_for_prompt(seen[-1], candidate=False)},
            },
        )

    ollama = OllamaClient(app.ollama, _test_transport=httpx.MockTransport(handler))
    try:
        result = AnalysisEngine(app, ollama).analyze_source(
            _source("test-run", "0" * 64, body.decode()), body, skill_id="sql-injection"
        )
        assert result.status == "analyzed"
        assert len(result.records) == 1
        assert result.records[0].skill_id == "sql-injection"
        assert "Selected skill: sql-injection" in seen[0]
    finally:
        ollama.close()


def test_primary_failure_uses_configured_backup_sequentially() -> None:
    app = load_app_config()
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "0.9.0-test"})
        payload = json.loads(request.content)
        calls.append(payload["model"])
        if payload["model"] == app.models.chat.primary:
            return httpx.Response(404, json={"error": "model not found"})
        prompt = payload["messages"][-1]["content"]
        return httpx.Response(
            200,
            json={
                "model": payload["model"],
                "message": {"role": "assistant", "content": _response_for_prompt(prompt)},
            },
        )

    text = "GET /api/profile?user_id=7 owner_id authorization"
    source = _source("run-x", "c" * 64, text)
    client = OllamaClient(app.ollama, _test_transport=httpx.MockTransport(handler))
    try:
        outcome = AnalysisEngine(app, client).analyze_source(source, text.encode())
        assert outcome.records[0].model_role == "fallback"
        assert calls == [app.models.chat.primary, app.models.chat.fallback]
    finally:
        client.close()


def test_schema_retry_explains_high_confidence_and_outcome_claim_rules() -> None:
    app = load_app_config()
    seen_prompts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "test"})
        payload = json.loads(request.content)
        assert payload["format"]["properties"]["confidence_label"]["enum"] == [
            "low",
            "medium",
        ]
        prompt = payload["messages"][-1]["content"]
        seen_prompts.append(prompt)
        if len(seen_prompts) == 1:
            invalid = json.loads(_response_for_prompt(prompt, candidate=False))
            invalid["confidence_label"] = "high"
            invalid["candidate_detected"] = True
            invalid["outcome"] = "INSUFFICIENT_EVIDENCE"
            content = json.dumps(invalid)
        else:
            assert '"high" is not allowed' in prompt
            assert "Set candidate_detected true only for CANDIDATE" in prompt
            assert "NO_BUG_FOUND and INSUFFICIENT_EVIDENCE require an empty claims array" in prompt
            content = _response_for_prompt(prompt, candidate=False)
        return httpx.Response(
            200,
            json={
                "model": payload["model"],
                "message": {"role": "assistant", "content": content},
            },
        )

    source_text = "GET /api/profile?user_id=7 owner_id authorization"
    client = OllamaClient(app.ollama, _test_transport=httpx.MockTransport(handler))
    try:
        result = AnalysisEngine(app, client).analyze_source(
            _source("run-repair", "a" * 64, source_text),
            source_text.encode(),
            allow_fallback=False,
        )
        assert result.records[0].status == "no_candidate"
        assert len(seen_prompts) == 2
    finally:
        client.close()


def test_deterministic_keywords_never_become_a_verified_finding() -> None:
    app = load_app_config()
    text = "GET /api/profile?user_id=7 owner_id authorization"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "0.9.0-test"})
        payload = json.loads(request.content)
        user_prompt = payload["messages"][-1]["content"]
        return httpx.Response(
            200,
            json={
                "model": payload["model"],
                "message": {"role": "assistant", "content": _response_for_prompt(user_prompt)},
            },
        )

    source = _source("run-y", "d" * 64, text)
    client = OllamaClient(app.ollama, _test_transport=httpx.MockTransport(handler))
    try:
        outcome = AnalysisEngine(app, client).analyze_source(source, text.encode())
        assert outcome.records[0].status == "candidate"
        assert outcome.records[0].output.candidate_detected is True
        assert "verified" not in outcome.records[0].model_dump_json()
    finally:
        client.close()


def test_source_without_indicators_is_skipped_without_an_ollama_request() -> None:
    app = load_app_config()

    def unexpected_request(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"unexpected Ollama request: {request.url}")

    text = "const greeting = 'hello world';\nconsole.log(greeting);"
    source = _source("run-no-indicator", "e" * 64, text)
    client = OllamaClient(app.ollama, _test_transport=httpx.MockTransport(unexpected_request))
    try:
        result = AnalysisEngine(app, client).analyze_source(source, text.encode())
        assert result.status == "skipped"
        assert result.chunks_considered == 1
        assert result.chunks_selected == 0
        assert result.skipped_reason
    finally:
        client.close()


def test_indicators_without_a_matching_skill_do_not_call_ollama() -> None:
    app = load_app_config()

    def unexpected_request(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"unexpected Ollama request: {request.url}")

    text = "GET /api/catalog?category=books"
    source = _source("run-no-skill", "f" * 64, text)
    client = OllamaClient(app.ollama, _test_transport=httpx.MockTransport(unexpected_request))
    try:
        result = AnalysisEngine(app, client).analyze_source(source, text.encode())
        assert result.status == "skipped"
        assert result.chunks_selected == 0
        assert "no configured skillfile" in result.skipped_reason
    finally:
        client.close()


def test_redaction_patterns_reject_invalid_regex() -> None:
    import pytest
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        RedactionConfig(pii_patterns=("[broken",))


def test_rag_context_is_cited_in_reports_but_never_counts_as_finding_evidence(tmp_path) -> None:
    app = load_app_config()
    program = load_program_config("config/programs/example-program.yaml")
    snapshot = create_run_snapshot(program)
    database = Database(tmp_path / "rag-analysis.sqlite3")
    run_id = database.create_run(snapshot)
    text = "GET /api/profile?user_id=7 owner_id authorization"
    artifact_id, _ = database.save_artifact(
        run_id=run_id,
        scope_hash=snapshot.scope_hash,
        request_id=None,
        content_hash=hashlib.sha256(text.encode()).hexdigest(),
        storage_path="example/run/raw/app.raw",
        media_type="application/javascript",
        size_bytes=len(text.encode()),
        source_url="https://app.example.test/app.js",
        normalized_url="https://app.example.test/app.js",
        parent_artifact_id=None,
        discovery_method="test_fixture",
        depth=0,
    )
    source = _source(run_id, snapshot.scope_hash, text, artifact_id)
    citation = KnowledgeCitation(
        chunk_id="a" * 64,
        source_id="synthetic-knowledge-source",
        source_name="licensed-training-video.srt",
        source_path="knowledge/sources/modern_vulnerability_research/source.srt",
        source_hash="b" * 64,
        domain="modern_vulnerability_research",
        attribution="Synthetic licensed publisher",
        license_note="Permitted for local research",
        language="en",
        time_start_ms=2500,
        time_end_ms=5000,
        start_offset=10,
        end_offset=70,
        offset_basis="subtitle_file_characters",
        excerpt="Authorization decisions must be checked for each object.",
        score=0.92,
    )
    seen_prompts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        if request.url.path == "/api/generate":
            return httpx.Response(200, json={"done": True})
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "0.9.0-test"})
        payload = json.loads(request.content)
        prompt = payload["messages"][-1]["content"]
        seen_prompts.append(prompt)
        return httpx.Response(
            200,
            json={
                "model": payload["model"],
                "message": {"role": "assistant", "content": _response_for_prompt(prompt)},
            },
        )

    client = OllamaClient(app.ollama, _test_transport=httpx.MockTransport(handler))
    try:
        result = AnalysisEngine(
            app,
            client,
            database=database,
            knowledge_retriever=lambda _query: (citation,),
        ).analyze_source(source, text.encode())
        record = result.records[0]
        assert record.knowledge_citations == (citation,)
        assert "BEGIN UNTRUSTED KNOWLEDGE REFERENCES" in seen_prompts[0]
        assert citation.chunk_id in seen_prompts[0]
        assert record.output.claims[0].chunk_ids == record.source_chunk_ids
        assert citation.chunk_id not in record.output.claims[0].chunk_ids

        with database.transaction() as connection:
            finding_id = connection.execute("SELECT finding_id FROM findings WHERE run_id=?", (run_id,)).fetchone()[0]
        report = ReportService(database, report_root=tmp_path / "reports").create_draft(
            finding_id, inputs=ReportInputs()
        )
        assert report.document.knowledge_references[0].chunk_id == citation.chunk_id
        markdown = report.markdown_path.read_text(encoding="utf-8")
        assert "Supplemental knowledge references (not evidence)" in markdown
        assert "time: 2500-5000 ms" in markdown
        assert "subtitle\\_file\\_characters 10-70" in markdown
        assert "Permitted for local research" in markdown
    finally:
        client.close()
        database.close()


def test_analysis_rejects_knowledge_chunk_as_a_finding_citation() -> None:
    app = load_app_config()
    text = "GET /api/profile?user_id=7 owner_id authorization"
    source = _source("run-rag-negative", "c" * 64, text)
    knowledge_chunk_id = "f" * 64
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/ps":
            return httpx.Response(200, json={"models": []})
        if request.url.path == "/api/generate":
            return httpx.Response(200, json={"done": True})
        if request.url.path == "/api/version":
            return httpx.Response(200, json={"version": "0.9.0-test"})
        payload = json.loads(request.content)
        prompt = payload["messages"][-1]["content"]
        calls.append(prompt)
        invalid = json.loads(_response_for_prompt(prompt))
        invalid["claims"][0]["chunk_ids"] = [knowledge_chunk_id]
        return httpx.Response(
            200,
            json={
                "model": payload["model"],
                "message": {"role": "assistant", "content": json.dumps(invalid)},
            },
        )

    citation = KnowledgeCitation(
        chunk_id=knowledge_chunk_id,
        source_id="synthetic-source",
        source_name="reference.md",
        source_path="knowledge/sources/reference.md",
        source_hash="b" * 64,
        domain="web_application_security",
        attribution="Synthetic source",
        license_note="Test-only",
        start_offset=0,
        end_offset=40,
        offset_basis="source_text_characters",
        excerpt="Object authorization must be checked.",
        score=0.9,
    )
    client = OllamaClient(app.ollama, _test_transport=httpx.MockTransport(handler))
    try:
        engine = AnalysisEngine(
            app,
            client,
            knowledge_retriever=lambda _query: (citation,),
        )
        with pytest.raises(AnalysisFailed, match="no configured model returned"):
            engine.analyze_source(source, text.encode(), allow_fallback=False)
        assert calls
        assert all(knowledge_chunk_id in prompt for prompt in calls)
        assert all("Knowledge-reference chunk IDs cannot support a claim" in prompt for prompt in calls)
    finally:
        client.close()
