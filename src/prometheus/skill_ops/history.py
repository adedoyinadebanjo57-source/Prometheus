# SPDX-License-Identifier: AGPL-3.0-only
"""Local advisory review history over the existing engagement inventory."""

from __future__ import annotations

import json

from prometheus.database import Database
from prometheus.engagement_ops.state import EngagementStore, digest, now, safe_text
from prometheus.scope import RunScopeSnapshot
from prometheus.skill_ops.intelligence import SkillRecommendation
from prometheus.skill_ops.review import validate_model_review


def _records(database: Database, snapshot: RunScopeSnapshot, run_id: str) -> list[dict]:
    """Read only the selected assessment; reject oversized or malformed history."""
    EngagementStore(database, snapshot)._run(run_id)
    with database.transaction() as connection:
        rows = connection.execute(
            "SELECT record_json FROM engagement_inventory WHERE run_id=? AND scope_hash=? "
            "AND kind='observation' ORDER BY created_at,item_id LIMIT ?",
            (run_id, snapshot.scope_hash, EngagementStore.MAX_ROWS + 1),
        ).fetchall()
    if len(rows) > EngagementStore.MAX_ROWS:
        raise ValueError("Skill review history exceeds the bounded inventory")
    records = []
    for row in rows:
        record = json.loads(row[0])
        if not isinstance(record, dict):
            raise ValueError("Unsupported advisory history record")
        if str(record.get("source", "")).startswith("skill-review:"):
            records.append(record)
    return records


def save_model_review(
    database: Database,
    snapshot: RunScopeSnapshot,
    run_id: str,
    recommendations: tuple[SkillRecommendation, ...],
    result: dict,
) -> None:
    """Save a validated explanation; it remains inferred and grants no execution."""
    database.require_active_assessment(run_id, snapshot)
    if result.get("status") != "reviewed" or result.get("execution_authorized") is not False:
        raise ValueError("Only a completed advisory explanation can be saved")
    stored = {
        r["recommendation"]["recommendation_id"]
        for r in _records(database, snapshot, run_id)
        if r.get("review_record_type") == "advisory_skill_recommendation"
    }
    if not {r.recommendation_id for r in recommendations} <= stored:
        raise ValueError("Model review requires saved same-assessment recommendations")
    references = tuple(result.get("knowledge_citations", ()))
    parsed = validate_model_review(json.dumps(result["model_review"]), recommendations, knowledge_citations=references)
    identity = digest(
        (
            "advisory-model-review-v1",
            result["model"],
            parsed.model_dump(mode="json"),
            [(r.recommendation_id, r.skill_hash) for r in recommendations],
            [(r["chunk_id"], r["source_hash"]) for r in references],
        )
    )
    item_id = digest((run_id, snapshot.scope_hash, "observation", identity))
    # Persist citation lineage, not retrieved passages, private paths or prompts.
    citations = [
        {
            k: ref.get(k)
            for k in (
                "chunk_id",
                "source_id",
                "source_hash",
                "source_name",
                "attribution",
                "license_note",
                "page_number",
                "start_offset",
                "end_offset",
                "offset_basis",
                "time_start_ms",
                "time_end_ms",
                "translation_status",
            )
        }
        for ref in references
    ]
    payload = {
        "id": item_id,
        "source": "skill-review:model:" + identity,
        "review_record_type": "advisory_model_review",
        "epistemic_state": "inferred",
        "model": safe_text(result["model"], 160),
        "model_review": parsed.model_dump(mode="json"),
        "knowledge_citations": citations,
        "evidence_ids": parsed.evidence_ids,
        "elapsed_ms": result["elapsed_ms"],
        "retrieval_ms": result.get("retrieval_ms", 0),
        "context_bytes": result["context_bytes"],
        "execution_authorized": False,
    }
    encoded = json.dumps(payload, sort_keys=True)
    if len(encoded.encode()) > 16000:
        raise ValueError("Model review history exceeds the record limit")
    with database.transaction() as connection:
        active = connection.execute(
            "SELECT status FROM runs WHERE run_id=? AND scope_hash=?", (run_id, snapshot.scope_hash)
        ).fetchone()
        if active is None or active[0] != "active":
            raise ValueError("Model review persistence requires an active assessment")
        evidence_ids = {ref for r in recommendations for ref in r.evidence_ids}
        for ref in evidence_ids:
            if (
                connection.execute(
                    "SELECT 1 FROM evidence WHERE evidence_id=? AND run_id=? AND scope_hash=?",
                    (ref, run_id, snapshot.scope_hash),
                ).fetchone()
                is None
            ):
                raise ValueError("Model review references foreign or missing evidence")
        count = connection.execute(
            "SELECT COUNT(*) FROM engagement_inventory WHERE run_id=? AND scope_hash=?", (run_id, snapshot.scope_hash)
        ).fetchone()[0]
        exists = connection.execute("SELECT 1 FROM engagement_inventory WHERE item_id=?", (item_id,)).fetchone()
        if count >= EngagementStore.MAX_ROWS and not exists:
            raise ValueError("Model review persistence exceeds inventory limit")
        connection.execute(
            "INSERT OR IGNORE INTO engagement_inventory VALUES (?,?,?,?,?,?)",
            (item_id, run_id, snapshot.scope_hash, "observation", encoded, now()),
        )


def review_history(database: Database, snapshot: RunScopeSnapshot, run_id: str) -> dict:
    """Report advisory revisions beside actual tests and operator-verified findings.

    Historical questions are never counted as tests. No target interaction,
    model call, refresh or finding transition is performed by this function.
    """
    view = EngagementStore(database, snapshot).read(run_id)
    records = _records(database, snapshot, run_id)
    latest: dict[str, dict] = {}
    revisions: dict[str, int] = {}
    model_reviews = []
    recommendations = []
    with database.transaction() as connection:
        rows = connection.execute(
            "SELECT evidence_id FROM evidence WHERE run_id=? AND scope_hash=? LIMIT ?",
            (run_id, snapshot.scope_hash, EngagementStore.MAX_ROWS + 1),
        ).fetchall()
        if len(rows) > EngagementStore.MAX_ROWS:
            raise ValueError("Skill review history exceeds the evidence bound")
        evidence = {row[0] for row in rows}
    for record in records:
        if record.get("review_record_type") == "advisory_skill_recommendation":
            recommendation = SkillRecommendation.model_validate(record["recommendation"])
            if not set(recommendation.evidence_ids) <= evidence:
                raise ValueError("Historical review references foreign or missing evidence")
            recommendations.append(recommendation)
            question = record["review_question_id"]
            revisions[question] = revisions.get(question, 0) + 1
            latest[question] = recommendation.model_dump(mode="json")
        elif record.get("review_record_type") == "advisory_model_review":
            model_reviews.append(record)
    for record in model_reviews:
        if record.get("execution_authorized") is not False or record.get("epistemic_state") != "inferred":
            raise ValueError("Historical explanation has invalid advisory status")
        validate_model_review(
            json.dumps(record["model_review"]),
            tuple(recommendations),
            knowledge_citations=tuple(record.get("knowledge_citations", ())),
        )
    return {
        "run_id": run_id,
        "scope_hash": snapshot.scope_hash,
        "assessment_status": view.status,
        "execution_authorized": False,
        "question_count": len(latest),
        "questions": [
            {**value, "review_question_id": key, "revision_count": revisions[key]}
            for key, value in sorted(latest.items())
        ],
        "model_reviews": model_reviews[-20:],
        "omitted_model_reviews": max(0, len(model_reviews) - 20),
        "completed_tests": [
            {
                "step_id": row["step_id"],
                "action_id": row["action_id"],
                "status": "completed",
                "interpretation": "Execution completed; consult recorded outcome, not an inferred negative result.",
            }
            for row in view.actions
            if row["status"] == "completed"
        ],
        "verified_findings": [
            {"finding_id": f.finding_id, "status": f.status, "title": safe_text(f.title, 200)}
            for f in view.findings
            if f.status == "verified"
        ],
        "limitations": [
            "Review questions and model explanations are not vulnerability tests or verified findings.",
            "Knowledge citations are reference material, distinct from target evidence.",
        ],
    }
