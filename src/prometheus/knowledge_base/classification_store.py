# SPDX-License-Identifier: AGPL-3.0-only
"""Cached advisory labels and explicit operator corrections for knowledge sections."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import UTC, datetime

from prometheus.database import Database
from prometheus.knowledge_base.classifier import KnowledgeClassificationProposal
from prometheus.knowledge_base.models import DOMAIN_LABELS, DOMAIN_SUBTOPICS
from prometheus.redaction import redact_sensitive_text

TAXONOMY_VERSION = hashlib.sha256(
    json.dumps(
        {
            "labels": DOMAIN_LABELS,
            "subtopics": DOMAIN_SUBTOPICS,
        },
        sort_keys=True,
        ensure_ascii=False,
    ).encode("utf-8")
).hexdigest()


def classification_section_hash(heading: str | None, text: str) -> str:
    return hashlib.sha256(f"{heading or ''}\0{text}".encode()).hexdigest()


def get_cached_proposal(
    database: Database,
    source_hash: str,
    section_hash: str,
    model: str,
) -> tuple[str, KnowledgeClassificationProposal] | None:
    with database.transaction() as connection:
        row = connection.execute(
            """SELECT proposal_id, proposal_json FROM knowledge_classification_proposals
               WHERE source_hash=? AND section_hash=? AND model=? AND taxonomy_version=?""",
            (source_hash, section_hash, model, TAXONOMY_VERSION),
        ).fetchone()
    return (
        (row["proposal_id"], KnowledgeClassificationProposal.model_validate_json(row["proposal_json"])) if row else None
    )


def save_proposal(
    database: Database,
    source_hash: str,
    section_hash: str,
    model: str,
    proposal: KnowledgeClassificationProposal,
) -> str:
    if not all(re.fullmatch(r"[0-9a-f]{64}", value) for value in (source_hash, section_hash)):
        raise ValueError("classification source and section hashes must be SHA-256 digests")
    if not model.strip():
        raise ValueError("classification model is required")
    proposal_id = str(uuid.uuid4())
    with database.transaction() as connection:
        connection.execute(
            """INSERT OR IGNORE INTO knowledge_classification_proposals (
               proposal_id, source_hash, section_hash, model, taxonomy_version,
               proposal_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                proposal_id,
                source_hash,
                section_hash,
                model,
                TAXONOMY_VERSION,
                proposal.model_dump_json(),
                datetime.now(UTC).isoformat(),
            ),
        )
        row = connection.execute(
            """SELECT proposal_id FROM knowledge_classification_proposals
               WHERE source_hash=? AND section_hash=? AND model=? AND taxonomy_version=?""",
            (source_hash, section_hash, model, TAXONOMY_VERSION),
        ).fetchone()
    return row["proposal_id"]


def get_reviewed_label(
    database: Database,
    source_hash: str,
    section_hash: str,
) -> KnowledgeClassificationProposal | None:
    with database.transaction() as connection:
        row = connection.execute(
            """SELECT reviewed_json FROM knowledge_classification_proposals
               WHERE source_hash=? AND section_hash=? AND taxonomy_version=?
                 AND reviewed_json IS NOT NULL
               ORDER BY reviewed_at DESC, proposal_id DESC LIMIT 1""",
            (source_hash, section_hash, TAXONOMY_VERSION),
        ).fetchone()
    return KnowledgeClassificationProposal.model_validate_json(row[0]) if row else None


def review_proposal(
    database: Database,
    proposal_id: str,
    label: KnowledgeClassificationProposal,
    *,
    operator: str,
    rationale: str,
) -> None:
    safe_operator = redact_sensitive_text(operator.strip())[:100]
    safe_rationale = redact_sensitive_text(rationale.strip())[:500]
    if not safe_operator or not safe_rationale:
        raise ValueError("operator and review rationale are required")
    with database.transaction() as connection:
        row = connection.execute(
            "SELECT reviewed_json, taxonomy_version FROM knowledge_classification_proposals WHERE proposal_id=?",
            (proposal_id,),
        ).fetchone()
        if row is None or row["taxonomy_version"] != TAXONOMY_VERSION:
            raise ValueError("classification proposal is missing or uses an old taxonomy")
        if row["reviewed_json"] is not None:
            raise ValueError("classification proposal was already reviewed")
        connection.execute(
            """UPDATE knowledge_classification_proposals SET reviewed_json=?,
               reviewed_by=?, review_rationale=?, reviewed_at=? WHERE proposal_id=?""",
            (label.model_dump_json(), safe_operator, safe_rationale, datetime.now(UTC).isoformat(), proposal_id),
        )
        connection.execute("UPDATE knowledge_indices SET status='historical' WHERE status='active'")
        connection.execute("DELETE FROM knowledge_state WHERE state_key='active_index_id'")
