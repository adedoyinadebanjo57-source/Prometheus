# SPDX-License-Identifier: AGPL-3.0-only
"""Operator-only use of the existing planner context and cycle journal."""

from __future__ import annotations

import json
import re
import time

from prometheus.engagement_ops.journal import PlanningJournal
from prometheus.engagement_ops.planner import (
    OPERATOR_SYSTEM_PROMPT,
    operator_planning_response_schema,
    planning_context,
    validate_operator_response,
)
from prometheus.engagement_ops.state import EngagementStore, digest, safe_text


def _ledger_revision(database, snapshot, run_id):
    with database.transaction() as connection:
        rows = connection.execute(
            "SELECT action_id,status,action_hash,updated_at FROM workflow_actions "
            "WHERE run_id=? AND scope_hash=? ORDER BY action_id LIMIT 2001",
            (run_id, snapshot.scope_hash),
        ).fetchall()
        count = connection.execute(
            "SELECT COUNT(*) FROM requests WHERE run_id=? AND scope_hash=?", (run_id, snapshot.scope_hash)
        ).fetchone()[0]
    if len(rows) > 2000:
        raise ValueError("Operator action history exceeds its bound")
    return digest(([tuple(r) for r in rows], count))


def review_with_model(database, snapshot, projection, client, config, *, data_root="recon_data") -> dict:
    """Journal a review/stop decision. This function has no execution interface."""
    view = EngagementStore(database, snapshot).read(projection.run_id)
    from prometheus.intelligence.target import TargetIntelligenceBuilder

    dossier = TargetIntelligenceBuilder(
        database, data_root=data_root, pii_patterns=config.redaction.pii_patterns
    ).build(view.run_id)
    # The existing 64 KB structural ceiling is too large for the configured
    # small model when identifiers tokenize densely. Defer whole hypotheses,
    # never their supporting references, and leave the authoritative projection
    # intact. This changes only the non-executing review window.
    window = projection
    budget = min(24000, max(4000, config.analysis.context_size * 2 - 4000))
    while True:
        target_context = dossier.to_review_context(
            max_chars=3500,
            target_urls=tuple(h.target for h in window.hypotheses),
            pii_patterns=config.redaction.pii_patterns,
        )
        context = planning_context(
            view,
            [],
            [],
            operator_review=window,
            pii_patterns=config.redaction.pii_patterns,
            target_dossier=target_context,
        )
        context["review_window"] = {
            "total_hypotheses": len(projection.hypotheses),
            "included_hypotheses": len(window.hypotheses),
            "deferred_hypotheses": len(projection.hypotheses) - len(window.hypotheses),
            "input_byte_budget": budget,
        }
        if len(json.dumps(context).encode()) <= budget:
            break
        if len(window.hypotheses) <= 1:
            raise ValueError(
                "One evidence-linked hypothesis exceeds the configured model review budget; select a narrower recorded investigation"
            )
        window = window.model_copy(update={"hypotheses": window.hypotheses[:-1]})
    schema = operator_planning_response_schema(window)
    journal = PlanningJournal(database, snapshot, pii_patterns=config.redaction.pii_patterns)
    revision = _ledger_revision(database, snapshot, view.run_id)
    model = config.models.chat.primary
    cycle = journal.begin(
        view.run_id, view.state_hash, model, context, output_schema=schema, system_prompt=OPERATOR_SYSTEM_PROMPT
    )
    started = time.perf_counter()
    try:
        journal.event(cycle, view.run_id, "observe", "completed")
        with client.model_session(keep_alive_seconds=config.model_loading.session_keep_alive_seconds):
            response = client.chat(
                model,
                [
                    {"role": "system", "content": OPERATOR_SYSTEM_PROMPT},
                    {"role": "user", "content": json.dumps(context, sort_keys=True)},
                ],
                output_schema=schema,
                tools=(),
                think=False,
                options={
                    "temperature": config.analysis.temperature,
                    "num_ctx": config.analysis.context_size,
                    "num_predict": min(600, config.analysis.maximum_output_tokens),
                },
            )
        journal.record_response(cycle, view.run_id, response)
        if response.tool_calls:
            raise ValueError("Operator recommendations cannot contain tool calls")
        proposal = validate_operator_response(response.content, window)
        allowed_refs = {ref for row in context["target_intelligence"]["observations"] for ref in row["evidence"]}
        allowed_refs.update(ref for row in context["target_intelligence"]["relationships"] for ref in row["evidence"])
        allowed_refs.update("evidence:" + ref for h in window.hypotheses for ref in h.evidence_ids)
        cited = set(
            re.findall(
                r"\b(?:artifact|request|evidence|caido|endpoint|browser|caido-import):[A-Za-z0-9_.:-]+",
                " ".join((proposal.expected_information_gain, proposal.review_reason, proposal.uncertainty)),
            )
        )
        if any(ref.rstrip(".") not in allowed_refs for ref in cited):
            raise ValueError("Operator review cites a source reference absent from its bounded context")
        proposal = proposal.model_copy(
            update={
                key: safe_text(getattr(proposal, key), 600, config.redaction.pii_patterns)
                for key in ("expected_information_gain", "review_reason", "uncertainty")
            }
        )
        # Reject stale state rather than persisting a recommendation from a
        # concurrent execution, pause, evidence edit or interrupted operation.
        current = EngagementStore(database, snapshot).read(view.run_id)
        if (
            current.status != "active"
            or current.state_hash != view.state_hash
            or _ledger_revision(database, snapshot, view.run_id) != revision
        ):
            raise ValueError("Engagement changed during operator review; refresh context")
        journal.event(
            cycle, view.run_id, "propose", "completed", duration_ms=round((time.perf_counter() - started) * 1000)
        )
        journal.finish(
            cycle,
            view.run_id,
            "needs_review" if proposal.decision == "review" else "completed",
            "Non-executable operator recommendation.",
            proposal=proposal,
        )
        return {
            "status": "reviewed",
            "cycle_id": cycle,
            "model": model,
            "proposal": proposal.model_dump(mode="json"),
            "response_hash": digest(response.content),
            "elapsed_ms": response.elapsed_ms,
            "prompt_tokens": response.prompt_tokens,
            "completion_tokens": response.completion_tokens,
            "context_bytes": len(json.dumps(context).encode()),
            "review_window": context["review_window"],
            "lifecycle_metrics": client.lifecycle_metrics,
            "execution_authorized": False,
        }
    except Exception as exc:
        from prometheus.ollama import OllamaRequestError

        category = type(exc).__name__
        if isinstance(exc, OllamaRequestError) and exc.status_code is not None:
            category = f"OllamaHTTP{exc.status_code}"
        journal.event(
            cycle,
            view.run_id,
            "propose",
            "failed",
            error_category=category,
            duration_ms=round((time.perf_counter() - started) * 1000),
        )
        journal.finish(cycle, view.run_id, "failed", "Operator planning failed; no execution authorized.")
        raise
