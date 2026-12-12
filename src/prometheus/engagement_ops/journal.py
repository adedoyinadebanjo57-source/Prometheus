# SPDX-License-Identifier: AGPL-3.0-only
"""Durable proposal checkpoints and conservative recovery, not an execution ledger."""

import json
import re
import sqlite3
import uuid

from prometheus.engagement_ops.state import digest, now, safe_text


class PlanningJournal:
    def __init__(self, database, snapshot, *, pii_patterns=()):
        self.database, self.snapshot = database, snapshot
        self.pii_patterns = pii_patterns

    def _proposal_json(self, proposal):
        data = proposal.model_dump(mode="json")

        def redact(value):
            if isinstance(value, dict):
                return {
                    key: "[REDACTED]"
                    if re.search(r"(?i)password|credential|cookie|authorization|secret|token", key)
                    else redact(item)
                    for key, item in value.items()
                }
            if isinstance(value, list):
                return [redact(item) for item in value]
            if isinstance(value, str):
                return safe_text(value, 6000, self.pii_patterns)
            return value

        return json.dumps(redact(data), sort_keys=True)

    def begin(self, run_id, state_hash, model, context, *, output_schema=None, system_prompt=None):
        self.database.require_active_assessment(run_id, self.snapshot)
        cycle_id = str(uuid.uuid4())
        encoded = json.dumps(context, sort_keys=True)
        if len(encoded.encode()) > 65_536:
            raise ValueError("planning context exceeds the bounded input limit")
        try:
            from prometheus.engagement_ops.planner import SYSTEM_PROMPT, PlannerProposal

            prompt_hash = digest(
                (
                    system_prompt if system_prompt is not None else SYSTEM_PROMPT,
                    context,
                    output_schema if output_schema is not None else PlannerProposal.model_json_schema(),
                )
            )
            with self.database.transaction() as connection:
                connection.execute(
                    """INSERT INTO ai_planning_cycles(cycle_id,run_id,scope_hash,policy_hash,state_hash,
                       model_name,prompt_hash,input_json,status,reason,created_at,updated_at)
                       VALUES(?,?,?,?,?,?,?,?,'planned','Awaiting local model proposal',?,?)""",
                    (
                        cycle_id,
                        run_id,
                        self.snapshot.scope_hash,
                        self.snapshot.policy_hash,
                        state_hash,
                        model,
                        prompt_hash,
                        encoded,
                        now(),
                        now(),
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise ValueError("An unresolved planning cycle exists; pause and review it before recovery") from exc
        return cycle_id

    def claim(self, cycle_id, run_id, proposal, choice):
        self.database.require_active_assessment(run_id, self.snapshot)
        try:
            with self.database.transaction() as connection:
                if (
                    choice.hypothesis
                    and connection.execute(
                        "SELECT 1 FROM findings WHERE finding_id=? AND run_id=? AND scope_hash=?",
                        (choice.hypothesis, run_id, self.snapshot.scope_hash),
                    ).fetchone()
                    is None
                ):
                    raise ValueError("proposed hypothesis belongs to another engagement")
                changed = connection.execute(
                    """UPDATE ai_planning_cycles SET proposal_json=?, action_fingerprint=?, finding_id=?,
                       status='executing', updated_at=? WHERE cycle_id=? AND run_id=? AND scope_hash=?
                       AND status='planned'""",
                    (
                        self._proposal_json(proposal),
                        choice.fingerprint(self.snapshot),
                        choice.hypothesis,
                        now(),
                        cycle_id,
                        run_id,
                        self.snapshot.scope_hash,
                    ),
                ).rowcount
                if changed != 1:
                    raise ValueError("planning proposal is not available for execution")
        except sqlite3.IntegrityError as exc:
            raise ValueError("Identical action is already recorded; automatic replay refused") from exc

    def record_response(self, cycle_id, run_id, response):
        metadata = {
            "response_hash": digest(response.content),
            "ollama_version": safe_text(getattr(response, "ollama_version", "not_recorded"), 100),
            "elapsed_ms": getattr(response, "elapsed_ms", None),
            "prompt_tokens": getattr(response, "prompt_tokens", None),
            "completion_tokens": getattr(response, "completion_tokens", None),
            "total_duration_ms": getattr(response, "total_duration_ms", None),
        }
        raw = getattr(response, "raw_metadata", {})
        for key in ("load_duration", "prompt_eval_duration", "eval_duration"):
            value = raw.get(key)
            if type(value) is int and value >= 0:
                metadata[key + "_ms"] = value // 1_000_000
        with self.database.transaction() as connection:
            row = connection.execute(
                "SELECT response_metadata_json FROM ai_planning_cycles "
                "WHERE cycle_id=? AND run_id=? AND scope_hash=? AND status='planned'",
                (cycle_id, run_id, self.snapshot.scope_hash),
            ).fetchone()
            if row is None:
                raise ValueError("planning response has no available cycle")
            metadata = {**json.loads(row[0]), **metadata}
            connection.execute(
                "UPDATE ai_planning_cycles SET response_metadata_json=? "
                "WHERE cycle_id=? AND run_id=? AND scope_hash=? AND status='planned'",
                (json.dumps(metadata), cycle_id, run_id, self.snapshot.scope_hash),
            )

    def event(
        self,
        cycle_id,
        run_id,
        stage,
        status,
        *,
        capability=None,
        duration_ms=None,
        error_category=None,
        evidence_ids=(),
    ):
        """Bounded local diagnostics; never retain prompts, arguments or responses."""
        if stage not in {"observe", "analyse", "propose", "validate", "execute", "record", "replan"}:
            raise ValueError("unsupported planning diagnostic stage")
        event = dict(
            run_id=run_id,
            cycle_id=cycle_id,
            stage=stage,
            status=status,
            capability=capability,
            duration_ms=duration_ms,
            error_category=error_category,
            evidence_ids=list(evidence_ids)[:30],
            at=now(),
        )
        with self.database.transaction() as connection:
            row = connection.execute(
                "SELECT response_metadata_json FROM ai_planning_cycles WHERE cycle_id=? AND run_id=? AND scope_hash=?",
                (cycle_id, run_id, self.snapshot.scope_hash),
            ).fetchone()
            if row is None:
                raise ValueError("planning diagnostic belongs to an unavailable cycle")
            metadata = json.loads(row[0])
            metadata["events"] = (metadata.get("events", []) + [event])[-32:]
            connection.execute(
                "UPDATE ai_planning_cycles SET response_metadata_json=? WHERE cycle_id=? AND run_id=? AND scope_hash=?",
                (json.dumps(metadata), cycle_id, run_id, self.snapshot.scope_hash),
            )
        return event

    def finish(
        self, cycle_id, run_id, status, reason, *, proposal=None, step_id=None, mcp_execution_id=None, evidence_ids=()
    ):
        if status not in {"completed", "blocked", "failed", "needs_review"}:
            raise ValueError("invalid planning cycle result")
        with self.database.transaction() as connection:
            for evidence_id in evidence_ids:
                if (
                    connection.execute(
                        "SELECT 1 FROM evidence WHERE evidence_id=? AND run_id=? AND scope_hash=?",
                        (evidence_id, run_id, self.snapshot.scope_hash),
                    ).fetchone()
                    is None
                ):
                    raise ValueError("planning result evidence belongs to another engagement")
            for table, key, value in (
                ("planner_steps", "step_id", step_id),
                ("mcp_tool_executions", "execution_id", mcp_execution_id),
            ):
                if (
                    value
                    and connection.execute(
                        f"SELECT 1 FROM {table} WHERE {key}=? AND run_id=? AND scope_hash=?",
                        (value, run_id, self.snapshot.scope_hash),
                    ).fetchone()
                    is None
                ):
                    raise ValueError("planning result belongs to another engagement")
            changed = connection.execute(
                """UPDATE ai_planning_cycles SET status=?,reason=?,proposal_json=COALESCE(?,proposal_json),
                   step_id=?,mcp_execution_id=?,evidence_ids_json=?,updated_at=?
                   WHERE cycle_id=? AND run_id=? AND scope_hash=? AND status IN ('planned','executing')""",
                (
                    status,
                    safe_text(reason, 2000, self.pii_patterns),
                    self._proposal_json(proposal) if proposal else None,
                    step_id,
                    mcp_execution_id,
                    json.dumps(evidence_ids),
                    now(),
                    cycle_id,
                    run_id,
                    self.snapshot.scope_hash,
                ),
            ).rowcount
            if changed != 1:
                raise ValueError("planning cycle is already terminal or unavailable")

    def recover(self, run_id: str) -> int:
        """Explicit operator acknowledgement while paused; never dispatch/replay."""
        with self.database.transaction() as connection:
            row = connection.execute("SELECT status,scope_hash FROM runs WHERE run_id=?", (run_id,)).fetchone()
            if row is None or row["status"] != "paused" or row["scope_hash"] != self.snapshot.scope_hash:
                raise ValueError("planning recovery requires the matching paused assessment")
            return connection.execute(
                """UPDATE ai_planning_cycles SET status='needs_review',reason=?,updated_at=?
                   WHERE run_id=? AND scope_hash=? AND status IN ('planned','executing')""",
                (
                    "Operator acknowledged interruption; execution outcome must be reviewed; no replay granted",
                    now(),
                    run_id,
                    self.snapshot.scope_hash,
                ),
            ).rowcount
