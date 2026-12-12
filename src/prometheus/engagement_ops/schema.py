# SPDX-License-Identifier: AGPL-3.0-only
"""Additive v28 projection and model-planning journal; existing ledgers stay canonical."""

ENGAGEMENT_SCHEMA = """
CREATE TABLE IF NOT EXISTS engagement_inventory (
    item_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('asset','endpoint','observation','gap')),
    record_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY(run_id, scope_hash) REFERENCES runs(run_id, scope_hash) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_engagement_inventory_run
    ON engagement_inventory(run_id, scope_hash, kind);

CREATE TABLE IF NOT EXISTS ai_planning_cycles (
    cycle_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    policy_hash TEXT NOT NULL,
    state_hash TEXT NOT NULL,
    model_name TEXT NOT NULL,
    prompt_hash TEXT NOT NULL,
    input_json TEXT NOT NULL,
    proposal_json TEXT,
    response_metadata_json TEXT NOT NULL DEFAULT '{}',
    action_fingerprint TEXT,
    status TEXT NOT NULL CHECK(status IN
        ('planned','executing','completed','blocked','needs_review','failed')),
    reason TEXT NOT NULL,
    finding_id TEXT REFERENCES findings(finding_id) ON DELETE RESTRICT,
    step_id TEXT REFERENCES planner_steps(step_id) ON DELETE RESTRICT,
    mcp_execution_id TEXT REFERENCES mcp_tool_executions(execution_id) ON DELETE RESTRICT,
    evidence_ids_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(run_id, scope_hash, action_fingerprint),
    FOREIGN KEY(run_id, scope_hash) REFERENCES runs(run_id, scope_hash) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_ai_cycles_run ON ai_planning_cycles(run_id, created_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_ai_cycle_inflight ON ai_planning_cycles(run_id)
    WHERE status IN ('planned','executing');
"""
