# SPDX-License-Identifier: AGPL-3.0-only
"""SQLite schema DDL and idempotent migration logic for Prometheus."""

from __future__ import annotations

import hashlib
import sqlite3

from prometheus.engagement_ops.schema import ENGAGEMENT_SCHEMA

SCHEMA_VERSION = 28

SCHEMA = (
    """
CREATE TABLE IF NOT EXISTS programs (
    program_id TEXT PRIMARY KEY,
    scope_hash TEXT NOT NULL CHECK(length(scope_hash) = 64 AND scope_hash NOT GLOB '*[^0-9a-f]*'),
    profile_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL REFERENCES programs(program_id) ON DELETE RESTRICT,
    scope_hash TEXT NOT NULL CHECK(length(scope_hash) = 64 AND scope_hash NOT GLOB '*[^0-9a-f]*'),
    snapshot_json TEXT NOT NULL,
    mcp_config_hash TEXT CHECK(mcp_config_hash IS NULL OR (length(mcp_config_hash) = 64 AND mcp_config_hash NOT GLOB '*[^0-9a-f]*')),
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL,
    stop_reason TEXT,
    UNIQUE(run_id, scope_hash)
);
CREATE INDEX IF NOT EXISTS idx_runs_program_started ON runs(program_id, started_at);

CREATE TABLE IF NOT EXISTS policy_decisions (
    decision_id TEXT PRIMARY KEY,
    execution_id TEXT NOT NULL UNIQUE,
    run_id TEXT NOT NULL,
    scope_hash TEXT NOT NULL CHECK(length(scope_hash) = 64 AND scope_hash NOT GLOB '*[^0-9a-f]*'),
    policy_hash TEXT NOT NULL CHECK(length(policy_hash) = 64 AND policy_hash NOT GLOB '*[^0-9a-f]*'),
    tool_name TEXT NOT NULL,
    tool_version TEXT,
    tool_schema_hash TEXT CHECK(tool_schema_hash IS NULL OR (length(tool_schema_hash) = 64 AND tool_schema_hash NOT GLOB '*[^0-9a-f]*')),
    normalized_target TEXT,
    method TEXT,
    activity_class TEXT NOT NULL CHECK(activity_class IN ('passive_collection','low_impact_validation','active_validation')),
    allowed INTEGER NOT NULL CHECK(allowed IN (0, 1)),
    request_budget_cost INTEGER NOT NULL CHECK(request_budget_cost >= 0),
    proposal_hash TEXT NOT NULL CHECK(length(proposal_hash) = 64 AND proposal_hash NOT GLOB '*[^0-9a-f]*'),
    rationale TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY(run_id, scope_hash) REFERENCES runs(run_id, scope_hash) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_policy_decisions_run ON policy_decisions(run_id, created_at);

CREATE TABLE IF NOT EXISTS mcp_tool_executions (
    execution_id TEXT PRIMARY KEY,
    decision_id TEXT NOT NULL UNIQUE REFERENCES policy_decisions(decision_id) ON DELETE RESTRICT,
    run_id TEXT NOT NULL,
    scope_hash TEXT NOT NULL CHECK(length(scope_hash) = 64 AND scope_hash NOT GLOB '*[^0-9a-f]*'),
    server_name TEXT NOT NULL,
    server_version TEXT,
    tool_name TEXT NOT NULL,
    tool_schema_hash TEXT NOT NULL CHECK(length(tool_schema_hash) = 64 AND tool_schema_hash NOT GLOB '*[^0-9a-f]*'),
    input_hash TEXT NOT NULL CHECK(length(input_hash) = 64 AND input_hash NOT GLOB '*[^0-9a-f]*'),
    input_preview_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL CHECK(status IN ('running','completed','failed','timed_out')),
    output_hash TEXT CHECK(output_hash IS NULL OR (length(output_hash) = 64 AND output_hash NOT GLOB '*[^0-9a-f]*')),
    artifact_id TEXT REFERENCES artifacts(artifact_id) ON DELETE RESTRICT,
    evidence_id TEXT REFERENCES evidence(evidence_id) ON DELETE RESTRICT,
    error_summary TEXT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    FOREIGN KEY(run_id, scope_hash) REFERENCES runs(run_id, scope_hash) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_mcp_executions_run ON mcp_tool_executions(run_id, started_at);

CREATE TABLE IF NOT EXISTS mcp_tool_discoveries (
    discovery_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    scope_hash TEXT NOT NULL CHECK(length(scope_hash) = 64 AND scope_hash NOT GLOB '*[^0-9a-f]*'),
    config_hash TEXT NOT NULL CHECK(length(config_hash) = 64 AND config_hash NOT GLOB '*[^0-9a-f]*'),
    server_name TEXT NOT NULL,
    server_version TEXT NOT NULL,
    source_url TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    tool_schema_hash TEXT NOT NULL CHECK(length(tool_schema_hash) = 64 AND tool_schema_hash NOT GLOB '*[^0-9a-f]*'),
    input_schema_json TEXT NOT NULL,
    output_schema_json TEXT,
    annotations_json TEXT NOT NULL,
    description TEXT NOT NULL,
    activity_class TEXT NOT NULL CHECK(activity_class IN ('unclassified','passive_collection','low_impact_validation','active_validation')),
    locally_enabled INTEGER NOT NULL CHECK(locally_enabled IN (0, 1)),
    schema_pinned INTEGER NOT NULL CHECK(schema_pinned IN (0, 1)),
    discovered_at TEXT NOT NULL,
    FOREIGN KEY(run_id, scope_hash) REFERENCES runs(run_id, scope_hash) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_mcp_discoveries_run ON mcp_tool_discoveries(run_id, discovered_at);

CREATE TABLE IF NOT EXISTS assessment_events (
    event_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    scope_hash TEXT NOT NULL CHECK(length(scope_hash) = 64 AND scope_hash NOT GLOB '*[^0-9a-f]*'),
    policy_hash TEXT NOT NULL CHECK(length(policy_hash) = 64 AND policy_hash NOT GLOB '*[^0-9a-f]*'),
    event_type TEXT NOT NULL CHECK(event_type IN ('activated','paused','resumed','stopped')),
    operator_identity_label TEXT NOT NULL,
    rationale TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY(run_id, scope_hash) REFERENCES runs(run_id, scope_hash) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_assessment_events_run ON assessment_events(run_id, created_at);

CREATE TABLE IF NOT EXISTS requests (
    request_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE RESTRICT,
    scope_hash TEXT NOT NULL CHECK(length(scope_hash) = 64 AND scope_hash NOT GLOB '*[^0-9a-f]*'),
    method TEXT NOT NULL,
    url TEXT NOT NULL,
    normalized_url TEXT NOT NULL,
    hostname TEXT NOT NULL,
    status_code INTEGER,
    scope_decision TEXT NOT NULL CHECK(scope_decision IN ('allowed', 'blocked')),
    decision_reason TEXT,
    started_at TEXT NOT NULL,
    elapsed_ms INTEGER,
    response_bytes INTEGER,
    response_hash TEXT,
    response_headers_json TEXT,
    approval_id TEXT REFERENCES approvals(approval_id) ON DELETE RESTRICT,
    policy_decision_id TEXT REFERENCES policy_decisions(decision_id) ON DELETE RESTRICT,
    UNIQUE(request_id, run_id, scope_hash),
    FOREIGN KEY(run_id, scope_hash) REFERENCES runs(run_id, scope_hash) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_requests_run_started ON requests(run_id, started_at);

CREATE TABLE IF NOT EXISTS request_rate_limits (
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE RESTRICT,
    scope_hash TEXT NOT NULL CHECK(length(scope_hash) = 64 AND scope_hash NOT GLOB '*[^0-9a-f]*'),
    hostname TEXT NOT NULL,
    next_allowed_at TEXT NOT NULL,
    PRIMARY KEY(run_id, scope_hash, hostname),
    FOREIGN KEY(run_id, scope_hash) REFERENCES runs(run_id, scope_hash) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS artifacts (
    artifact_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE RESTRICT,
    scope_hash TEXT NOT NULL CHECK(length(scope_hash) = 64 AND scope_hash NOT GLOB '*[^0-9a-f]*'),
    request_id TEXT,
    content_hash TEXT NOT NULL,
    storage_path TEXT NOT NULL,
    media_type TEXT,
    size_bytes INTEGER NOT NULL CHECK(size_bytes >= 0),
    retrieved_at TEXT NOT NULL,
    parent_artifact_id TEXT,
    UNIQUE(artifact_id, run_id, scope_hash),
    FOREIGN KEY(run_id, scope_hash) REFERENCES runs(run_id, scope_hash) ON DELETE RESTRICT,
    FOREIGN KEY(request_id, run_id, scope_hash)
        REFERENCES requests(request_id, run_id, scope_hash) ON DELETE RESTRICT,
    FOREIGN KEY(parent_artifact_id, run_id, scope_hash)
        REFERENCES artifacts(artifact_id, run_id, scope_hash) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_artifacts_hash ON artifacts(content_hash);

CREATE TABLE IF NOT EXISTS caido_imports (
    import_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    scope_hash TEXT NOT NULL CHECK(length(scope_hash) = 64 AND scope_hash NOT GLOB '*[^0-9a-f]*'),
    project_id TEXT,
    project_name TEXT,
    har_version TEXT NOT NULL,
    source_file_name TEXT NOT NULL,
    file_hash TEXT NOT NULL CHECK(length(file_hash) = 64 AND file_hash NOT GLOB '*[^0-9a-f]*'),
    artifact_id TEXT NOT NULL,
    entry_count INTEGER NOT NULL CHECK(entry_count >= 0),
    imported_at TEXT NOT NULL,
    UNIQUE(import_id, run_id, scope_hash),
    FOREIGN KEY(run_id, scope_hash) REFERENCES runs(run_id, scope_hash) ON DELETE RESTRICT,
    FOREIGN KEY(artifact_id, run_id, scope_hash)
        REFERENCES artifacts(artifact_id, run_id, scope_hash) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS caido_entries (
    entry_id TEXT PRIMARY KEY,
    import_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    scope_hash TEXT NOT NULL CHECK(length(scope_hash) = 64 AND scope_hash NOT GLOB '*[^0-9a-f]*'),
    ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
    request_id TEXT,
    response_id TEXT,
    source_reference TEXT,
    method TEXT NOT NULL,
    url TEXT NOT NULL,
    response_status INTEGER,
    scope_decision TEXT NOT NULL CHECK(scope_decision IN ('in_scope', 'out_of_scope', 'invalid')),
    scope_reason TEXT,
    replay_eligible INTEGER NOT NULL CHECK(replay_eligible IN (0, 1)),
    replay_block_reason TEXT,
    replay_headers_json TEXT NOT NULL,
    UNIQUE(import_id, ordinal),
    FOREIGN KEY(import_id, run_id, scope_hash)
        REFERENCES caido_imports(import_id, run_id, scope_hash) ON DELETE RESTRICT,
    FOREIGN KEY(run_id, scope_hash) REFERENCES runs(run_id, scope_hash) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_caido_entries_import_scope ON caido_entries(import_id, scope_decision, ordinal);

CREATE TABLE IF NOT EXISTS approvals (
    approval_id TEXT PRIMARY KEY,
    action_id TEXT REFERENCES workflow_actions(action_id) ON DELETE RESTRICT,
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE RESTRICT,
    action_hash TEXT NOT NULL CHECK(length(action_hash) = 64 AND action_hash NOT GLOB '*[^0-9a-f]*'),
    scope_hash TEXT NOT NULL CHECK(length(scope_hash) = 64 AND scope_hash NOT GLOB '*[^0-9a-f]*'),
    preview_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    FOREIGN KEY(run_id, scope_hash) REFERENCES runs(run_id, scope_hash) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_approvals_run ON approvals(run_id, created_at);

CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE RESTRICT,
    scope_hash TEXT NOT NULL CHECK(length(scope_hash) = 64 AND scope_hash NOT GLOB '*[^0-9a-f]*'),
    source_analysis_id TEXT,
    skill_id TEXT,
    skill_version TEXT,
    skill_hash TEXT,
    status TEXT NOT NULL,
    title TEXT NOT NULL,
    record_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY(run_id, scope_hash) REFERENCES runs(run_id, scope_hash) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_findings_run ON findings(run_id, created_at);

CREATE TABLE IF NOT EXISTS reports (
    report_id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL REFERENCES findings(finding_id) ON DELETE RESTRICT,
    run_id TEXT NOT NULL,
    scope_hash TEXT NOT NULL CHECK(length(scope_hash) = 64 AND scope_hash NOT GLOB '*[^0-9a-f]*'),
    status TEXT NOT NULL CHECK(status IN ('draft', 'ready', 'exported', 'stale')),
    content_hash TEXT NOT NULL CHECK(length(content_hash) = 64 AND content_hash NOT GLOB '*[^0-9a-f]*'),
    report_json TEXT NOT NULL,
    readiness_json TEXT NOT NULL,
    signoff_json TEXT,
    output_directory TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    exported_at TEXT,
    FOREIGN KEY(run_id, scope_hash) REFERENCES runs(run_id, scope_hash) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_reports_finding ON reports(finding_id, created_at);
CREATE INDEX IF NOT EXISTS idx_reports_run ON reports(run_id, created_at);

CREATE TABLE IF NOT EXISTS knowledge_sources (
    source_id TEXT PRIMARY KEY,
    source_hash TEXT NOT NULL CHECK(length(source_hash) = 64 AND source_hash NOT GLOB '*[^0-9a-f]*'),
    source_name TEXT NOT NULL,
    stored_path TEXT NOT NULL UNIQUE,
    extension TEXT NOT NULL,
    domain TEXT NOT NULL CHECK(domain IN (
        'networking_infrastructure', 'web_application_security', 'api_security',
        'active_directory_enterprise_security', 'cloud_security', 'ai_llm_security',
        'modern_vulnerability_research'
    )),
    attribution TEXT NOT NULL,
    license_note TEXT NOT NULL,
    subtopics_json TEXT NOT NULL DEFAULT '[]',
    source_url TEXT,
    language TEXT,
    ingested_at TEXT NOT NULL,
    extraction_version TEXT NOT NULL,
    source_manifest_json TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0, 1))
);
CREATE INDEX IF NOT EXISTS idx_knowledge_sources_domain ON knowledge_sources(domain, source_name);

CREATE TABLE IF NOT EXISTS knowledge_source_actions (
    action_id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES knowledge_sources(source_id) ON DELETE RESTRICT,
    action TEXT NOT NULL CHECK(action IN ('removed', 'reactivated')),
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_knowledge_source_actions_source
    ON knowledge_source_actions(source_id, created_at);

CREATE TABLE IF NOT EXISTS knowledge_ingestion_events (
    event_id TEXT PRIMARY KEY,
    source_name TEXT NOT NULL,
    source_hash TEXT CHECK(source_hash IS NULL OR (length(source_hash) = 64 AND source_hash NOT GLOB '*[^0-9a-f]*')),
    domain TEXT,
    status TEXT NOT NULL CHECK(status IN ('ingested', 'failed')),
    error_summary TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_knowledge_ingestion_events_created
    ON knowledge_ingestion_events(created_at, status);

CREATE TABLE IF NOT EXISTS knowledge_indices (
    index_id TEXT PRIMARY KEY,
    index_version TEXT NOT NULL UNIQUE,
    manifest_hash TEXT NOT NULL CHECK(length(manifest_hash) = 64 AND manifest_hash NOT GLOB '*[^0-9a-f]*'),
    embedding_model TEXT NOT NULL,
    vector_store TEXT NOT NULL CHECK(vector_store IN ('qdrant_local')),
    collection_name TEXT NOT NULL UNIQUE,
    dimensions INTEGER NOT NULL CHECK(dimensions > 0),
    chunk_count INTEGER NOT NULL CHECK(chunk_count > 0),
    status TEXT NOT NULL CHECK(status IN ('active', 'historical')),
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_knowledge_indices_created ON knowledge_indices(created_at);

CREATE TABLE IF NOT EXISTS knowledge_chunks (
    index_id TEXT NOT NULL REFERENCES knowledge_indices(index_id) ON DELETE RESTRICT,
    chunk_id TEXT NOT NULL,
    source_id TEXT NOT NULL REFERENCES knowledge_sources(source_id) ON DELETE RESTRICT,
    text TEXT NOT NULL,
    original_excerpt TEXT,
    content_hash TEXT NOT NULL CHECK(length(content_hash) = 64 AND content_hash NOT GLOB '*[^0-9a-f]*'),
    domain TEXT,
    subtopics_json TEXT NOT NULL DEFAULT '[]',
    content_kind TEXT NOT NULL DEFAULT 'unclassified',
    classification_status TEXT NOT NULL DEFAULT 'source_fallback',
    language TEXT,
    original_chunk_id TEXT,
    translation_status TEXT NOT NULL DEFAULT 'not_translated',
    translation_provider TEXT,
    translation_model TEXT,
    translation_target_language TEXT,
    translation_glossary_resource TEXT,
    heading TEXT,
    page_number INTEGER CHECK(page_number IS NULL OR page_number > 0),
    time_start_ms INTEGER CHECK(time_start_ms IS NULL OR time_start_ms >= 0),
    time_end_ms INTEGER CHECK(time_end_ms IS NULL OR time_end_ms >= 0),
    start_offset INTEGER NOT NULL CHECK(start_offset >= 0),
    end_offset INTEGER NOT NULL CHECK(end_offset >= start_offset),
    offset_basis TEXT NOT NULL,
    PRIMARY KEY(index_id, chunk_id)
);
CREATE INDEX IF NOT EXISTS idx_knowledge_chunks_source ON knowledge_chunks(source_id, index_id);

CREATE TABLE IF NOT EXISTS knowledge_translations (
    source_id TEXT NOT NULL REFERENCES knowledge_sources(source_id) ON DELETE RESTRICT,
    source_chunk_id TEXT NOT NULL,
    source_content_hash TEXT NOT NULL CHECK(length(source_content_hash) = 64 AND source_content_hash NOT GLOB '*[^0-9a-f]*'),
    source_language TEXT NOT NULL,
    target_language TEXT NOT NULL,
    detected_confidence REAL CHECK(detected_confidence IS NULL OR (detected_confidence >= 0 AND detected_confidence <= 1)),
    translated_text TEXT NOT NULL,
    translation_hash TEXT NOT NULL CHECK(length(translation_hash) = 64 AND translation_hash NOT GLOB '*[^0-9a-f]*'),
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    glossary_resource TEXT,
    review_status TEXT NOT NULL CHECK(review_status IN ('machine_unreviewed', 'human_approved', 'rejected')),
    created_at TEXT NOT NULL,
    PRIMARY KEY(source_id, source_chunk_id, target_language)
);
CREATE INDEX IF NOT EXISTS idx_knowledge_translations_source ON knowledge_translations(source_id, target_language);

CREATE TABLE IF NOT EXISTS translation_reviews (
    review_id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL,
    source_chunk_id TEXT NOT NULL,
    target_language TEXT NOT NULL,
    source_content_hash TEXT NOT NULL CHECK(length(source_content_hash) = 64 AND source_content_hash NOT GLOB '*[^0-9a-f]*'),
    translation_hash TEXT NOT NULL CHECK(length(translation_hash) = 64 AND translation_hash NOT GLOB '*[^0-9a-f]*'),
    decision TEXT NOT NULL CHECK(decision IN ('approved','rejected')),
    reviewer TEXT NOT NULL,
    reviewer_qualification TEXT NOT NULL,
    rationale TEXT NOT NULL,
    license_confirmed INTEGER NOT NULL CHECK(license_confirmed IN (0, 1)),
    privacy_confirmed INTEGER NOT NULL CHECK(privacy_confirmed IN (0, 1)),
    reviewed_at TEXT NOT NULL,
    FOREIGN KEY(source_id, source_chunk_id, target_language)
        REFERENCES knowledge_translations(source_id, source_chunk_id, target_language) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_translation_reviews_pair
    ON translation_reviews(source_id, source_chunk_id, target_language, reviewed_at);

CREATE TABLE IF NOT EXISTS translation_quality_runs (
    evaluation_id TEXT PRIMARY KEY,
    corpus_version TEXT NOT NULL,
    corpus_hash TEXT NOT NULL CHECK(length(corpus_hash) = 64 AND corpus_hash NOT GLOB '*[^0-9a-f]*'),
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    metrics_json TEXT NOT NULL,
    quality_gate_passed INTEGER NOT NULL CHECK(quality_gate_passed IN (0, 1)),
    results_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_translation_quality_created ON translation_quality_runs(created_at);

CREATE TABLE IF NOT EXISTS knowledge_state (
    state_key TEXT PRIMARY KEY,
    state_value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS knowledge_evaluations (
    evaluation_id TEXT PRIMARY KEY,
    model_role TEXT NOT NULL CHECK(model_role IN ('primary', 'fallback', 'comparison')),
    model_name TEXT NOT NULL,
    embedding_model TEXT NOT NULL,
    knowledge_index_version TEXT NOT NULL,
    fixture_version TEXT NOT NULL,
    retrieval_citations_json TEXT NOT NULL,
    metrics_json TEXT NOT NULL,
    results_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_knowledge_evaluations_created ON knowledge_evaluations(created_at);

CREATE TABLE IF NOT EXISTS knowledge_classification_proposals (
    proposal_id TEXT PRIMARY KEY,
    source_hash TEXT NOT NULL CHECK(length(source_hash)=64),
    section_hash TEXT NOT NULL CHECK(length(section_hash)=64),
    model TEXT NOT NULL,
    taxonomy_version TEXT NOT NULL,
    proposal_json TEXT NOT NULL,
    reviewed_json TEXT,
    reviewed_by TEXT,
    review_rationale TEXT,
    created_at TEXT NOT NULL,
    reviewed_at TEXT,
    UNIQUE(source_hash, section_hash, model, taxonomy_version)
);
CREATE INDEX IF NOT EXISTS idx_classification_review_source
    ON knowledge_classification_proposals(source_hash, section_hash, reviewed_at);

CREATE TABLE IF NOT EXISTS workflow_actions (
    action_id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    scope_hash TEXT NOT NULL CHECK(length(scope_hash) = 64 AND scope_hash NOT GLOB '*[^0-9a-f]*'),
    action_hash TEXT NOT NULL CHECK(length(action_hash) = 64 AND action_hash NOT GLOB '*[^0-9a-f]*'),
    policy_decision_id TEXT REFERENCES policy_decisions(decision_id) ON DELETE RESTRICT,
    status TEXT NOT NULL CHECK(status IN (
        'awaiting_approval', 'approved', 'executing', 'completed', 'rejected',
        'deferred', 'edited', 'blocked', 'cancelled'
    )),
    preview_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY(run_id, scope_hash) REFERENCES runs(run_id, scope_hash) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_workflow_actions_run ON workflow_actions(run_id, created_at);
CREATE INDEX IF NOT EXISTS idx_workflow_actions_finding ON workflow_actions(finding_id, created_at);

CREATE TABLE IF NOT EXISTS workflow_events (
    event_id TEXT PRIMARY KEY,
    action_id TEXT NOT NULL REFERENCES workflow_actions(action_id) ON DELETE RESTRICT,
    run_id TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    event_type TEXT NOT NULL,
    from_status TEXT,
    to_status TEXT,
    action_hash TEXT,
    operator_identity_label TEXT,
    rationale TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(run_id, scope_hash) REFERENCES runs(run_id, scope_hash) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_workflow_events_action ON workflow_events(action_id, created_at);

CREATE TABLE IF NOT EXISTS planner_steps (
    step_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    policy_hash TEXT NOT NULL,
    finding_id TEXT NOT NULL,
    input_hash TEXT NOT NULL,
    step_hash TEXT NOT NULL,
    plan_json TEXT NOT NULL,
    knowledge_chunk_ids_json TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN (
        'planned', 'executing', 'completed', 'blocked', 'needs_review',
        'needs_operator', 'unsupported'
    )),
    action_id TEXT REFERENCES workflow_actions(action_id) ON DELETE RESTRICT,
    request_id TEXT REFERENCES requests(request_id) ON DELETE RESTRICT,
    evidence_ids_json TEXT NOT NULL DEFAULT '[]',
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(run_id, step_hash),
    FOREIGN KEY(run_id, scope_hash) REFERENCES runs(run_id, scope_hash) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_planner_steps_run ON planner_steps(run_id, created_at);

CREATE TABLE IF NOT EXISTS evidence (
    evidence_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE RESTRICT,
    scope_hash TEXT NOT NULL CHECK(length(scope_hash) = 64 AND scope_hash NOT GLOB '*[^0-9a-f]*'),
    request_id TEXT,
    artifact_id TEXT,
    kind TEXT NOT NULL DEFAULT 'operator_note',
    artifact_hash TEXT,
    start_byte INTEGER,
    end_byte INTEGER,
    start_line INTEGER,
    end_line INTEGER,
    redaction_status TEXT NOT NULL DEFAULT 'not_required',
    excerpt TEXT,
    epistemic_state TEXT NOT NULL CHECK(epistemic_state IN ('observed', 'inferred', 'attempted', 'verified')),
    source_reference TEXT,
    record_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY(run_id, scope_hash) REFERENCES runs(run_id, scope_hash) ON DELETE RESTRICT,
    FOREIGN KEY(request_id, run_id, scope_hash)
        REFERENCES requests(request_id, run_id, scope_hash) ON DELETE RESTRICT,
    FOREIGN KEY(artifact_id, run_id, scope_hash)
        REFERENCES artifacts(artifact_id, run_id, scope_hash) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_evidence_run ON evidence(run_id, created_at);

CREATE TABLE IF NOT EXISTS artifact_provenance (
    provenance_id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    request_id TEXT,
    source_url TEXT NOT NULL,
    normalized_url TEXT NOT NULL,
    parent_artifact_id TEXT,
    discovery_method TEXT NOT NULL,
    depth INTEGER NOT NULL CHECK(depth >= 0),
    retrieved_at TEXT NOT NULL,
    UNIQUE(artifact_id, normalized_url, discovery_method),
    FOREIGN KEY(artifact_id, run_id, scope_hash)
        REFERENCES artifacts(artifact_id, run_id, scope_hash) ON DELETE RESTRICT,
    FOREIGN KEY(request_id, run_id, scope_hash)
        REFERENCES requests(request_id, run_id, scope_hash) ON DELETE RESTRICT,
    FOREIGN KEY(parent_artifact_id, run_id, scope_hash)
        REFERENCES artifacts(artifact_id, run_id, scope_hash) ON DELETE RESTRICT,
    FOREIGN KEY(run_id, scope_hash) REFERENCES runs(run_id, scope_hash) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_artifact_provenance_url ON artifact_provenance(run_id, normalized_url);

CREATE TABLE IF NOT EXISTS artifact_variants (
    variant_id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    run_id TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    variant_kind TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    storage_path TEXT NOT NULL,
    size_bytes INTEGER NOT NULL CHECK(size_bytes >= 0),
    created_at TEXT NOT NULL,
    UNIQUE(artifact_id, variant_kind),
    FOREIGN KEY(artifact_id, run_id, scope_hash)
        REFERENCES artifacts(artifact_id, run_id, scope_hash) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS endpoints (
    endpoint_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    source_artifact_id TEXT,
    source_url TEXT NOT NULL,
    url TEXT NOT NULL,
    path TEXT NOT NULL,
    method TEXT,
    parameter_names_json TEXT NOT NULL,
    discovery_method TEXT NOT NULL,
    confidence TEXT NOT NULL,
    source_line INTEGER,
    source_byte INTEGER,
    created_at TEXT NOT NULL,
    UNIQUE(run_id, url, method, discovery_method),
    FOREIGN KEY(run_id, scope_hash) REFERENCES runs(run_id, scope_hash) ON DELETE RESTRICT,
    FOREIGN KEY(source_artifact_id, run_id, scope_hash)
        REFERENCES artifacts(artifact_id, run_id, scope_hash) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_endpoints_run_path ON endpoints(run_id, path);

CREATE TABLE IF NOT EXISTS crawl_events (
    event_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    status TEXT NOT NULL,
    url TEXT NOT NULL,
    normalized_url TEXT,
    parent_url TEXT,
    depth INTEGER NOT NULL CHECK(depth >= 0),
    discovery_method TEXT,
    reason TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(run_id, scope_hash) REFERENCES runs(run_id, scope_hash) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_crawl_events_run ON crawl_events(run_id, created_at);

CREATE TABLE IF NOT EXISTS provider_queries (
    query_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    provider TEXT NOT NULL,
    query TEXT NOT NULL,
    started_at TEXT NOT NULL,
    completed_at TEXT,
    status TEXT NOT NULL,
    result_count INTEGER NOT NULL DEFAULT 0,
    raw_response_json TEXT,
    response_headers_json TEXT,
    error TEXT,
    FOREIGN KEY(run_id, scope_hash) REFERENCES runs(run_id, scope_hash) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_provider_queries_run ON provider_queries(run_id, started_at);

CREATE TABLE IF NOT EXISTS provider_results (
    result_id TEXT PRIMARY KEY,
    query_id TEXT NOT NULL REFERENCES provider_queries(query_id) ON DELETE RESTRICT,
    run_id TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    rank INTEGER NOT NULL,
    title TEXT NOT NULL,
    url TEXT,
    snippet TEXT,
    repository_full_name TEXT,
    path TEXT,
    commit_sha TEXT,
    scope_decision TEXT NOT NULL CHECK(scope_decision IN ('allowed','blocked','reference_only')),
    scope_reason TEXT,
    provenance_json TEXT NOT NULL,
    FOREIGN KEY(run_id, scope_hash) REFERENCES runs(run_id, scope_hash) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_provider_results_run ON provider_results(run_id, query_id, rank);

CREATE TABLE IF NOT EXISTS llm_calls (
    call_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    source_artifact_id TEXT,
    source_chunk_id TEXT NOT NULL,
    model_role TEXT NOT NULL CHECK(model_role IN ('primary','fallback','comparison')),
    model_name TEXT NOT NULL,
    ollama_version TEXT,
    prompt_version TEXT NOT NULL,
    prompt_hash TEXT NOT NULL CHECK(length(prompt_hash) = 64 AND prompt_hash NOT GLOB '*[^0-9a-f]*'),
    prompt_text TEXT NOT NULL,
    request_options_json TEXT NOT NULL,
    response_hash TEXT,
    response_text TEXT,
    status TEXT NOT NULL CHECK(status IN ('validated','invalid_output','request_failed')),
    attempt INTEGER NOT NULL CHECK(attempt >= 1),
    prompt_tokens INTEGER,
    completion_tokens INTEGER,
    elapsed_ms INTEGER,
    total_duration_ms INTEGER,
    error TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY(run_id, scope_hash) REFERENCES runs(run_id, scope_hash) ON DELETE RESTRICT,
    FOREIGN KEY(source_artifact_id, run_id, scope_hash)
        REFERENCES artifacts(artifact_id, run_id, scope_hash) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_llm_calls_run ON llm_calls(run_id, created_at);

CREATE TABLE IF NOT EXISTS analysis_results (
    analysis_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    source_artifact_id TEXT,
    model_role TEXT CHECK(model_role IN ('primary','fallback','comparison')),
    model_name TEXT,
    skill_id TEXT,
    skill_version TEXT,
    skill_hash TEXT,
    prompt_version TEXT NOT NULL,
    prompt_hash TEXT,
    status TEXT NOT NULL CHECK(status IN ('candidate','no_candidate','skipped')),
    result_json TEXT,
    source_chunk_ids_json TEXT NOT NULL,
    indicator_signals_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY(run_id, scope_hash) REFERENCES runs(run_id, scope_hash) ON DELETE RESTRICT,
    FOREIGN KEY(source_artifact_id, run_id, scope_hash)
        REFERENCES artifacts(artifact_id, run_id, scope_hash) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_analysis_results_run ON analysis_results(run_id, created_at);

CREATE TABLE IF NOT EXISTS http_cache (
    scope_hash TEXT NOT NULL,
    normalized_url_hash TEXT NOT NULL,
    artifact_id TEXT NOT NULL,
    artifact_run_id TEXT NOT NULL,
    status_code INTEGER NOT NULL,
    final_url TEXT NOT NULL,
    response_headers_json TEXT NOT NULL,
    cached_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    PRIMARY KEY(scope_hash, normalized_url_hash),
    FOREIGN KEY(artifact_id, artifact_run_id, scope_hash)
        REFERENCES artifacts(artifact_id, run_id, scope_hash) ON DELETE RESTRICT
);
"""
    + ENGAGEMENT_SCHEMA
)


def ensure_columns(connection: sqlite3.Connection, table: str, columns: dict[str, str]) -> None:
    present = {row[1] for row in connection.execute(f"PRAGMA table_info({table})").fetchall()}
    for name, definition in columns.items():
        if name not in present:
            connection.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")


def initialize_database(connection: sqlite3.Connection) -> None:
    version = int(connection.execute("PRAGMA user_version").fetchone()[0])
    if version > SCHEMA_VERSION:
        raise RuntimeError(f"database schema version {version} is newer than supported {SCHEMA_VERSION}")
    connection.executescript(SCHEMA)
    columns = {row[1] for row in connection.execute("PRAGMA table_info(requests)").fetchall()}
    if "response_headers_json" not in columns:
        connection.execute("ALTER TABLE requests ADD COLUMN response_headers_json TEXT")
    provider_columns = {row[1] for row in connection.execute("PRAGMA table_info(provider_queries)").fetchall()}
    if "response_headers_json" not in provider_columns:
        connection.execute("ALTER TABLE provider_queries ADD COLUMN response_headers_json TEXT")
    cache_columns = {row[1] for row in connection.execute("PRAGMA table_info(http_cache)").fetchall()}
    if "normalized_url_hash" not in cache_columns:
        legacy_rows = connection.execute("SELECT * FROM http_cache").fetchall()
        connection.execute("ALTER TABLE http_cache RENAME TO http_cache_legacy")
        connection.execute(
            """CREATE TABLE http_cache (
                 scope_hash TEXT NOT NULL,
                 normalized_url_hash TEXT NOT NULL,
                 artifact_id TEXT NOT NULL,
                 artifact_run_id TEXT NOT NULL,
                 status_code INTEGER NOT NULL,
                 final_url TEXT NOT NULL,
                 response_headers_json TEXT NOT NULL,
                 cached_at TEXT NOT NULL,
                 expires_at TEXT NOT NULL,
                 PRIMARY KEY(scope_hash, normalized_url_hash),
                 FOREIGN KEY(artifact_id, artifact_run_id, scope_hash)
                   REFERENCES artifacts(artifact_id, run_id, scope_hash) ON DELETE RESTRICT
               )"""
        )
        for row in legacy_rows:
            url_hash = hashlib.sha256(row["normalized_url"].encode("utf-8")).hexdigest()
            connection.execute(
                """INSERT OR REPLACE INTO http_cache VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    row["scope_hash"],
                    url_hash,
                    row["artifact_id"],
                    row["artifact_run_id"],
                    row["status_code"],
                    row["final_url"],
                    row["response_headers_json"],
                    row["cached_at"],
                    row["expires_at"],
                ),
            )
        connection.execute("DROP TABLE http_cache_legacy")
    ensure_columns(
        connection,
        "analysis_results",
        {
            "skill_id": "TEXT",
            "skill_version": "TEXT",
            "skill_hash": "TEXT",
        },
    )
    ensure_columns(connection, "runs", {"mcp_config_hash": "TEXT"})
    ensure_columns(
        connection,
        "mcp_tool_executions",
        {
            "input_preview_json": "TEXT NOT NULL DEFAULT '{}'",
        },
    )
    ensure_columns(
        connection,
        "findings",
        {
            "source_analysis_id": "TEXT",
            "skill_id": "TEXT",
            "skill_version": "TEXT",
            "skill_hash": "TEXT",
        },
    )
    ensure_columns(
        connection,
        "evidence",
        {
            "kind": "TEXT NOT NULL DEFAULT 'operator_note'",
            "artifact_hash": "TEXT",
            "start_byte": "INTEGER",
            "end_byte": "INTEGER",
            "start_line": "INTEGER",
            "end_line": "INTEGER",
            "redaction_status": "TEXT NOT NULL DEFAULT 'not_required'",
            "excerpt": "TEXT",
        },
    )
    ensure_columns(connection, "requests", {"approval_id": "TEXT"})
    ensure_columns(
        connection,
        "requests",
        {"policy_decision_id": "TEXT REFERENCES policy_decisions(decision_id) ON DELETE RESTRICT"},
    )
    ensure_columns(connection, "approvals", {"action_id": "TEXT"})
    ensure_columns(
        connection,
        "workflow_actions",
        {
            "policy_decision_id": "TEXT REFERENCES policy_decisions(decision_id) ON DELETE RESTRICT",
        },
    )
    ensure_columns(
        connection,
        "knowledge_sources",
        {
            "subtopics_json": "TEXT NOT NULL DEFAULT '[]'",
            "active": "INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0, 1))",
        },
    )
    ensure_columns(
        connection,
        "knowledge_chunks",
        {
            "domain": "TEXT",
            "subtopics_json": "TEXT NOT NULL DEFAULT '[]'",
            "content_kind": "TEXT NOT NULL DEFAULT 'unclassified'",
            "classification_status": "TEXT NOT NULL DEFAULT 'source_fallback'",
            "original_excerpt": "TEXT",
            "language": "TEXT",
            "original_chunk_id": "TEXT",
            "translation_status": "TEXT NOT NULL DEFAULT 'not_translated'",
            "translation_provider": "TEXT",
            "translation_model": "TEXT",
            "translation_target_language": "TEXT",
            "translation_glossary_resource": "TEXT",
        },
    )
    ensure_columns(
        connection,
        "mcp_tool_discoveries",
        {
            "output_schema_json": "TEXT",
        },
    )
    if 0 < version < 25:
        # Older vectors have source-wide labels. Rebuild before passage labels
        # are used so retrieval cannot present stale taxonomy as current.
        connection.execute("UPDATE knowledge_indices SET status='historical' WHERE status='active'")
        connection.execute("DELETE FROM knowledge_state WHERE state_key='active_index_id'")
    ensure_columns(
        connection,
        "ai_planning_cycles",
        {
            "response_metadata_json": "TEXT NOT NULL DEFAULT '{}'",
        },
    )
    connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
