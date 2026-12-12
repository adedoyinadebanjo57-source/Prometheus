# SPDX-License-Identifier: AGPL-3.0-only
"""Reproducible local catalog audit; structural checks are not editorial approval."""

from __future__ import annotations

import hashlib
from pathlib import Path

from prometheus.skills import SkillLoader
from prometheus.verification.contracts import CONTRACTS

SECTIONS = (
    "Definition and threat model",
    "Preconditions and attacker capabilities",
    "Candidate signals and source-to-sink checklist",
    "Evidence that is sufficient or insufficient",
    "Safe validation plan",
    "Verification procedure",
    "Outcomes",
    "False positives and exclusions",
    "Confidence rubric",
    "Remediation and report notes",
)


def audit_catalog(directory: Path | str = "skills") -> dict:
    """Inventory every loaded file without contacting references or executing tools."""
    skills = SkillLoader(directory).load_all()
    rows = []
    bodies = {}
    for skill in skills:
        metadata = skill.metadata.intelligence
        headings = {line[3:] for line in skill.instructions.splitlines() if line.startswith("## ")}
        missing = [section for section in SECTIONS if section not in headings]
        normalized = " ".join(skill.instructions.split())
        body_hash = hashlib.sha256(normalized.encode()).hexdigest()
        bodies.setdefault(body_hash, []).append(skill.skill_id)
        contract = CONTRACTS.get(skill.skill_id)
        reviewed = metadata is not None and metadata.review_status == "author_reviewed"
        rows.append(
            {
                "skill_id": skill.skill_id,
                "filename": skill.skill_id + ".md",
                "vulnerability_category": skill.vulnerability_type,
                "owasp_classification": "Existing OWASP reference area: " + skill.vulnerability_name,
                "version": skill.version,
                "metadata_fields": sorted(skill.metadata.model_fields_set),
                "technical_content_quality": {
                    "method": "section presence and author annotation; not independent technical adjudication",
                    "missing_sections": missing,
                    "body_characters": len(skill.instructions),
                },
                "detection_indicators": list(metadata.relevant_observations)
                if metadata
                else [*skill.selection.require_all, *skill.selection.require_any],
                "relevant_technologies": list(skill.applicable_technologies),
                "endpoint_patterns": list(metadata.endpoint_patterns) if metadata else [],
                "preconditions": list(metadata.required_preconditions)
                if metadata
                else ["Unstructured guidance retained; structured review pending."],
                "required_permissions": list(metadata.required_permissions)
                if metadata
                else ["Existing frozen policy and manual review remain authoritative."],
                "registered_capability_references": [contract.validator_id] if contract else [],
                "capability_runtime_verification": "Not established by this catalog audit",
                "evidence_requirements": list(metadata.required_evidence)
                if metadata
                else ["See existing Markdown evidence sections; structured review pending."],
                "false_positive_considerations": list(metadata.false_positive_conditions)
                if metadata
                else ["See existing Markdown exclusions; structured review pending."],
                "selection_status": "manual_only" if skill.selection.manual_only else "legacy_indicator_rule_eligible",
                "missing_technical_guidance": missing
                if missing
                else ([] if reviewed else ["Structured applicability and independent technical review pending."]),
                "duplicate_content_group": [],
                "source_references": list(skill.references),
                "source_attribution": list(metadata.source_attribution)
                if metadata
                else ["Original source references retained; editorial attribution review pending."],
                "editorial_verification_status": "author_reviewed_analysis_only"
                if reviewed
                else "not_independently_reviewed",
                "classification": "reviewed_analysis_only"
                if reviewed
                else "generic_or_incomplete"
                if missing
                else "partially_reviewed",
                "content_hash": skill.sha256,
                "normalized_body_hash": body_hash,
                "legacy_execution_text": "Existing Markdown execution claims are not proof of operational availability.",
            }
        )
    for row in rows:
        group = bodies[row["normalized_body_hash"]]
        row["duplicate_content_group"] = group if len(group) > 1 else []
    return {
        "skill_count": len(rows),
        "manual_only": sum(s.selection.manual_only for s in skills),
        "author_reviewed_analysis_skills": sum(r["classification"] == "reviewed_analysis_only" for r in rows),
        "independently_reviewed_skills": 0,
        "duplicate_full_body_groups": [g for g in bodies.values() if len(g) > 1],
        "limitations": [
            "Exact body comparison does not detect all semantic overlap.",
            "Section presence does not establish technical correctness.",
            "Capability registration does not establish installation, permission or successful execution.",
            "Existing OWASP references are retained; no new version-specific Top 10 classification is asserted.",
        ],
        "skills": rows,
    }


def render_audit(report: dict) -> str:
    """Human inventory with the full per-file evidence retained in companion JSON."""
    lines = [
        "# Phase 17 skillfile audit",
        "",
        f"Files audited: {report['skill_count']}; manual-only: {report['manual_only']}; author-reviewed analysis subset: {report['author_reviewed_analysis_skills']}; independent editorial approvals: 0.",
        "",
        "All files were inspected for metadata, content hashes, required sections and capability references. This is not a claim of independent technical verification of all 48 bodies.",
        "",
        "| Skill | Version | Selection | Classification | Structured features |",
        "| --- | --- | --- | --- | --- |",
    ]
    for row in report["skills"]:
        features = ", ".join(row["detection_indicators"]) or "none"
        lines.append(
            f"| {row['skill_id']} | {row['version']} | {row['selection_status']} | {row['classification']} | {features} |"
        )
    lines += [
        "",
        "Complete per-file metadata, preconditions, evidence, permissions, capabilities, false positives, attribution, gaps and hashes are retained in `evaluation/phase17-skill-audit-2026-12-09.json`.",
        "",
        "## Interpretation",
        "",
        "Manual-only status is independent of content quality. Existing verification-procedure text and registered contracts are inventoried, not treated as proof that every validator is operational. The 10 annotations are author reviews for analysis-only use; 38 files still need structured editorial review. No manual-only restriction was removed.",
        "",
        "No identical complete normalized bodies were found."
        if not report["duplicate_full_body_groups"]
        else str(report["duplicate_full_body_groups"]),
        "Common section headings and contract boilerplate intentionally overlap; semantic duplication still needs editorial adjudication.",
        "",
    ]
    return "\n".join(lines)
