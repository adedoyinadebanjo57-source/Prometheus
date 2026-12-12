# SPDX-License-Identifier: AGPL-3.0-only
"""Markdown rendering and path sanitization helpers for validated reports."""

from __future__ import annotations

import re

from prometheus.report_models import ReportDocument, ReportSignoff


def _path_part(value: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", value).strip("._")
    return safe[:100] or "record"


def _md(value: str) -> str:
    escaped = value.replace("\\", "\\\\")
    for character in ("`", "*", "_", "[", "]", "<", ">", "#", "|"):
        escaped = escaped.replace(character, "\\" + character)
    return " ".join(escaped.splitlines()).strip()


def render_markdown(
    report: ReportDocument,
    *,
    signoff: ReportSignoff | None = None,
) -> str:
    lines = [
        f"# {_md(report.title)}",
        "",
        f"**{_md(report.draft_status)}**",
        f"Report ID: `{report.report_id}`  ",
        f"Generated: `{report.generated_at.isoformat()}`",
        "",
        "## Program and affected target",
        "",
        f"- Program: {_md(report.program_name)} (`{report.program_id}`)",
        f"- Target: `{_md(report.affected_target)}`",
        "",
        "## Vulnerability location",
        "",
        f"- Class: {_md(report.vulnerability_class)}",
        f"- Component: `{_md(report.component)}`",
        f"`{_md(report.location)}`",
        "",
        "## Summary",
        "",
        _md(report.summary),
        "",
        "## Threat model",
        "",
        _md(report.threat_model),
        "",
        "## Preconditions, roles, and test accounts",
        "",
        "### Preconditions",
        *([f"- {_md(item)}" for item in report.preconditions] or ["- Not recorded."]),
        "",
        "### Roles",
        *([f"- {_md(item)}" for item in report.roles] or ["- Not recorded."]),
        "",
        "### Test account labels",
        *([f"- {_md(item)}" for item in report.test_account_labels] or ["- Not recorded."]),
        "",
        "## Reproduction steps",
        "",
    ]
    if report.reproduction_steps:
        for step in report.reproduction_steps:
            lines.extend(
                [
                    f"{step.number}. {_md(step.action)}",
                    *([f"   - Request header: `{_md(item)}`" for item in step.request_details]),
                    f"   - Expected: {_md(step.expected_outcome)}",
                    f"   - Observed: {_md(step.observed_outcome)}",
                    f"   - Evidence: {', '.join(f'`{item}`' for item in step.evidence_ids) or 'Not recorded.'}",
                ]
            )
    else:
        lines.append("No attempted-action record is available.")
    lines.extend(
        [
            "",
            "## Demonstrated impact",
            "",
            _md(report.demonstrated_impact),
        ]
    )
    lines.extend(
        [
            "",
            "## Theoretical impact (not demonstrated)",
            "",
            _md(report.theoretical_impact or "No additional theoretical impact is recorded."),
        ]
    )
    lines.extend(
        [
            "",
            "## Evidence references",
            "",
            "### Claims and evidence IDs",
        ]
    )
    for claim in report.claims:
        epistemic_label = (
            f"hypothesis (epistemic state: {_md(claim.epistemic_state)})"
            if claim.epistemic_state == "inferred"
            else f"{_md(claim.epistemic_state)}"
        )
        lines.extend(
            [
                "",
                f"- `{claim.claim_id}` ({epistemic_label}): {_md(claim.text)}",
                f"  - Evidence: {', '.join(f'`{item}`' for item in claim.evidence_ids)}",
            ]
        )
    lines.extend(["", "### Evidence records", ""])
    for evidence in report.evidence:
        lines.append(
            f"- `{evidence.evidence_id}` — {_md(evidence.kind)}, "
            f"{_md(evidence.epistemic_state)}, redaction: {_md(evidence.redaction_status)}"
        )
        if evidence.request_method and evidence.request_url:
            lines.append(
                f"  - Request: `{_md(evidence.request_method)} {_md(evidence.request_url)}` "
                f"(policy decision `{evidence.policy_decision_id or 'not recorded'}`)"
            )
        if evidence.execution_id:
            lines.append(
                f"  - MCP execution: `{_md(evidence.execution_id)}`; "
                f"server `{_md(evidence.tool_server or 'unknown')}` "
                f"({_md(evidence.tool_version or 'version not reported')}); "
                f"tool `{_md(evidence.tool_name or 'unknown')}`; "
                f"schema `{_md(evidence.tool_schema_hash or 'not recorded')}`; "
                f"status `{_md(evidence.execution_status or 'unknown')}`; "
                f"policy decision `{_md(evidence.policy_decision_id or 'not recorded')}`"
            )
        if evidence.response_status is not None:
            lines.append(f"  - HTTP status: `{evidence.response_status}`")
        if evidence.excerpt:
            lines.append(f"  - Sanitized excerpt: `{_md(evidence.excerpt)}`")
    lines.extend(
        [
            "",
            "### Supplemental knowledge references (not evidence)",
            "",
            "These references informed analysis context only. They do not prove a claim or establish verification.",
        ]
    )
    for citation in report.knowledge_references:
        location = []
        if citation.heading:
            location.append(f"heading: {citation.heading}")
        if citation.page_number is not None:
            location.append(f"page: {citation.page_number}")
        if citation.time_start_ms is not None:
            location.append(f"time: {citation.time_start_ms}-{citation.time_end_ms} ms")
        if not location:
            location.append(f"characters: {citation.start_offset}-{citation.end_offset}")
        lines.extend(
            [
                "",
                f"- `{citation.chunk_id}` — {_md(citation.source_name)} ({_md(citation.domain)}); "
                f"subtopics: {_md(', '.join(citation.subtopics) or 'not tagged')}; "
                f"{_md(citation.attribution)}; license: {_md(citation.license_note)}",
                f"  - Location: {_md(', '.join(location))}",
                f"  - Offset: {_md(citation.offset_basis)} {citation.start_offset}-{citation.end_offset}",
                f"  - Source path: `{_md(citation.source_path)}`",
            ]
        )
        if citation.translation_status != "not_translated":
            lines.append(
                f"  - Translation: {_md(citation.translation_status)} via "
                f"{_md(citation.translation_provider or 'unknown provider')} / "
                f"{_md(citation.translation_model or 'unknown model')} to "
                f"{_md(citation.translation_target_language or 'unknown language')}; "
                "machine-translated text is not evidence."
            )
            if citation.translation_glossary_resource:
                lines.append(f"  - Translation glossary: `{_md(citation.translation_glossary_resource)}`")
        if citation.source_url:
            lines.append(f"  - Source URL: {_md(citation.source_url)}")
        lines.append(f"  - Excerpt: {_md(citation.excerpt)}")
        if citation.original_excerpt:
            lines.append(f"  - Original source excerpt: {_md(citation.original_excerpt)}")
    lines.extend(
        [
            "",
            "## Severity recommendation",
            "",
            f"- Tentative recommendation: **{_md(report.severity_recommendation)}**",
            f"- Rationale: {_md(report.severity_rationale)}",
            f"- Taxonomy: {_md(report.severity_taxonomy_note)}",
            "",
            "## Remediation",
            "",
            *([f"- {_md(item)}" for item in report.remediation] or ["- Not recorded."]),
            "",
            "## Scope and authorization",
            "",
            _md(report.scope_authorization_note),
            "",
            "## Limitations and missing information",
            "",
            *([f"- {_md(item)}" for item in report.limitations] or ["- No additional limitations were recorded."]),
            "",
            "### Missing-information checklist",
            "",
        ]
    )
    if report.missing_information:
        lines.extend(f"- [ ] {_md(item)}" for item in report.missing_information)
    else:
        lines.append("- [x] No system-detected missing fields. Operator sign-off is still required before export.")
    lines.extend(
        [
            "",
            "## Readiness status",
            "",
            f"- Scope in recorded profile: {'yes' if report.readiness.scope_in_scope else 'no'}",
            f"- Policy-authorized reproducible request evidence: {'yes' if report.readiness.reproducible else 'no'}",
            f"- Operator-verified evidence: {'yes' if report.readiness.operator_verified else 'no'}",
            f"- Claims mapped to evidence: {'yes' if report.readiness.claims_mapped else 'no'}",
            f"- Redaction checks: {'passed' if report.readiness.redaction_passed else 'blocked'}",
            "- Duplicate review: requires operator sign-off.",
            "- External submission: not performed.",
        ]
    )
    if signoff:
        lines.extend(
            [
                "",
                "## Operator sign-off",
                "",
                f"- Operator: {_md(signoff.operator_identity_label)}",
                f"- Signed at: `{signoff.signed_at.isoformat()}`",
                f"- Duplicate review: {_md(signoff.duplicate_review_note)}",
                f"- Rationale: {_md(signoff.rationale)}",
                "- This file remains a local draft; no platform submission was made.",
            ]
        )
    return "\n".join(lines).rstrip() + "\n"
