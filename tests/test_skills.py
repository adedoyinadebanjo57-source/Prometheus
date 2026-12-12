# SPDX-License-Identifier: AGPL-3.0-only
from __future__ import annotations

import hashlib

import pytest

from prometheus.skills import SkillLoader, SkillLoaderError, SkillSelectionRules


def test_initial_skills_have_required_metadata_and_stable_content_hashes() -> None:
    loader = SkillLoader("skills")
    skills = loader.load_all()

    assert {"idor", "ssrf", "xss"}.issubset({skill.skill_id for skill in skills})
    required_sections = {
        "## Definition and threat model",
        "## Preconditions and attacker capabilities",
        "## Candidate signals and source-to-sink checklist",
        "## Evidence that is sufficient or insufficient",
        "## Safe validation plan",
        "## Verification procedure",
        "## Outcomes",
        "## False positives and exclusions",
        "## Confidence rubric",
        "## Remediation and report notes",
    }
    for skill in skills:
        assert skill.version == "0.2.0"
        assert skill.vulnerability_name
        assert skill.applicable_technologies
        assert skill.references
        assert skill.instructions
        assert skill.sha256 == hashlib.sha256(skill.file_bytes).hexdigest()
        assert "NO_BUG_FOUND" in skill.instructions
        assert "INSUFFICIENT_EVIDENCE" in skill.instructions
        assert required_sections.issubset(
            set(line for line in skill.instructions.splitlines() if line.startswith("## "))
        )
    ssrf = next(skill for skill in skills if skill.skill_id == "ssrf")
    assert "Never probe cloud metadata, loopback, private, link-local, internal" in ssrf.instructions
    xss = next(skill for skill in skills if skill.skill_id == "xss")
    assert "inert marker by default" in xss.instructions
    assert "allow_active_xss_poc" in xss.instructions
    expected_phase12 = {
        "sql-injection",
        "nosql-injection",
        "command-injection",
        "csrf",
        "path-traversal",
        "file-upload",
        "authentication",
        "authorization",
        "session-management",
        "jwt",
        "oauth-oidc",
        "ssti",
        "xxe",
        "request-smuggling",
        "cache-poisoning",
        "race-condition",
        "business-logic",
        "graphql",
        "websocket",
        "mass-assignment",
        "api-inventory",
        "unsafe-api-consumption",
        "cors",
        "clickjacking",
    }
    assert expected_phase12.issubset({skill.skill_id for skill in skills})
    assert all(skill.selection.manual_only for skill in skills if skill.skill_id not in {"idor", "ssrf", "xss"})


def test_every_skillfile_has_a_complete_verification_procedure() -> None:
    skills = SkillLoader("skills").load_all()
    required_fields = (
        "**Objective:**",
        "**Required inputs:**",
        "**Bounded test:**",
        "**Vulnerable if:**",
        "**Not vulnerable if:**",
        "**Inconclusive if:**",
        "**Evidence to capture:**",
        "**Executable contract:**",
    )
    for skill in skills:
        section = skill.instructions.split("## Verification procedure", 1)[1]
        section = section.split("\n## ", 1)[0]
        for field in required_fields:
            assert field in section, f"{skill.skill_id} is missing {field}"
            value = section.split(field, 1)[1].splitlines()[0].strip()
            assert value, f"{skill.skill_id} has an empty {field}"
        contract = section.split("**Executable contract:**", 1)[1].strip().splitlines()[0]
        assert "executable via prometheus verify" in contract, (
            f"{skill.skill_id} does not declare an executable verification contract"
        )


def test_skills_are_selected_only_by_metadata_rules_or_explicit_id() -> None:
    loader = SkillLoader("skills")

    assert [skill.skill_id for skill in loader.select_for_signals({"object_identifier", "api_route"})] == ["idor"]
    assert [skill.skill_id for skill in loader.select_for_signals({"url_input"})] == ["ssrf"]
    assert [skill.skill_id for skill in loader.select_for_signals({"html_sink"})] == ["xss"]
    assert loader.select_for_signals({"api_route"}) == ()
    assert [skill.skill_id for skill in loader.select_for_signals(set(), explicit_skill_id="xss")] == ["xss"]


def test_manual_only_skill_requires_explicit_selection(tmp_path) -> None:
    path = tmp_path / "sqli.md"
    path.write_text(
        "---\nskill_id: sqli\nversion: 0.1.0\nvulnerability_name: SQL injection\n"
        "vulnerability_type: SQL_INJECTION\napplicable_technologies: [SQL]\n"
        "references: [https://owasp.org/www-community/attacks/SQL_Injection]\n"
        "selection: {manual_only: true}\n---\n# SQL injection\n",
        encoding="utf-8",
    )
    loader = SkillLoader(tmp_path)
    assert loader.load_all()[0].skill_id == "sqli"
    assert loader.select_for_signals({"sql_operation"}) == ()
    assert loader.select_for_signals(set(), explicit_skill_id="sqli")[0].skill_id == "sqli"


def test_manual_only_cannot_mix_with_automatic_rules() -> None:
    with pytest.raises(ValueError):
        SkillSelectionRules(manual_only=True, require_any=("sql_operation",))


def test_skill_loader_rejects_duplicate_metadata_and_mismatched_filename(tmp_path) -> None:
    duplicate = tmp_path / "idor.md"
    duplicate.write_text(
        "---\nskill_id: idor\nskill_id: xss\nversion: 0.1.0\n"
        "vulnerability_name: Test\nvulnerability_type: IDOR_BOLA\n"
        "applicable_technologies: [Python]\nreferences: [https://example.test]\n"
        "selection: {require_any: [api_route]}\n---\nBody\n",
        encoding="utf-8",
    )
    with pytest.raises(SkillLoaderError):
        SkillLoader(tmp_path).load_all()

    duplicate.write_text(
        "---\nskill_id: ssrf\nversion: 0.1.0\nvulnerability_name: Test\n"
        "vulnerability_type: SSRF\napplicable_technologies: [Python]\n"
        "references: [https://example.test]\nselection: {require_any: [url_input]}\n---\nBody\n",
        encoding="utf-8",
    )
    with pytest.raises(SkillLoaderError):
        SkillLoader(tmp_path).load_all()


def test_skill_path_cannot_escape_skill_directory(tmp_path) -> None:
    with pytest.raises(SkillLoaderError):
        SkillLoader(tmp_path).load("../outside")


def test_skill_loader_accepts_windows_crlf_front_matter(tmp_path) -> None:
    path = tmp_path / "xss.md"
    path.write_text(
        "---\r\nskill_id: xss\r\nversion: 0.1.0\r\nvulnerability_name: XSS\r\n"
        "vulnerability_type: XSS\r\napplicable_technologies: [JavaScript]\r\n"
        "references: [https://example.test/reference]\r\n"
        "selection: {require_any: [html_sink]}\r\n---\r\n# Body\r\n",
        encoding="utf-8",
        newline="",
    )
    skill = SkillLoader(tmp_path).load("xss")
    assert skill.instructions == "# Body"
