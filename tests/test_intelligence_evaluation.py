# SPDX-License-Identifier: AGPL-3.0-only
"""Provisional extraction rubric kept separate from all model-visible inputs."""

import json
from pathlib import Path
from urllib.parse import urljoin

import pytest

from tests.test_intelligence_evidence import artifact, intelligence, request  # noqa: F401 - pytest fixtures

ROOT = Path(__file__).parent / "fixtures"
CASES = json.loads((ROOT / "intelligence_inputs.json").read_text())["cases"]
EXPECTED = json.loads((ROOT / "intelligence_expectations.json").read_text())["cases"]


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_development_relationship_rubric(intelligence, case):
    db, snapshot, run, builder = intelligence
    source = urljoin("https://app.example.test", case["source"])
    artifact(db, snapshot, run, builder, source, case["body"])
    for i, target in enumerate(case["targets"]):
        request(db, snapshot, run, str(i), urljoin("https://app.example.test", target))
    dossier = builder.build(run)
    expected = EXPECTED[case["id"]]
    assert len(dossier.identifier_flows) == expected["flows"]
    if expected["flows"]:
        assert {f.confidence for f in dossier.identifier_flows} == {expected["confidence"]}
    assert len({r.relationship_id for r in dossier.relationships}) == len(dossier.relationships)
    assert all(f.epistemic_state == "inferred" for f in dossier.identifier_flows)
    assert "owned-secret" not in dossier.model_dump_json()
