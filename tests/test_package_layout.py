# SPDX-License-Identifier: AGPL-3.0-only
"""Consolidated packages keep their historical import paths working."""

import importlib
import pathlib

import pytest

MOVED = {
    # native
    "prometheus.native_broker": "prometheus.native.broker",
    "prometheus.native_cli": "prometheus.native.cli",
    "prometheus.native_config": "prometheus.native.config",
    "prometheus.native_host": "prometheus.native.host",
    "prometheus.native_host_entry": "prometheus.native.host_entry",
    "prometheus.native_installation": "prometheus.native.installation",
    "prometheus.native_inventory": "prometheus.native.inventory",
    "prometheus.native_parsers": "prometheus.native.parsers",
    "prometheus.native_system": "prometheus.native.system",
    "prometheus.native_tools": "prometheus.native.tools",
    # knowledge_base
    "prometheus.knowledge_classification_store": "prometheus.knowledge_base.classification_store",
    "prometheus.knowledge_classifier": "prometheus.knowledge_base.classifier",
    "prometheus.knowledge_cli": "prometheus.knowledge_base.cli",
    "prometheus.knowledge_eval_cli": "prometheus.knowledge_base.eval_cli",
    "prometheus.knowledge_evaluation": "prometheus.knowledge_base.evaluation",
    "prometheus.knowledge_extraction": "prometheus.knowledge_base.extraction",
    "prometheus.knowledge_models": "prometheus.knowledge_base.models",
    "prometheus.knowledge_qa": "prometheus.knowledge_base.qa",
    "prometheus.knowledge_taxonomy": "prometheus.knowledge_base.taxonomy",
    "prometheus.knowledge_url": "prometheus.knowledge_base.url",
    # intelligence
    "prometheus.intelligence_correlation": "prometheus.intelligence.correlation",
    "prometheus.intelligence_records": "prometheus.intelligence.records",
    "prometheus.intelligence_sources": "prometheus.intelligence.sources",
    "prometheus.target_intelligence": "prometheus.intelligence.target",
    # skill_ops
    "prometheus.skill_audit": "prometheus.skill_ops.audit",
    "prometheus.skill_cli": "prometheus.skill_ops.cli",
    "prometheus.skill_history": "prometheus.skill_ops.history",
    "prometheus.skill_intelligence": "prometheus.skill_ops.intelligence",
    "prometheus.skill_retrieval": "prometheus.skill_ops.retrieval",
    "prometheus.skill_review": "prometheus.skill_ops.review",
    "prometheus.skill_schema": "prometheus.skill_ops.schema",
    # mcp_tools
    "prometheus.mcp_adapters": "prometheus.mcp_tools.adapters",
    "prometheus.mcp_caido_cli": "prometheus.mcp_tools.caido_cli",
    "prometheus.mcp_gateway": "prometheus.mcp_tools.gateway",
    "prometheus.mcp_launch": "prometheus.mcp_tools.launch",
    "prometheus.mcp_models": "prometheus.mcp_tools.models",
    # investigation_flow
    "prometheus.investigation_cli": "prometheus.investigation_flow.cli",
    "prometheus.investigation_compatibility": "prometheus.investigation_flow.compatibility",
    "prometheus.investigation_models": "prometheus.investigation_flow.models",
    "prometheus.investigation_planning": "prometheus.investigation_flow.planning",
    "prometheus.investigation_reconcile": "prometheus.investigation_flow.reconcile",
    # engagement_ops
    "prometheus.engagement_cli": "prometheus.engagement_ops.cli",
    "prometheus.engagement_journal": "prometheus.engagement_ops.journal",
    "prometheus.engagement_loop": "prometheus.engagement_ops.loop",
    "prometheus.engagement_planner": "prometheus.engagement_ops.planner",
    "prometheus.engagement_profile_cli": "prometheus.engagement_ops.profile_cli",
    "prometheus.engagement_schema": "prometheus.engagement_ops.schema",
    "prometheus.engagement_state": "prometheus.engagement_ops.state",
}


@pytest.mark.parametrize(("old", "new"), sorted(MOVED.items()))
def test_historical_path_is_the_same_module_object(old: str, new: str):
    historical = importlib.import_module(old)
    current = importlib.import_module(new)
    assert historical is current


def test_attribute_writes_through_a_shim_reach_the_implementation(monkeypatch):
    import prometheus.engagement_state as historical

    monkeypatch.setattr(historical, "now", lambda: "sentinel")
    import prometheus.engagement_ops.state as current

    assert current.now() == "sentinel"


def test_every_shim_exists_and_aliases_one_module():
    package = pathlib.Path(importlib.import_module("prometheus").__file__).parent
    for old in MOVED:
        name = old.rsplit(".", 1)[1]
        shim = package / f"{name}.py"
        assert shim.is_file(), f"{name}.py must stay importable as a compatibility shim"
        assert shim.read_text(encoding="utf-8").count("sys.modules[__name__]") == 1
