# SPDX-License-Identifier: AGPL-3.0-only
"""The retained harness exercises real owned HTTP and production ledger records."""

import json
import tempfile
from pathlib import Path


def test_operator_controlled_owned_acceptance_without_mocked_http_or_model():
    from tools.qa.skill_review_e2e import run

    Path("tmp").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="operator-acceptance-", dir=Path("tmp").resolve()) as folder:
        output = Path(folder) / "result.json"
        result = run(output, operator_investigation=True)
        saved = json.loads(output.read_text(encoding="utf-8"))
        assert result["status"] == saved["status"] == "passed"
        assert saved["operator_initiated_tool_calls"] == 1 and saved["autonomous_tool_calls"] == 0
        assert saved["duplicate_action_prevented"] and saved["duplicate_reconciliation_new_records"] == 0
        assert saved["restart_persistence"] and saved["findings_verified"] == 0
        assert len(saved["evidence_ids"]) == 2 and saved["real_model"] is False
        assert saved["capability"] == "header_security_observation_v1"
