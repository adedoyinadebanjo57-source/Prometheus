# SPDX-License-Identifier: AGPL-3.0-only
"""Offline provisional extraction metrics; expectations never enter a prompt."""

from __future__ import annotations

import argparse
import json
import statistics
import time
from pathlib import Path
from urllib.parse import urljoin

from prometheus.config import load_program_config
from prometheus.database import Database
from prometheus.scope import create_run_snapshot
from prometheus.storage import ArtifactStore
from prometheus.intelligence.target import TargetIntelligenceBuilder


def evaluate(output: Path) -> dict:
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    root = Path(__file__).resolve().parents[2]
    public = json.loads((root / "tests/fixtures/intelligence_inputs.json").read_text())["cases"]
    private = json.loads((root / "tests/fixtures/intelligence_expectations.json").read_text())["cases"]
    snapshot = create_run_snapshot(load_program_config(root / "config/programs/example-program.yaml"))
    true_positive = false_positive = false_negative = duplicates = 0
    provenance_valid = provenance_total = normalized_valid = normalized_total = 0
    rows = []
    with Database(output / "development.sqlite3") as db:
        for case in public:
            run = db.create_run(snapshot)
            data_root = output / "evidence"
            store = ArtifactStore(data_root, snapshot.program.program_id, run)
            raw = json.dumps(case["body"]).encode()
            path, digest = store.save_raw(raw, "application/json")
            source = urljoin("https://app.example.test", case["source"])
            db.save_artifact(
                run_id=run,
                scope_hash=snapshot.scope_hash,
                request_id=None,
                content_hash=digest,
                storage_path=path,
                media_type="application/json",
                size_bytes=len(raw),
                source_url=source,
                normalized_url=source,
                parent_artifact_id=None,
                discovery_method="owned_synthetic",
                depth=0,
            )
            with db.transaction() as con:
                for i, target in enumerate(case["targets"]):
                    url = urljoin("https://app.example.test", target)
                    con.execute(
                        "INSERT INTO requests(request_id,run_id,scope_hash,method,url,normalized_url,"
                        "hostname,status_code,scope_decision,started_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                        (
                            run + "-" + str(i),
                            run,
                            snapshot.scope_hash,
                            "GET",
                            url,
                            url,
                            "app.example.test",
                            200,
                            "allowed",
                            "2026-12-10T00:00:00Z",
                        ),
                    )
            before = time.perf_counter()
            dossier = TargetIntelligenceBuilder(db, data_root=data_root).build(run)
            elapsed = (time.perf_counter() - before) * 1000
            expected = private[case["id"]]["flows"]
            actual = len(dossier.identifier_flows)
            true_positive += min(actual, expected)
            false_positive += max(0, actual - expected)
            false_negative += max(0, expected - actual)
            semantic = {
                (r.kind, r.from_endpoint, r.to_endpoint, r.identifier_name, r.correlation_method)
                for r in dossier.relationships
            }
            duplicates += len(dossier.relationships) - len(semantic)
            for obs in dossier.observations:
                provenance_total += 1
                provenance_valid += int(obs.source.run_id == run and obs.source.scope_hash == snapshot.scope_hash)
                normalized_total += 1
                normalized_valid += int("?" not in obs.url and "#" not in obs.url)
            rows.append(
                {
                    "case_id": case["id"],
                    "expected_flows": expected,
                    "actual_flows": actual,
                    "elapsed_ms": elapsed,
                    "context_chars": len(json.dumps(dossier.to_review_context())),
                }
            )
    report = dict(
        evaluation="author-draft deterministic development rubric; not independent or vulnerability-detection validation",
        cases=len(rows),
        passed=sum(r["expected_flows"] == r["actual_flows"] for r in rows),
        true_positive=true_positive,
        false_positive=false_positive,
        false_negative=false_negative,
        relationship_precision=true_positive / (true_positive + false_positive)
        if true_positive + false_positive
        else None,
        relationship_recall=true_positive / (true_positive + false_negative)
        if true_positive + false_negative
        else None,
        false_positive_case_rate=sum(r["actual_flows"] > r["expected_flows"] for r in rows) / len(rows),
        duplicate_relationships=duplicates,
        provenance_references_valid=provenance_valid,
        provenance_references_checked=provenance_total,
        endpoint_normalizations_valid=normalized_valid,
        endpoint_normalizations_checked=normalized_total,
        context_budget_passed=sum(r["context_chars"] <= 3500 for r in rows),
        latency_median_ms=statistics.median(r["elapsed_ms"] for r in rows),
        latency_max_ms=max(r["elapsed_ms"] for r in rows),
        results=rows,
    )
    (output / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    print(json.dumps(evaluate(parser.parse_args().output), indent=2))
