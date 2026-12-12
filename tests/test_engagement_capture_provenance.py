# SPDX-License-Identifier: AGPL-3.0-only
"""Captured HTTP metadata retains canonical evidence links without fixture injection."""

import hashlib

import httpx
import pytest

from prometheus.engagement_ops.state import EngagementStore
from prometheus.evidence import EvidenceLedger, EvidenceRecord
from tests.test_crawler import make_crawler, run_crawl


@pytest.mark.parametrize("association", ["artifact", "request", "both"])
def test_captured_response_evidence_reaches_normalized_observation(tmp_path, association):
    calls = []
    body = b"<html><body>Owned recorded response</body></html>"

    def handler(request):
        calls.append(request.url.path)
        if request.url.path == "/robots.txt":
            return httpx.Response(200, headers={"content-type": "text/plain"}, text="User-agent: *\nAllow: /\n")
        return httpx.Response(200, headers={"content-type": "text/html"}, content=body)

    crawler, db = make_crawler(tmp_path, handler)
    try:
        capture = run_crawl(crawler, "https://app.example.test/search?q=owned")
        with db.transaction() as c:
            row = c.execute(
                """SELECT a.artifact_id,a.content_hash,p.request_id FROM artifacts a
                JOIN artifact_provenance p ON p.artifact_id=a.artifact_id AND p.run_id=a.run_id
                WHERE a.run_id=? AND a.media_type LIKE 'text/html%' """,
                (capture.run_id,),
            ).fetchone()
        assert row is not None
        record = EvidenceRecord(
            run_id=capture.run_id,
            scope_hash=crawler.snapshot.scope_hash,
            kind="source_file" if association != "request" else "http_response",
            epistemic_state="observed",
            source_reference="synthetic captured response",
            capture_method="mocked_http_capture",
            source_artifact_id=row["artifact_id"] if association != "request" else None,
            artifact_hash=row["content_hash"] if association != "request" else None,
            request_id=row["request_id"] if association != "artifact" else None,
            content_hash=hashlib.sha256(body).hexdigest(),
        )
        EvidenceLedger(db).add(record, source_bytes=body if association != "request" else None)
        before = list(calls)
        store = EngagementStore(db, crawler.snapshot)
        view = store.refresh(capture.run_id)
        observed = [
            o for o in view.observations if o["source"].startswith("requests:") and o.get("content_type") == "text/html"
        ]
        assert len(observed) == 1 and observed[0]["evidence_ids"] == [record.evidence_id]
        assert observed[0]["endpoint_id"] in {e["id"] for e in view.endpoints}
        assert store.refresh(capture.run_id).state_hash == view.state_hash
        assert calls == before
        with db.transaction() as c:
            assert not c.execute("PRAGMA foreign_key_check").fetchall()
    finally:
        db.close()
