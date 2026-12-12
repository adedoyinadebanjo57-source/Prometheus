# SPDX-License-Identifier: AGPL-3.0-only
"""Retire the assessment owned by a fixture, including on exceptions."""


def stop_qa_run(db, run_id, snapshot):
    try:
        db.transition_assessment(
            run_id, snapshot, transition="stop", operator_identity_label="local-qa-operator",
            rationale="Local QA fixture finished",
        )
    except ValueError:
        # A gateway stop condition may already have retired this run.
        with db.transaction() as conn:
            row = conn.execute("SELECT status FROM runs WHERE run_id=? AND scope_hash=?",
                               (run_id, snapshot.scope_hash)).fetchone()
        if row is None or row["status"] != "stopped":
            raise
