# SPDX-License-Identifier: AGPL-3.0-only
"""Crash-safe immutable experiment identity and append-only per-case receipts."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path

from prometheus.benchmark_v2.models import CaseAttempt
from prometheus.engagement_ops.state import digest, now


def atomic_json(path: Path, value: dict) -> None:
    if path.is_symlink():
        raise ValueError("Experiment path is a symlink")
    with tempfile.NamedTemporaryFile(
        mode="w", dir=path.parent, encoding="utf-8", delete=False, suffix=".tmp"
    ) as handle:
        json.dump(value, handle, indent=2)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
        temp = Path(handle.name)
    os.replace(temp, path)


class Experiment:
    """A run never silently retries completed, failed or uncertain attempts."""

    def __init__(self, root: Path, identity: dict, records: dict):
        self.root, self.identity, self.records = root, identity, records

    @property
    def completed(self) -> set[str]:
        return set(self.records)

    @classmethod
    def create(cls, root: Path | str, identity: dict) -> Experiment:
        root = Path(root).absolute()
        if root.exists() or root.is_symlink():
            raise ValueError("Choose a new run directory or explicitly resume")
        if any(p.is_symlink() for p in root.parents):
            raise ValueError("Experiment parent is a symlink")
        root.mkdir(parents=True)
        (root / "results").mkdir()
        with (root / "identity.json").open("x", encoding="utf-8") as f:
            json.dump(identity, f, sort_keys=True, indent=2)
        atomic_json(
            root / "state.json",
            {"identity_hash": digest(identity), "started_at": now(), "status": "incomplete", "result_hashes": {}},
        )
        return cls(root, identity, {})

    @classmethod
    def resume(cls, root: Path | str, identity: dict, *, read_only: bool = False) -> Experiment:
        root = Path(root).absolute()
        if root.is_symlink() or any(p.is_symlink() for p in root.parents):
            raise ValueError("Experiment path is a symlink")
        if json.loads((root / "identity.json").read_text()) != identity:
            raise ValueError("Run identity changed; do not mix experiments")
        state = json.loads((root / "state.json").read_text())
        records = {}
        if state["identity_hash"] != digest(identity):
            raise ValueError("Experiment identity digest changed")
        # A crash between durable result and state update is recoverable by its
        # embedded content digest. A partial/edited result is never accepted.
        for path in (root / "results").glob("*.json"):
            if path.is_symlink() or path.stat().st_size > 100000:
                raise ValueError("Invalid experiment result file")
            value = json.loads(path.read_text(encoding="utf-8"))
            key = path.stem
            embedded = value.pop("record_hash", None)
            if (
                value.get("case_id") != key
                or embedded != digest(value)
                or value.get("identity_hash") != digest(identity)
            ):
                raise ValueError("Result content/provenance changed")
            CaseAttempt.model_validate(value)
            if key not in identity["selected_cases"]:
                raise ValueError("Result is outside selected experiment cases")
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
            if key in state["result_hashes"] and state["result_hashes"][key] != actual:
                raise ValueError("Recorded result was modified")
            records[key] = {**value, "record_hash": embedded}
        if not set(state["result_hashes"]) <= set(records):
            raise ValueError("A completed result is missing")
        run = cls(root, identity, records)
        if not read_only:
            run.finish("incomplete", "Resumed matching immutable identity")
        return run

    def record(self, case_id: str, value: dict) -> None:
        if not re.fullmatch(r"C_[0-9a-f]{12}", case_id) or case_id not in self.identity["selected_cases"]:
            raise ValueError("Result case identity is invalid")
        if case_id in self.records:
            raise ValueError("A durable attempt already exists; do not overwrite it")
        if value.get("status") not in {
            "completed",
            "timeout",
            "schema_invalid",
            "model_error",
            "leakage_blocked",
            "cleanup_error",
            "cancelled",
        }:
            raise ValueError("Unknown case result status")
        row = CaseAttempt.model_validate(
            {**value, "case_id": case_id, "identity_hash": digest(self.identity), "recorded_at": now()}
        ).model_dump(mode="json")
        row["record_hash"] = digest(row)
        path = self.root / "results" / f"{case_id}.json"
        with path.open("x", encoding="utf-8") as f:
            json.dump(row, f, sort_keys=True, indent=2)
            f.flush()
            os.fsync(f.fileno())
        self.records[case_id] = row
        self.finish("incomplete", "Case attempt persisted")

    def finish(self, status: str, reason: str, **metadata) -> None:
        if status not in {"incomplete", "completed", "failed", "cancelled"}:
            raise ValueError("Unknown experiment status")
        state = json.loads((self.root / "state.json").read_text())
        state.update(
            status=status,
            reason=reason,
            updated_at=now(),
            **metadata,
            result_hashes={
                key: hashlib.sha256((self.root / "results" / f"{key}.json").read_bytes()).hexdigest()
                for key in self.records
            },
        )
        atomic_json(self.root / "state.json", state)
