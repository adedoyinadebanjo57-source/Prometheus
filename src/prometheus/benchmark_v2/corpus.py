# SPDX-License-Identifier: AGPL-3.0-only
"""Hashed corpus loading with model-visible cases separated from private labels."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from prometheus.benchmark_v2.leakage import audit_prompt, near_duplicate_pairs
from prometheus.benchmark_v2.models import Case, Label


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_json(path: Path):
    """Do not accept duplicate keys in any corpus boundary."""

    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("Duplicate corpus JSON key")
            value[key] = item
        return value

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)


def safe_file(root: Path, name: str) -> Path:
    """Only regular files below the selected corpus root; never traverse symlinks."""
    candidate = root / Path(name)
    if Path(name).is_absolute() or ".." in Path(name).parts:
        raise ValueError("Corpus path escapes its root")
    if any(p.is_symlink() for p in [candidate, *candidate.parents] if p != root.parent):
        raise ValueError("Corpus symlinks are not accepted")
    if not candidate.is_file() or not candidate.resolve().is_relative_to(root.resolve()):
        raise ValueError("Corpus input is missing or outside its root")
    if candidate.stat().st_size > 2_000_000:
        raise ValueError("Corpus file exceeds its bound")
    return candidate


@dataclass(frozen=True)
class Dataset:
    root: Path
    manifest: dict
    manifest_hash: str
    cases: tuple[Case, ...]
    metadata: dict

    def select(self, split: str) -> tuple[Case, ...]:
        if split not in {"development", "validation", "holdout", "all"}:
            raise ValueError("Unknown benchmark split")
        return tuple(c for c in self.cases if split == "all" or self.metadata[c.case_id]["split"] == split)


def load_dataset(root: Path | str) -> Dataset:
    """Validate versions, all file hashes, disjoint families and public inputs."""
    root = Path(root).absolute()
    manifest = read_json(safe_file(root, "manifest.json"))
    if manifest.get("version") != "2.0" or not 1 <= len(manifest.get("cases", [])) <= 200:
        raise ValueError("Unsupported or oversized corpus manifest")
    for name, expected in manifest["files"].items():
        if sha(safe_file(root, name)) != expected:
            raise ValueError("Corpus file hash changed")
    metadata = read_json(safe_file(root, "metadata.json"))
    cases = tuple(
        Case.model_validate(read_json(safe_file(root, f"cases/{case_id}.json"))) for case_id in manifest["cases"]
    )
    if len({c.case_id for c in cases}) != len(cases) or set(metadata) != {c.case_id for c in cases}:
        raise ValueError("Corpus identities/metadata differ")
    families = {}
    for case_id, case in zip(manifest["cases"], cases, strict=True):
        if case_id != case.case_id:
            raise ValueError("Case filename/identity mismatch")
        if f"cases/{case_id}.json" not in manifest["files"]:
            raise ValueError("Case is not hashed")
        meta = metadata[case_id]
        if meta["split"] not in {"development", "validation", "holdout"}:
            raise ValueError("Unknown corpus split")
        families.setdefault(meta["family"], set()).add(meta["split"])
        audit_prompt([{"role": "user", "content": case.model_dump_json()}])
    if any(len(splits) != 1 for splits in families.values()):
        raise ValueError("Related family crosses benchmark splits")
    if near_duplicate_pairs(cases, metadata):
        raise ValueError("Near-identical evidence crosses benchmark splits")
    for required in ["metadata.json", "labels.draft.json", "reference.md"]:
        if required not in manifest["files"]:
            raise ValueError("Required corpus component is not hashed")
    audit_prompt([{"role": "user", "content": safe_file(root, "reference.md").read_text(encoding="utf-8")}])
    return Dataset(root, manifest, sha(root / "manifest.json"), cases, metadata)


def load_labels(dataset: Dataset) -> dict[str, Label]:
    """Scorer-only interface: model runners do not call this during inference."""
    path = safe_file(dataset.root, "labels.draft.json")
    if sha(path) != dataset.manifest["files"]["labels.draft.json"]:
        raise ValueError("Labels changed after corpus loading")
    raw = read_json(path)
    labels = {key: Label.model_validate(value) for key, value in raw.items()}
    if set(labels) != {c.case_id for c in dataset.cases}:
        raise ValueError("Labels do not cover the exact corpus")
    for case in dataset.cases:
        if not set(labels[case.case_id].required_observations) <= {o.id for o in case.observations}:
            raise ValueError("Ground truth references absent evidence")
    return labels
