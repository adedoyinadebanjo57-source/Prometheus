# SPDX-License-Identifier: AGPL-3.0-only
"""Immutable, content-addressed artifact storage below a caller-selected root."""

from __future__ import annotations

import hashlib
from pathlib import Path


class ArtifactStore:
    """Keep raw bytes immutable and derived variants in a separate subtree."""

    def __init__(self, data_root: str | Path, program_id: str, run_id: str) -> None:
        self.root = Path(data_root).resolve()
        self.program_id = program_id
        self.run_id = run_id

    @staticmethod
    def content_hash(content: bytes) -> str:
        return hashlib.sha256(content).hexdigest()

    def save_raw(self, content: bytes, media_type: str | None) -> tuple[str, str]:
        """Return a relative path and SHA-256 digest; never overwrite different bytes."""
        digest = self.content_hash(content)
        relative = Path(self.program_id) / self.run_id / "raw" / f"{digest}.raw"
        return self._write(relative, content), digest

    def save_variant(self, artifact_hash: str, content: bytes, extension: str = ".js") -> tuple[str, str]:
        """Save a transformed copy without changing the source artifact."""
        if extension not in {".js", ".txt", ".json", ".html", ".css"}:
            raise ValueError("unsupported derived artifact extension")
        digest = self.content_hash(content)
        relative = Path(self.program_id) / self.run_id / "derived" / f"{artifact_hash}.beautified{extension}"
        return self._write(relative, content), digest

    def read(self, relative_path: str) -> bytes:
        path = self._resolve(relative_path)
        content = path.read_bytes()
        return content

    def _write(self, relative: Path, content: bytes) -> str:
        path = self._resolve(str(relative))
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with path.open("xb") as handle:
                handle.write(content)
        except FileExistsError:
            if path.read_bytes() != content:
                raise RuntimeError("content-addressed artifact path already contains different bytes") from None
        return str(relative).replace("\\", "/")

    def _resolve(self, relative: str) -> Path:
        candidate = (self.root / relative).resolve()
        if candidate != self.root and self.root not in candidate.parents:
            raise ValueError("artifact path escapes configured data root")
        return candidate
