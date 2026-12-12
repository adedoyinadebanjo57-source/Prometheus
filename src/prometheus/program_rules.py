# SPDX-License-Identifier: AGPL-3.0-only
"""Preserve and verify operator-supplied written program rules locally."""

from __future__ import annotations

import hashlib
import os
from datetime import UTC, datetime
from pathlib import Path

from prometheus.config import ProgramConfig, ProgramRuleSource


def rules_store() -> Path:
    home = Path(os.environ.get("PROMETHEUS_HOME") or Path.cwd()).expanduser()
    return home / "state" / "program_rules"


def _stored_path(digest: str) -> Path:
    return rules_store() / f"{digest}.rules"


def verify_rules_source(program: ProgramConfig) -> None:
    """Block a sourced profile when its local immutable copy is unavailable/changed."""
    record = program.rules_source
    if record is None:
        return
    path = _stored_path(record.sha256)
    if path.is_symlink() or not path.is_file():
        raise ValueError("rules source is missing or changed; review and reattach it")
    payload = path.read_bytes()
    if len(payload) != record.size_bytes or hashlib.sha256(payload).hexdigest() != record.sha256:
        raise ValueError("rules source is missing or changed; review and reattach it")


def attach_rules_source(
    program: ProgramConfig,
    file: Path,
    *,
    source_url: str,
    version: str,
) -> ProgramConfig:
    """Attach a local source copy without deriving or expanding any test permission."""
    if program.rules_source is not None:
        raise ValueError("this profile already has an attached rules source")
    if program.authorization_reference != source_url:
        raise ValueError("rules source URL must match the profile authorization reference")
    file = Path(file)
    if (
        file.is_symlink()
        or not file.is_file()
        or file.suffix.lower()
        not in {
            ".txt",
            ".md",
            ".html",
            ".htm",
            ".json",
        }
    ):
        raise ValueError("rules source must be a local TXT, Markdown, HTML, or JSON file")
    if not 1 <= file.stat().st_size <= 2_000_000:
        raise ValueError("rules source must be 1 to 2,000,000 bytes")
    payload = file.read_bytes()
    try:
        content = payload.decode("utf-8")
    except UnicodeError as exc:
        raise ValueError("rules source must be UTF-8 text") from exc
    if "\x00" in content:
        raise ValueError("rules source cannot contain NUL bytes")
    digest = hashlib.sha256(payload).hexdigest()
    record = ProgramRuleSource(
        source_url=source_url,
        version=version,
        sha256=digest,
        size_bytes=len(payload),
        captured_at=datetime.now(UTC).isoformat(),
    )
    updated = ProgramConfig.model_validate(
        {
            **program.model_dump(mode="json"),
            "rules_source": record.model_dump(mode="json"),
        }
    )
    store = rules_store()
    store.mkdir(parents=True, exist_ok=True)
    if store.is_symlink():
        raise ValueError("rules source store cannot be a symbolic link")
    destination = _stored_path(digest)
    if destination.exists():
        verify_rules_source(updated)
    else:
        try:
            with destination.open("xb") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException:
            destination.unlink(missing_ok=True)
            raise
    return updated
