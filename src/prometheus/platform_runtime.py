# SPDX-License-Identifier: AGPL-3.0-only
"""Host capabilities and safe, optional executable discovery."""

from __future__ import annotations

import os
import platform
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path


def os_family() -> str:
    name = platform.system().lower()
    return {"darwin": "macos"}.get(name, name)


@dataclass(frozen=True)
class PlatformInfo:
    family: str
    architecture: str
    python_version: str
    gpu_backends: tuple[str, ...]


def platform_info() -> PlatformInfo:
    # Hardware presence does not prove that an inference backend works.
    backends = ("nvidia-driver-detected",) if shutil.which("nvidia-smi") else ()
    return PlatformInfo(os_family(), platform.machine(), platform.python_version(), backends)


def discover_executable(command: str, *, root: Path | None = None) -> str | None:
    """Resolve a configured executable without invoking a shell or searching target data."""
    if not command or any(c in command for c in "\n\r\x00"):
        return None
    path = Path(command).expanduser()
    if path.is_absolute() or path.parent != Path("."):
        candidate = (root / path if root and not path.is_absolute() else path).resolve()
        if candidate.is_file() and (os.name == "nt" or os.access(candidate, os.X_OK)):
            return str(candidate)
        return None
    return shutil.which(command)


def application_root() -> Path:
    """Location for mutable source installs; override for services and packaged installs."""
    override = os.environ.get("PROMETHEUS_HOME")
    if override:
        return Path(override).expanduser().resolve()
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path.cwd()


def default_data_root() -> Path:
    """Stable application home for durable state that must not follow the working directory.

    ``PROMETHEUS_HOME`` wins; otherwise use the platform user-data location rather
    than the current directory, so a saved engagement is found from any folder.
    """
    override = os.environ.get("PROMETHEUS_HOME")
    if override:
        return Path(override).expanduser().resolve()
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    family = os_family()
    if family == "windows":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    elif family == "macos":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    return (base / "prometheus").resolve()
