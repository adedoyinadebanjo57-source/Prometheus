# SPDX-License-Identifier: AGPL-3.0-only
"""Host-native bundle entry point (Linux primary; Windows compatibility)."""

from __future__ import annotations

import os
import sys
from pathlib import Path


def main() -> None:
    # Keep configuration and local state next to the executable, regardless of
    # the caller's current directory (Linux and secondary Windows bundles).
    if getattr(sys, "frozen", False):
        os.chdir(Path(sys.executable).resolve().parent)

    from prometheus.cli import run

    run()


if __name__ == "__main__":
    main()
