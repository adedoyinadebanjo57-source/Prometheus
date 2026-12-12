#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
repo="${1:-$(cd -- "$script_dir/../.." && pwd -P)}"
if (( $# )); then shift; fi
python_command="${PROMETHEUS_QA_PYTHON:-python3}"
exec "$python_command" -B "$script_dir/kali_install_check.py" "$repo" "$@"
