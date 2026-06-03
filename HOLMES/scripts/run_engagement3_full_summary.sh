#!/usr/bin/env bash
set -euo pipefail

ROOT="${HOLMES_ROOT:-/home/yoonkeun/SIGMA/HOLMES}"
exec python "$ROOT/scripts/run_engagement3_full_summary.py" "$@"
