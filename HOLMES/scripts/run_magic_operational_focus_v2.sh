#!/usr/bin/env bash
set -euo pipefail

ROOT="/home/yoonkeun/SIGMA/HOLMES"
EVENTS="${1:-/home/yoonkeun/datasets/darpa_tc_e3/benchmark/trace_attack_full.jsonl}"
OUT="${2:-$ROOT/tmp/magic_operational_focus_run_v3}"
WARMSTART_DIR="${HOLMES_MAGIC_OPERATIONAL_WARMSTART_DIR:-$ROOT/tmp/magic_seed_refresh_operational_20260501_050000/seed_bank_norm}"
OPERATIONAL_WARMSTART_DEFAULT="$WARMSTART_DIR/operational_focus.jsonl"

export PYTHONPATH="$ROOT"
export HOLMES_MAGIC_ENABLE=1
export HOLMES_MAGIC_MODE=operational_focus
export HOLMES_MAGIC_OPERATIONAL_WARMSTART_JSONL="${HOLMES_MAGIC_OPERATIONAL_WARMSTART_JSONL:-$OPERATIONAL_WARMSTART_DEFAULT}"
export HOLMES_MAGIC_LOCAL_SUBGRAPH_WARMSTART_STRICT_KEYS="${HOLMES_MAGIC_LOCAL_SUBGRAPH_WARMSTART_STRICT_KEYS:-1}"

python -m engine.cli.run_pipeline \
  --events "$EVENTS" \
  --rules "$ROOT/rules/darpa_tc_e3_rules.yaml" \
  --out "$OUT" \
  --matcher-workers 1 \
  --matcher-batch-size 256 \
  --use-online-prereq
