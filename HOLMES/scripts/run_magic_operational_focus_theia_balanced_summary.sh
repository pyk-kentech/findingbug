#!/usr/bin/env bash
set -euo pipefail

ROOT="/home/yoonkeun/SIGMA/HOLMES"
RAW_EVENTS="${HOLMES_THEIA_REDUCED_JSONL:-$ROOT/tmp/theia_6r.reduced.v2.jsonl}"
EVENTS="${1:-${HOLMES_THEIA_CANONICAL_JSONL:-$ROOT/tmp/theia_6r.canonical.jsonl}}"
OUT="${2:-$ROOT/tmp/magic_operational_focus_theia_balanced_summary}"
WARMSTART_DIR="${HOLMES_MAGIC_OPERATIONAL_WARMSTART_DIR:-$ROOT/tmp/magic_seed_refresh_operational_20260501_050000/seed_bank_norm}"
OPERATIONAL_WARMSTART_DEFAULT="$WARMSTART_DIR/operational_focus.jsonl"

export PYTHONPATH="$ROOT"
export HOLMES_MAGIC_ENABLE=1
export HOLMES_MAGIC_MODE=operational_focus
export HOLMES_MAGIC_OPERATIONAL_WARMSTART_JSONL="${HOLMES_MAGIC_OPERATIONAL_WARMSTART_JSONL:-$OPERATIONAL_WARMSTART_DEFAULT}"
export HOLMES_MAGIC_LOCAL_SUBGRAPH_WARMSTART_STRICT_KEYS="${HOLMES_MAGIC_LOCAL_SUBGRAPH_WARMSTART_STRICT_KEYS:-1}"
export HOLMES_SUMMARY_LITE=1

if [[ ! -s "$EVENTS" ]]; then
  python "$ROOT/scripts/normalize_to_holmes_intermediate.py" "$RAW_EVENTS" "$EVENTS"
fi

python -m engine.cli.run_pipeline \
  --events "$EVENTS" \
  --rules "$ROOT/rules/darpa_tc_e3_rules.yaml" \
  --out "$OUT" \
  --output-mode full-summary \
  --matcher-workers 1 \
  --matcher-batch-size 256 \
  --max-pending-matches 20000 \
  --max-active-matches 2000 \
  --max-hsg-edges 300000 \
  --max-graph-path-edges 2000 \
  --use-online-prereq
