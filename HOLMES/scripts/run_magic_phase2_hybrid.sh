#!/usr/bin/env bash
set -euo pipefail

# Research-only runner:
# - not the operational baseline
# - phase2 full-scale exfil remains unstable on 5M full TRACE

ROOT="/home/yoonkeun/SIGMA/HOLMES"
EVENTS="${1:-/home/yoonkeun/datasets/darpa_tc_e3/benchmark/trace_attack_full.jsonl}"
OUT="${2:-$ROOT/tmp/research_magic_phase2_network_exfil_eval}"
MODEL_JSON="${3:-$ROOT/tmp/magic_phase2_models/probe1m_20260501_familycheck_phase2_centroid.json}"
WARMSTART_DIR="${HOLMES_MAGIC_OPERATIONAL_WARMSTART_DIR:-$ROOT/tmp/magic_seed_refresh_operational_20260501_050000/seed_bank_norm}"
PHASE2_WARMSTART_DEFAULT="$WARMSTART_DIR/operational_focus.jsonl"

export PYTHONPATH="$ROOT"
export HOLMES_MAGIC_ENABLE=1
export HOLMES_MAGIC_MODE=phase2_embedding
export HOLMES_MAGIC_PHASE2_MODEL_JSON="$MODEL_JSON"
export HOLMES_MAGIC_PHASE2_WARMSTART_JSONL="${HOLMES_MAGIC_PHASE2_WARMSTART_JSONL:-$PHASE2_WARMSTART_DEFAULT}"
export HOLMES_MAGIC_LOCAL_SUBGRAPH_WARMSTART_STRICT_KEYS="${HOLMES_MAGIC_LOCAL_SUBGRAPH_WARMSTART_STRICT_KEYS:-1}"
export HOLMES_MAGIC_PHASE2_MIN_NORMALIZED_DISTANCE=1.05
export HOLMES_MAGIC_PHASE2_INCLUDE_FAMILIES="${HOLMES_MAGIC_PHASE2_INCLUDE_FAMILIES:-network,exfil}"
export HOLMES_MAGIC_PHASE2_MIN_NORMALIZED_DISTANCE_BY_FAMILY="${HOLMES_MAGIC_PHASE2_MIN_NORMALIZED_DISTANCE_BY_FAMILY:-network=0.95,exfil=0.95,service=0.95,recon=1.05,credential=1.0}"
export HOLMES_MAGIC_PHASE2_BYPASS_FAMILIES="${HOLMES_MAGIC_PHASE2_BYPASS_FAMILIES:-network,exfil}"
export HOLMES_MAGIC_PHASE2_SCORE_SCALE_BY_FAMILY="${HOLMES_MAGIC_PHASE2_SCORE_SCALE_BY_FAMILY:-exfil=1.35}"
export HOLMES_MAGIC_PHASE2_SEVERITY_SCALE_BY_FAMILY="${HOLMES_MAGIC_PHASE2_SEVERITY_SCALE_BY_FAMILY:-exfil=1.15}"
export HOLMES_MAGIC_DEDUP_MODE_BY_FAMILY="${HOLMES_MAGIC_DEDUP_MODE_BY_FAMILY:-network=object_only,credential=object_only,exfil=object_only}"

python -m engine.cli.run_pipeline \
  --events "$EVENTS" \
  --rules "$ROOT/rules/darpa_tc_e3_rules.yaml" \
  --out "$OUT" \
  --matcher-workers 1 \
  --matcher-batch-size 256 \
  --use-online-prereq
