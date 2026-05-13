#!/usr/bin/env bash
set -euo pipefail

ROOT="${HOLMES_ROOT:-/home/yoonkeun/SIGMA/HOLMES}"
RAW_EVENTS="${HOLMES_THEIA_REDUCED_JSONL:-$ROOT/tmp/theia_6r.reduced.v2.jsonl}"
CANONICAL_EVENTS="${1:-${HOLMES_THEIA_CANONICAL_JSONL:-$ROOT/tmp/theia_6r.canonical.jsonl}}"
OUT="${2:-$ROOT/tmp/theia_canonical_full_summary}"
RULES="${HOLMES_THEIA_RULES:-$ROOT/rules/darpa_tc_e3_rules.yaml}"
DEBUG_DIR="$OUT/debug"
PROGRESS_JSON="$DEBUG_DIR/progress.json"

WARMSTART_DIR="${HOLMES_MAGIC_OPERATIONAL_WARMSTART_DIR:-$ROOT/tmp/magic_seed_refresh_operational_20260501_050000/seed_bank_norm}"
OPERATIONAL_WARMSTART_DEFAULT="$WARMSTART_DIR/operational_focus.jsonl"

export PYTHONPATH="$ROOT"
export HOLMES_MAGIC_ENABLE="${HOLMES_MAGIC_ENABLE:-1}"
export HOLMES_MAGIC_MODE="${HOLMES_MAGIC_MODE:-operational_focus}"
export HOLMES_MAGIC_OPERATIONAL_WARMSTART_JSONL="${HOLMES_MAGIC_OPERATIONAL_WARMSTART_JSONL:-$OPERATIONAL_WARMSTART_DEFAULT}"
export HOLMES_MAGIC_LOCAL_SUBGRAPH_WARMSTART_STRICT_KEYS="${HOLMES_MAGIC_LOCAL_SUBGRAPH_WARMSTART_STRICT_KEYS:-1}"
export HOLMES_MAGIC_AUX_INCLUDE_FAMILIES="${HOLMES_MAGIC_AUX_INCLUDE_FAMILIES:-network,service,exfil}"
export HOLMES_MAGIC_AUX_TOP_K="${HOLMES_MAGIC_AUX_TOP_K:-20}"
export HOLMES_MAGIC_AUX_ALERT_THRESHOLD="${HOLMES_MAGIC_AUX_ALERT_THRESHOLD:-0.0}"
export HOLMES_SUMMARY_LITE=1
export HOLMES_MATCHER_BATCH_PRECOMPUTE="${HOLMES_MATCHER_BATCH_PRECOMPUTE:-1}"
export HOLMES_STORE_RUNTIME_EDGES="${HOLMES_STORE_RUNTIME_EDGES:-0}"

mkdir -p "$DEBUG_DIR"

write_canonical_progress() {
  local phase="$1"
  local canonical_bytes=0
  local raw_bytes=0
  if [[ -e "$CANONICAL_EVENTS" ]]; then
    canonical_bytes="$(stat -c '%s' "$CANONICAL_EVENTS" 2>/dev/null || echo 0)"
  fi
  if [[ -e "$RAW_EVENTS" ]]; then
    raw_bytes="$(stat -c '%s' "$RAW_EVENTS" 2>/dev/null || echo 0)"
  fi
  python - "$PROGRESS_JSON" "$phase" "$raw_bytes" "$canonical_bytes" "$RAW_EVENTS" "$CANONICAL_EVENTS" <<'PY'
from __future__ import annotations

import json
from pathlib import Path
import sys

path = Path(sys.argv[1])
raw_bytes = int(sys.argv[3])
canonical_bytes = int(sys.argv[4])
payload = {
    "phase": sys.argv[2],
    "raw_path": sys.argv[5],
    "canonical_path": sys.argv[6],
    "raw_bytes": raw_bytes,
    "canonical_bytes": canonical_bytes,
}
if raw_bytes > 0:
    payload["canonical_vs_raw_pct"] = round((canonical_bytes / raw_bytes) * 100.0, 4)
path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
PY
}

if [[ ! -s "$CANONICAL_EVENTS" ]]; then
  echo "Canonical input missing; building $CANONICAL_EVENTS from $RAW_EVENTS"
  write_canonical_progress "canonicalizing"
  (
    while true; do
      write_canonical_progress "canonicalizing"
      sleep "${HOLMES_CANONICAL_PROGRESS_INTERVAL:-10}"
    done
  ) &
  progress_pid="$!"
  trap 'kill "$progress_pid" 2>/dev/null || true' EXIT
  python "$ROOT/scripts/normalize_to_holmes_intermediate.py" "$RAW_EVENTS" "$CANONICAL_EVENTS"
  kill "$progress_pid" 2>/dev/null || true
  trap - EXIT
  write_canonical_progress "canonical_complete"
fi

echo "Running HOLMES full-summary on $CANONICAL_EVENTS"
cmd=(
  python -m engine.cli.run_pipeline
  --events "$CANONICAL_EVENTS"
  --rules "$RULES"
  --out "$OUT"
  --output-mode full-summary
  --matcher-workers "${HOLMES_MATCHER_WORKERS:-1}"
  --matcher-batch-size "${HOLMES_MATCHER_BATCH_SIZE:-256}"
  --max-pending-matches "${HOLMES_MAX_PENDING_MATCHES:-20000}"
  --max-active-matches "${HOLMES_MAX_ACTIVE_MATCHES:-2000}"
  --max-hsg-edges "${HOLMES_MAX_HSG_EDGES:-300000}"
  --max-graph-path-edges "${HOLMES_MAX_GRAPH_PATH_EDGES:-2000}"
  --apt-alert-threshold "${HOLMES_THEIA_APT_ALERT_THRESHOLD:-7.0}"
)

if [[ "${HOLMES_THEIA_USE_ONLINE_PREREQ:-0}" =~ ^(1|true|TRUE|yes|YES|on|ON)$ ]]; then
  cmd+=(--use-online-prereq)
fi

"${cmd[@]}"

python - "$OUT" <<'PY'
from __future__ import annotations

import json
from pathlib import Path
import sys

out = Path(sys.argv[1])
summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
print(
    json.dumps(
        {
            "summary": str(out / "summary.json"),
            "events": summary.get("events"),
            "matches": summary.get("matches"),
            "top_scenarios": len(summary.get("top_scenarios") or []),
            "alerts": (summary.get("alerts") or {}).get("count"),
            "alert_explanation": summary.get("alert_explanation"),
        },
        ensure_ascii=True,
        indent=2,
    )
)
PY
