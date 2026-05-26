#!/usr/bin/env bash
set -euo pipefail

ROOT="/home/yoonkeun/SIGMA/HOLMES"
DATE_TAG="${1:-$(date +%Y%m%d_%H%M%S)}"
RUN_EVAL_500K="${RUN_EVAL_500K:-1}"

FIREFOX_EVENTS="${FIREFOX_EVENTS:-$ROOT/tmp/trace_firefox_phase_50k.jsonl}"
PROBE_1M_EVENTS="${PROBE_1M_EVENTS:-$ROOT/tmp/trace_attack_1m_probe.jsonl}"
PROBE_500K_EVENTS="${PROBE_500K_EVENTS:-$ROOT/tmp/trace_attack_500k_probe.jsonl}"
RULES_PATH="${RULES_PATH:-$ROOT/rules/darpa_tc_e3_rules.yaml}"

REFRESH_ROOT="${REFRESH_ROOT:-$ROOT/tmp/magic_seed_refresh_operational_${DATE_TAG}}"
SEED_DIR="$REFRESH_ROOT/seed_bank"
LOG_DIR="$REFRESH_ROOT/seed_logs"
BUILD_DIR="$REFRESH_ROOT/builds"
EVAL_DIR="$REFRESH_ROOT/evals"

mkdir -p "$SEED_DIR" "$LOG_DIR" "$BUILD_DIR" "$EVAL_DIR"

export PYTHONPATH="$ROOT"
export HOLMES_MAGIC_ENABLE=1
export HOLMES_MAGIC_MODE=operational_focus

run_seed_build() {
  local name="$1"
  local events_path="$2"
  local out_dir="$BUILD_DIR/$name"
  local seed_log="$LOG_DIR/${name}.jsonl"

  rm -f "$seed_log"
  HOLMES_MAGIC_LOCAL_SUBGRAPH_BENIGN_SEED_LOG="$seed_log" \
    python -m engine.cli.run_pipeline \
      --events "$events_path" \
      --rules "$RULES_PATH" \
      --out "$out_dir" \
      --matcher-workers 1 \
      --matcher-batch-size 256 \
      --use-online-prereq

  if [[ ! -f "$seed_log" ]]; then
    python - "$out_dir/matches.json" "$seed_log" <<'PY'
import json
import sys
from pathlib import Path

matches_path = Path(sys.argv[1])
seed_log_path = Path(sys.argv[2])
rows = json.loads(matches_path.read_text())
seed_log_path.parent.mkdir(parents=True, exist_ok=True)
written = 0
with seed_log_path.open("w", encoding="utf-8") as fh:
    for row in rows:
        rule_id = str(row.get("rule_id", ""))
        if not rule_id.startswith("MAGIC_"):
            continue
        meta = dict(row.get("metadata") or {})
        baseline_key = meta.get("local_subgraph_baseline_key")
        feature_vector = meta.get("local_subgraph_feature_vector")
        if not baseline_key or not isinstance(feature_vector, list) or not feature_vector:
            continue
        payload = {
            "baseline_key": baseline_key,
            "feature_vector": feature_vector,
            "heuristic": meta.get("heuristic"),
            "stage": meta.get("synthetic_stage") or meta.get("heuristic_stage_seed"),
            "subject_entity": row.get("entities", [None])[0] if row.get("entities") else None,
            "object_entity": row.get("entities", [None, None])[1] if len(row.get("entities") or []) > 1 else None,
            "metadata": {
                "local_subgraph_baseline_key": baseline_key,
                "local_subgraph_feature_vector": feature_vector,
                "local_subgraph_process_family": meta.get("local_subgraph_process_family"),
                "local_subgraph_subject_image_family": meta.get("local_subgraph_subject_image_family"),
                "local_subgraph_object_risk": meta.get("local_subgraph_object_risk"),
            },
        }
        fh.write(json.dumps(payload, ensure_ascii=True) + "\n")
        written += 1
print(f"fallback_seed_log_written={written}")
PY
  fi
}

run_seed_build "firefox50k" "$FIREFOX_EVENTS"
run_seed_build "probe1m" "$PROBE_1M_EVENTS"

python "$ROOT/scripts/curate_magic_seed_bank.py" \
  --input "$LOG_DIR/firefox50k.jsonl" \
  --input "$LOG_DIR/probe1m.jsonl" \
  --out "$SEED_DIR/operational_focus.jsonl" \
  --include-prefix browser_to_shell \
  --include-prefix rare_external_connect \
  --include-prefix burst_external_transfer \
  --include-prefix external_transfer \
  --include-prefix credential_file_access \
  --include-prefix service_to_shell \
  --include-prefix generic_sensitive_file_access \
  --max-per-key 8

python "$ROOT/scripts/curate_magic_seed_bank.py" \
  --input "$LOG_DIR/firefox50k.jsonl" \
  --input "$LOG_DIR/probe1m.jsonl" \
  --out "$SEED_DIR/network_only.jsonl" \
  --include-prefix rare_external_connect \
  --max-per-key 8

python "$ROOT/scripts/curate_magic_seed_bank.py" \
  --input "$LOG_DIR/firefox50k.jsonl" \
  --input "$LOG_DIR/probe1m.jsonl" \
  --out "$SEED_DIR/credential_only.jsonl" \
  --include-prefix credential_file_access \
  --max-per-key 8

python "$ROOT/scripts/curate_magic_seed_bank.py" \
  --input "$LOG_DIR/firefox50k.jsonl" \
  --input "$LOG_DIR/probe1m.jsonl" \
  --out "$SEED_DIR/exfil_only.jsonl" \
  --include-prefix burst_external_transfer \
  --include-prefix external_transfer \
  --max-per-key 8

if [[ "$RUN_EVAL_500K" == "1" ]]; then
  HOLMES_MAGIC_MODE=multi_family \
  HOLMES_MAGIC_MULTI_FAMILY_PROFILE=operational_focus \
  HOLMES_MAGIC_MULTI_FAMILY_WARMSTARTS="recon=$SEED_DIR/operational_focus.jsonl,service=$SEED_DIR/operational_focus.jsonl,network=$SEED_DIR/operational_focus.jsonl,credential=$SEED_DIR/operational_focus.jsonl,exfil=$SEED_DIR/operational_focus.jsonl" \
  HOLMES_MAGIC_MULTI_FAMILY_MAX_MATCHES='recon=4,service=4,network=8,credential=4,exfil=2' \
  HOLMES_MAGIC_MULTI_FAMILY_SEVERITY_SCALE='recon=0.8,service=0.6,network=1.25,credential=1.1,exfil=1.05' \
  HOLMES_MAGIC_MULTI_FAMILY_SCORE_SCALE='recon=0.9,service=0.75,network=1.15,credential=1.1,exfil=1.0' \
    python -m engine.cli.run_pipeline \
      --events "$PROBE_500K_EVENTS" \
      --rules "$RULES_PATH" \
      --out "$EVAL_DIR/operational_focus_500k_eval" \
      --matcher-workers 1 \
      --matcher-batch-size 256 \
      --use-online-prereq
fi

cat <<EOF
refresh_root=$REFRESH_ROOT
operational_seed=$SEED_DIR/operational_focus.jsonl
network_seed=$SEED_DIR/network_only.jsonl
credential_seed=$SEED_DIR/credential_only.jsonl
exfil_seed=$SEED_DIR/exfil_only.jsonl
eval_500k_out=$EVAL_DIR/operational_focus_500k_eval
EOF
