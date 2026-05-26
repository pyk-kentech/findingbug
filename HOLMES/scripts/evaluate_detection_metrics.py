#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def _strings(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value if isinstance(item, str) and item.strip()]


def _alert_stage_set(alert: dict[str, Any] | None) -> set[str]:
    if not isinstance(alert, dict):
        return set()
    stages = set(_strings(alert.get("achieved_stages")))
    stages.update(_strings(alert.get("kill_chain_stages")))
    return stages


def _alert_entity_set(alert: dict[str, Any] | None) -> set[str]:
    if not isinstance(alert, dict):
        return set()
    entities: set[str] = set()
    for key in ("core_entities", "tainted_entities", "root_entities"):
        entities.update(_strings(alert.get(key)))
    return entities


def _normalize_token(value: str) -> str:
    lowered = str(value).strip().lower()
    for prefix in ("file:", "ip:", "proc:", "proc_guid:", "entity:", "artifact:"):
        if lowered.startswith(prefix):
            return lowered[len(prefix) :]
    return lowered


def _entity_token_hits(required_tokens: list[str], alert_entities: set[str]) -> set[str]:
    normalized_entities = [_normalize_token(entity) for entity in alert_entities]
    hits: set[str] = set()
    for token in required_tokens:
        normalized_token = _normalize_token(token)
        if normalized_token and any(normalized_token in entity for entity in normalized_entities):
            hits.add(token)
    return hits


def _prf(tp: int, fp: int, fn: int) -> dict[str, float | int]:
    precision = float(tp) / float(tp + fp) if (tp + fp) else 0.0
    recall = float(tp) / float(tp + fn) if (tp + fn) else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {
        "tp": int(tp),
        "fp": int(fp),
        "fn": int(fn),
        "precision": precision,
        "recall": recall,
        "f1": f1,
    }


def _alert_count(report: dict[str, Any], run_dir: Path | None) -> int:
    if run_dir is not None:
        return len(_load_jsonl(run_dir / "alerts.jsonl")) + len(_load_jsonl(run_dir / "aux_alerts.jsonl"))
    summary = report.get("summary") if isinstance(report.get("summary"), dict) else {}
    primary = summary.get("alerts")
    aux = summary.get("aux_alerts")
    total = 0
    if isinstance(primary, int):
        total += primary
    if isinstance(aux, int):
        total += aux
    return total


def _alerts_by_id(run_dir: Path | None) -> dict[str, dict[str, Any]]:
    if run_dir is None:
        return {}
    rows = _load_jsonl(run_dir / "alerts.jsonl") + _load_jsonl(run_dir / "aux_alerts.jsonl")
    return {str(row.get("alert_id")): row for row in rows if isinstance(row.get("alert_id"), str)}


def build_detection_metrics(comparison_path: Path, run_dir: Path | None = None) -> dict[str, Any]:
    report = _load_json(comparison_path)
    if not isinstance(report, dict):
        raise ValueError("comparison JSON must be an object")
    scenarios = [row for row in report.get("scenarios", []) if isinstance(row, dict)]
    alerts_by_id = _alerts_by_id(run_dir)
    total_alerts = _alert_count(report, run_dir)

    strict_tp = 0
    relaxed_tp = 0
    strict_alert_ids: set[str] = set()
    relaxed_alert_ids: set[str] = set()

    stage_tp = stage_fp = stage_fn = 0
    entity_tp = entity_fp = entity_fn = 0

    rows: list[dict[str, Any]] = []
    for scenario in scenarios:
        status = str(scenario.get("overall_status") or scenario.get("status") or "missing")
        best = scenario.get("best_alert") if isinstance(scenario.get("best_alert"), dict) else {}
        alert_id = str(best.get("alert_id") or "")

        if status == "matched":
            strict_tp += 1
            if alert_id:
                strict_alert_ids.add(alert_id)
        if status in {"matched", "partial"}:
            relaxed_tp += 1
            if alert_id:
                relaxed_alert_ids.add(alert_id)

        required_stages = set(_strings(scenario.get("required_stages")))
        alert = alerts_by_id.get(alert_id)
        detected_stages = _alert_stage_set(alert)
        if not detected_stages:
            detected_stages = set(_strings(best.get("stage_hits")))
        cur_stage_tp = len(required_stages & detected_stages)
        cur_stage_fp = len(detected_stages - required_stages)
        cur_stage_fn = len(required_stages - detected_stages)
        stage_tp += cur_stage_tp
        stage_fp += cur_stage_fp
        stage_fn += cur_stage_fn

        required_entities = _strings(scenario.get("required_entity_tokens"))
        detected_entities = _alert_entity_set(alert)
        if not detected_entities:
            detected_entities = set(_strings(best.get("alert_entities")))
        hit_tokens = _entity_token_hits(required_entities, detected_entities)
        cur_entity_tp = len(hit_tokens)
        cur_entity_fp = max(0, len(detected_entities) - cur_entity_tp)
        cur_entity_fn = len(set(required_entities) - hit_tokens)
        entity_tp += cur_entity_tp
        entity_fp += cur_entity_fp
        entity_fn += cur_entity_fn

        rows.append(
            {
                "scenario_id": scenario.get("scenario_id"),
                "status": status,
                "stage_status": scenario.get("stage_status"),
                "entity_status": scenario.get("entity_status"),
                "best_alert_id": alert_id or None,
                "stage_tp": cur_stage_tp,
                "stage_fp": cur_stage_fp,
                "stage_fn": cur_stage_fn,
                "entity_tp": cur_entity_tp,
                "entity_fp": cur_entity_fp,
                "entity_fn": cur_entity_fn,
            }
        )

    total_gt = len(scenarios)
    strict = _prf(
        strict_tp,
        max(0, total_alerts - len(strict_alert_ids)),
        total_gt - strict_tp,
    )
    relaxed = _prf(
        relaxed_tp,
        max(0, total_alerts - len(relaxed_alert_ids)),
        total_gt - relaxed_tp,
    )
    return {
        "mode": "detection_metrics",
        "comparison_path": str(comparison_path),
        "run_dir": str(run_dir) if run_dir is not None else None,
        "dataset_filter": report.get("dataset_filter"),
        "total_gt_scenarios": total_gt,
        "total_alerts": total_alerts,
        "scenario_detection_strict": strict,
        "scenario_detection_relaxed": relaxed,
        "stage_detection_micro": _prf(stage_tp, stage_fp, stage_fn),
        "entity_detection_micro": _prf(entity_tp, entity_fp, entity_fn),
        "status_counts": {
            "scenario": report.get("scenario_status_counts", {}),
            "stage": report.get("stage_status_counts", {}),
            "entity": report.get("entity_status_counts", {}),
        },
        "scenario_rows": rows,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Compute detection precision/recall/F1 from HOLMES GT comparison output.")
    parser.add_argument("--comparison", required=True, help="Path to gt_json_comparison.json")
    parser.add_argument("--run-dir", default=None, help="Optional run directory containing alerts.jsonl/aux_alerts.jsonl")
    parser.add_argument("--out", default=None, help="Output metrics JSON path. Defaults to <comparison_dir>/detection_metrics.json")
    args = parser.parse_args()

    comparison_path = Path(args.comparison)
    run_dir = Path(args.run_dir) if args.run_dir else comparison_path.parent
    out_path = Path(args.out) if args.out else comparison_path.parent / "detection_metrics.json"
    metrics = build_detection_metrics(comparison_path, run_dir=run_dir)
    out_path.write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")
    print(str(out_path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
