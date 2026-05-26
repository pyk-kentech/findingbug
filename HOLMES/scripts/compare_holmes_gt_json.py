#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def _strings(values: Any) -> list[str]:
    if not isinstance(values, list):
        return []
    return [str(value) for value in values if isinstance(value, str) and value.strip()]


def _alert_entities(alert: dict[str, Any]) -> set[str]:
    entities: set[str] = set()
    for key in ("core_entities", "tainted_entities", "root_entities"):
        entities.update(_strings(alert.get(key)))
    return entities


def _alert_stages(alert: dict[str, Any]) -> set[str]:
    stages = set(_strings(alert.get("achieved_stages")))
    stages.update(_strings(alert.get("kill_chain_stages")))
    return stages


def _normalize_token(value: str) -> str:
    lowered = value.strip().lower()
    for prefix in ("file:", "ip:", "proc:", "proc_guid:", "entity:"):
        if lowered.startswith(prefix):
            return lowered[len(prefix) :]
    return lowered


def _entity_hits(gt_tokens: list[str], alert_entities: set[str]) -> list[dict[str, str]]:
    hits: list[dict[str, str]] = []
    normalized_entities = [(entity, _normalize_token(entity)) for entity in sorted(alert_entities)]
    for token in gt_tokens:
        normalized_token = _normalize_token(token)
        for entity, normalized_entity in normalized_entities:
            if normalized_token and normalized_token in normalized_entity:
                hits.append({"gt_token": token, "alert_entity": entity})
    return hits


def _scenario_required_entities(scenario: dict[str, Any]) -> list[str]:
    declared_unobservable = {
        _normalize_token(token)
        for token in _strings(scenario.get("unobservable_entities"))
    }
    candidates = _strings(scenario.get("exact_entities"))
    candidates.extend(_strings(scenario.get("contains_entities", scenario.get("contains", []))))
    if not declared_unobservable:
        return candidates
    return [
        token
        for token in candidates
        if _normalize_token(token) not in declared_unobservable
    ]


def _component_status(*, required: set[str], hits: set[str]) -> str:
    if not required:
        return "not_applicable"
    if required.issubset(hits):
        return "matched"
    if hits:
        return "partial"
    return "missing"


def _story_by_scenario(run_dir: Path, summary: dict[str, Any]) -> dict[str, dict[str, Any]]:
    report: dict[str, Any] = {}
    story_path = run_dir / "story_report.json"
    if story_path.exists():
        loaded = _load_json(story_path)
        if isinstance(loaded, dict):
            report = loaded
    elif isinstance(summary.get("magic_story_report"), dict):
        report = summary["magic_story_report"]

    return {
        str(row.get("scenario_id")): row
        for row in report.get("alerts", [])
        if isinstance(row, dict) and row.get("scenario_id")
    }


def _scenario_rows(payload: dict[str, Any], dataset: str | None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for item in payload.get("scenarios", []):
        if not isinstance(item, dict):
            continue
        item_dataset = str(item.get("dataset") or "")
        if dataset and item_dataset != dataset:
            continue
        rows.append(item)
    return rows


def _score_alert_against_scenario(alert: dict[str, Any], scenario: dict[str, Any]) -> dict[str, Any]:
    required_stages = set(_strings(scenario.get("stages")))
    alert_stages = _alert_stages(alert)
    stage_hits = sorted(required_stages & alert_stages)

    gt_entities = _scenario_required_entities(scenario)
    entity_hits = _entity_hits(gt_entities, _alert_entities(alert))
    hit_entity_tokens = {hit["gt_token"] for hit in entity_hits}

    stage_status = _component_status(required=required_stages, hits=set(stage_hits))
    entity_status = _component_status(required=set(gt_entities), hits=hit_entity_tokens)
    full_stage_match = stage_status in {"matched", "not_applicable"}
    full_entity_match = entity_status in {"matched", "not_applicable"}
    if full_stage_match and full_entity_match:
        status = "matched"
    elif stage_hits or entity_hits:
        status = "partial"
    else:
        status = "missing"
    missing_entity_tokens = sorted(set(gt_entities) - hit_entity_tokens)

    return {
        "status": status,
        "overall_status": status,
        "stage_status": stage_status,
        "entity_status": entity_status,
        "alert_id": alert.get("alert_id"),
        "alert_scenario_id": alert.get("scenario_id"),
        "severity_score": alert.get("severity_score"),
        "stage_hits": stage_hits,
        "missing_stages": sorted(required_stages - alert_stages),
        "entity_hits": entity_hits,
        "missing_entity_tokens": missing_entity_tokens,
        "unreachable_entity_tokens": missing_entity_tokens if stage_status == "matched" else [],
        "unobservable_entity_tokens": _strings(scenario.get("unobservable_entities")),
        "alert_entities": sorted(_alert_entities(alert)),
    }


def build_gt_json_comparison(run_dir: Path, ground_truth: Path, dataset: str | None = None) -> dict[str, Any]:
    summary_path = run_dir / "summary.json"
    summary = _load_json(summary_path) if summary_path.exists() else {}
    if not isinstance(summary, dict):
        summary = {}

    primary_alerts = _load_jsonl(run_dir / "alerts.jsonl")
    aux_alerts = _load_jsonl(run_dir / "aux_alerts.jsonl")
    all_alerts = primary_alerts + aux_alerts
    story_rows = _story_by_scenario(run_dir, summary)
    gt_payload = _load_json(ground_truth)
    if not isinstance(gt_payload, dict):
        raise ValueError("ground truth JSON must be an object")
    scenarios = _scenario_rows(gt_payload, dataset)

    scenario_reports: list[dict[str, Any]] = []
    status_counter: Counter[str] = Counter()
    stage_status_counter: Counter[str] = Counter()
    entity_status_counter: Counter[str] = Counter()
    for scenario in scenarios:
        scored = [_score_alert_against_scenario(alert, scenario) for alert in all_alerts]
        scored.sort(
            key=lambda row: (
                row["status"] == "matched",
                row["status"] == "partial",
                len(row["stage_hits"]),
                len(row["entity_hits"]),
                float(row.get("severity_score") or 0.0),
            ),
            reverse=True,
        )
        best = scored[0] if scored else {"status": "missing", "stage_hits": [], "entity_hits": []}
        status_counter[str(best["status"])] += 1
        stage_status_counter[str(best.get("stage_status", "missing"))] += 1
        entity_status_counter[str(best.get("entity_status", "missing"))] += 1
        related_alerts = [row for row in scored if row["status"] != "missing"][:10]
        scenario_reports.append(
            {
                "scenario_id": scenario.get("scenario_id"),
                "dataset": scenario.get("dataset"),
                "description": scenario.get("description"),
                "required_stages": _strings(scenario.get("stages")),
                "required_entity_tokens": _scenario_required_entities(scenario),
                "unobservable_entity_tokens": _strings(scenario.get("unobservable_entities")),
                "status": best["status"],
                "overall_status": best["status"],
                "stage_status": best.get("stage_status", "missing"),
                "entity_status": best.get("entity_status", "missing"),
                "unreachable_entity_tokens": best.get("unreachable_entity_tokens", []),
                "best_alert": best,
                "related_alerts": related_alerts,
            }
        )

    story_classes = Counter(
        str(story.get("story_class") or "unknown")
        for story in story_rows.values()
        if isinstance(story, dict)
    )

    return {
        "mode": "gt_json_run_comparison",
        "run_dir": str(run_dir),
        "ground_truth_path": str(ground_truth),
        "dataset_filter": dataset,
        "summary": {
            "events": summary.get("events"),
            "matches": summary.get("matches"),
            "alerts": (summary.get("alerts") or {}).get("count") if isinstance(summary.get("alerts"), dict) else None,
            "aux_alerts": len(aux_alerts),
            "hsg_nodes": summary.get("hsg_nodes"),
            "hsg_edges": summary.get("hsg_edges"),
            "story_class_counts": dict(sorted(story_classes.items())),
        },
        "scenario_status_counts": dict(sorted(status_counter.items())),
        "stage_status_counts": dict(sorted(stage_status_counter.items())),
        "entity_status_counts": dict(sorted(entity_status_counter.items())),
        "scenarios": scenario_reports,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare an existing HOLMES run directory against JSON ground truth.")
    parser.add_argument("--run-dir", required=True, help="Run directory containing alerts.jsonl and summary.json")
    parser.add_argument("--ground-truth", required=True, help="Ground-truth JSON path")
    parser.add_argument("--dataset", default=None, help="Optional dataset filter, e.g. theia_e3_attack_day1")
    parser.add_argument("--out", default=None, help="Output JSON path. Defaults to <run-dir>/gt_json_comparison.json")
    args = parser.parse_args()

    run_dir = Path(args.run_dir)
    out_path = Path(args.out) if args.out else (run_dir / "gt_json_comparison.json")
    report = build_gt_json_comparison(run_dir, Path(args.ground_truth), dataset=args.dataset)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(str(out_path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
