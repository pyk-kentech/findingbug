#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from engine.analysis.stage_semantics import build_alert_substories, explain_alert_stage_semantics


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not path.exists():
        return rows
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def _load_json_array(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, list):
        raise ValueError(f"{path} must contain a JSON array")
    return [row for row in payload if isinstance(row, dict)]


def _build_story_rows(alerts: list[dict[str, Any]], matches_by_id: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for alert in alerts:
        match_ids = [str(match_id) for match_id in alert.get("match_ids", []) if isinstance(match_id, str)]
        matches = [matches_by_id[match_id] for match_id in match_ids if match_id in matches_by_id]
        story = explain_alert_stage_semantics(alert=alert, matches=matches)
        substories = build_alert_substories(alert=alert, matches=matches)
        rows.append(
            {
                "alert_id": alert.get("alert_id"),
                "scenario_id": alert.get("scenario_id"),
                **story,
                "substories": substories,
            }
        )
    return rows


def build_story_report(run_dir: Path) -> dict[str, Any]:
    matches = _load_json_array(run_dir / "matches.json")
    matches_by_id = {str(row.get("match_id")): row for row in matches if row.get("match_id")}
    alerts = _load_jsonl(run_dir / "alerts.jsonl")
    aux_alerts = _load_jsonl(run_dir / "aux_alerts.jsonl")
    return {
        "mode": "post_detection_stage_semantics",
        "source_run_dir": str(run_dir),
        "alerts": _build_story_rows(alerts, matches_by_id),
        "aux_alerts": _build_story_rows(aux_alerts, matches_by_id),
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Explain HOLMES alert stories without changing alert ranking or using ground truth."
    )
    parser.add_argument("--run-dir", required=True, help="Run directory containing alerts.jsonl and matches.json")
    parser.add_argument(
        "--out",
        default=None,
        help="Output JSON path. Defaults to <run-dir>/story_report.json",
    )
    args = parser.parse_args()

    run_dir = Path(args.run_dir)
    out_path = Path(args.out) if args.out else run_dir / "story_report.json"
    report = build_story_report(run_dir)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=True), encoding="utf-8")
    print(str(out_path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
