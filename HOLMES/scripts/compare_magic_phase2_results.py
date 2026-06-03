from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def _load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def load_phase2_snapshot(result_dir: str | Path) -> dict[str, Any]:
    base = Path(result_dir)
    summary = _load_json(base / "summary.json")
    report = _load_json(base / "magic_family_report.json")
    metrics = dict(summary.get("performance_metrics") or {})
    overlap_by_scenario = {
        str(row.get("scenario_id") or ""): int(row.get("synthetic_count") or 0)
        for row in report.get("alert_overlap") or []
        if str(row.get("scenario_id") or "")
    }
    return {
        "path": str(base),
        "events": int(summary.get("events") or 0),
        "matches": int(summary.get("matches") or 0),
        "alerts": int((summary.get("alerts") or {}).get("count") or 0),
        "eps": float(metrics.get("events_per_second") or 0.0),
        "magic_synthetic": int(metrics.get("magic_synthetic_match_total") or 0),
        "magic_dedup": int(metrics.get("magic_synthetic_match_dedup_total") or 0),
        "magic_evicted": int(metrics.get("magic_synthetic_match_evicted_total") or 0),
        "peak_rss_mb": float(metrics.get("process_peak_rss_mb") or 0.0),
        "synthetic_by_family": dict(report.get("synthetic_by_family") or {}),
        "alert_overlap_by_scenario": overlap_by_scenario,
    }


def compare_phase2_results(baseline_dir: str | Path, candidate_dir: str | Path) -> dict[str, Any]:
    baseline = load_phase2_snapshot(baseline_dir)
    candidate = load_phase2_snapshot(candidate_dir)
    scenarios = sorted(set(baseline["alert_overlap_by_scenario"]) | set(candidate["alert_overlap_by_scenario"]))
    overlap_delta = {
        scenario: int(candidate["alert_overlap_by_scenario"].get(scenario, 0))
        - int(baseline["alert_overlap_by_scenario"].get(scenario, 0))
        for scenario in scenarios
    }
    family_keys = sorted(set(baseline["synthetic_by_family"]) | set(candidate["synthetic_by_family"]))
    synthetic_by_family_delta = {
        family: int(candidate["synthetic_by_family"].get(family, 0))
        - int(baseline["synthetic_by_family"].get(family, 0))
        for family in family_keys
    }
    return {
        "baseline": baseline,
        "candidate": candidate,
        "delta": {
            "matches": candidate["matches"] - baseline["matches"],
            "alerts": candidate["alerts"] - baseline["alerts"],
            "magic_synthetic": candidate["magic_synthetic"] - baseline["magic_synthetic"],
            "magic_dedup": candidate["magic_dedup"] - baseline["magic_dedup"],
            "peak_rss_mb": round(candidate["peak_rss_mb"] - baseline["peak_rss_mb"], 4),
            "synthetic_by_family": synthetic_by_family_delta,
            "alert_overlap_by_scenario": overlap_delta,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare two MAGIC phase2 result directories.")
    parser.add_argument("baseline", help="Baseline result directory")
    parser.add_argument("candidate", help="Candidate result directory")
    args = parser.parse_args()
    payload = compare_phase2_results(args.baseline, args.candidate)
    print(json.dumps(payload, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
