import json
from pathlib import Path
import subprocess
import sys


def test_compare_magic_phase2_results_script_reports_expected_deltas(tmp_path):
    baseline = tmp_path / "baseline"
    candidate = tmp_path / "candidate"
    baseline.mkdir()
    candidate.mkdir()

    baseline_summary = {
        "events": 100,
        "matches": 20,
        "alerts": {"count": 2},
        "performance_metrics": {
            "events_per_second": 1000.0,
            "magic_synthetic_match_total": 12,
            "magic_synthetic_match_dedup_total": 1,
            "magic_synthetic_match_evicted_total": 0,
            "process_peak_rss_mb": 500.0,
        },
    }
    candidate_summary = {
        "events": 100,
        "matches": 18,
        "alerts": {"count": 2},
        "performance_metrics": {
            "events_per_second": 900.0,
            "magic_synthetic_match_total": 8,
            "magic_synthetic_match_dedup_total": 5,
            "magic_synthetic_match_evicted_total": 0,
            "process_peak_rss_mb": 480.0,
        },
    }
    baseline_report = {
        "synthetic_by_family": {"credential": 6, "network": 6},
        "alert_overlap": [
            {"scenario_id": "scenario-m1000", "synthetic_count": 12},
            {"scenario_id": "scenario-x", "synthetic_count": 0},
        ],
    }
    candidate_report = {
        "synthetic_by_family": {"credential": 4, "network": 4},
        "alert_overlap": [
            {"scenario_id": "scenario-m1000", "synthetic_count": 8},
            {"scenario_id": "scenario-x", "synthetic_count": 0},
        ],
    }

    (baseline / "summary.json").write_text(json.dumps(baseline_summary), encoding="utf-8")
    (baseline / "magic_family_report.json").write_text(json.dumps(baseline_report), encoding="utf-8")
    (candidate / "summary.json").write_text(json.dumps(candidate_summary), encoding="utf-8")
    (candidate / "magic_family_report.json").write_text(json.dumps(candidate_report), encoding="utf-8")

    script = Path(__file__).resolve().parents[1] / "scripts" / "compare_magic_phase2_results.py"
    result = subprocess.run(
        [sys.executable, str(script), str(baseline), str(candidate)],
        check=True,
        capture_output=True,
        text=True,
    )
    payload = json.loads(result.stdout)
    assert payload["delta"]["matches"] == -2
    assert payload["delta"]["magic_synthetic"] == -4
    assert payload["delta"]["magic_dedup"] == 4
    assert payload["delta"]["alert_overlap_by_scenario"]["scenario-m1000"] == -4
