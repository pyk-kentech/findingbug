import json
from pathlib import Path
import subprocess
import sys


def test_evaluate_detection_metrics_reports_strict_and_relaxed_f1(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "alerts.jsonl").write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "alert_id": "a1",
                        "achieved_stages": ["Initial Compromise", "Establish Foothold"],
                        "core_entities": ["artifact:firefox", "artifact:shell"],
                    }
                ),
                json.dumps(
                    {
                        "alert_id": "a2",
                        "achieved_stages": ["Cleanup"],
                        "core_entities": ["file:/tmp/noise"],
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    comparison = run_dir / "gt_json_comparison.json"
    comparison.write_text(
        json.dumps(
            {
                "dataset_filter": "trace_e3_attack_day1",
                "summary": {"alerts": 2, "aux_alerts": 0},
                "scenario_status_counts": {"partial": 1},
                "stage_status_counts": {"partial": 1},
                "entity_status_counts": {"matched": 1},
                "scenarios": [
                    {
                        "scenario_id": "gt-1",
                        "required_stages": ["Initial Compromise", "Exfiltration"],
                        "required_entity_tokens": ["firefox", "shell"],
                        "overall_status": "partial",
                        "stage_status": "partial",
                        "entity_status": "matched",
                        "best_alert": {
                            "alert_id": "a1",
                            "stage_hits": ["Initial Compromise"],
                            "missing_stages": ["Exfiltration"],
                            "alert_entities": ["artifact:firefox", "artifact:shell"],
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    script = Path(__file__).resolve().parents[1] / "scripts" / "evaluate_detection_metrics.py"
    result = subprocess.run(
        [
            sys.executable,
            str(script),
            "--comparison",
            str(comparison),
            "--run-dir",
            str(run_dir),
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    metrics = json.loads(Path(result.stdout.strip()).read_text(encoding="utf-8"))
    assert metrics["scenario_detection_strict"]["tp"] == 0
    assert metrics["scenario_detection_strict"]["fp"] == 2
    assert metrics["scenario_detection_strict"]["fn"] == 1
    assert metrics["scenario_detection_strict"]["f1"] == 0.0
    assert metrics["scenario_detection_relaxed"]["tp"] == 1
    assert metrics["scenario_detection_relaxed"]["fp"] == 1
    assert metrics["scenario_detection_relaxed"]["fn"] == 0
    assert round(metrics["scenario_detection_relaxed"]["f1"], 4) == 0.6667
    assert metrics["stage_detection_micro"]["tp"] == 1
    assert metrics["stage_detection_micro"]["fp"] == 1
    assert metrics["stage_detection_micro"]["fn"] == 1
    assert round(metrics["stage_detection_micro"]["f1"], 4) == 0.5
    assert metrics["entity_detection_micro"]["tp"] == 2
    assert metrics["entity_detection_micro"]["fn"] == 0
