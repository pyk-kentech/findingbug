import json
from pathlib import Path
import subprocess
import sys


def test_compare_holmes_gt_json_reports_partial_stage_evidence(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "summary.json").write_text(
        json.dumps(
            {
                "events": 10,
                "matches": 1,
                "alerts": {"count": 1},
                "hsg_nodes": 1,
                "hsg_edges": 0,
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "alerts.jsonl").write_text(
        json.dumps(
            {
                "alert_id": "a1",
                "scenario_id": "scenario-m1",
                "severity_score": 7.25,
                "achieved_stages": ["Establish Foothold"],
                "core_entities": ["ip:128.55.12.10", "proc_guid:abc"],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (run_dir / "story_report.json").write_text(
        json.dumps({"alerts": [{"scenario_id": "scenario-m1", "story_class": "callback_only"}]}),
        encoding="utf-8",
    )
    gt_path = tmp_path / "gt.json"
    gt_path.write_text(
        json.dumps(
            {
                "scenarios": [
                    {
                        "scenario_id": "theia-gt",
                        "dataset": "theia_e3_attack_day1",
                        "stages": ["Initial Compromise", "Establish Foothold", "Exfiltration"],
                        "contains_entities": ["firefox"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    script = Path(__file__).resolve().parents[1] / "scripts" / "compare_holmes_gt_json.py"
    result = subprocess.run(
        [
            sys.executable,
            str(script),
            "--run-dir",
            str(run_dir),
            "--ground-truth",
            str(gt_path),
            "--dataset",
            "theia_e3_attack_day1",
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    report_path = Path(result.stdout.strip())
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["scenario_status_counts"] == {"partial": 1}
    assert report["stage_status_counts"] == {"partial": 1}
    assert report["entity_status_counts"] == {"missing": 1}
    assert report["summary"]["story_class_counts"] == {"callback_only": 1}
    scenario = report["scenarios"][0]
    assert scenario["status"] == "partial"
    assert scenario["overall_status"] == "partial"
    assert scenario["stage_status"] == "partial"
    assert scenario["entity_status"] == "missing"
    assert scenario["best_alert"]["stage_hits"] == ["Establish Foothold"]
    assert "firefox" in scenario["best_alert"]["missing_entity_tokens"]


def test_compare_holmes_gt_json_separates_full_stage_match_from_entity_partial(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "summary.json").write_text(
        json.dumps(
            {
                "events": 10,
                "matches": 4,
                "alerts": {"count": 1},
                "hsg_nodes": 4,
                "hsg_edges": 0,
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "alerts.jsonl").write_text(
        json.dumps(
            {
                "alert_id": "a1",
                "scenario_id": "summary-campaign-1",
                "severity_score": 10.0,
                "achieved_stages": [
                    "Initial Compromise",
                    "Establish Foothold",
                    "Privilege Escalation",
                    "Exfiltration",
                ],
                "core_entities": ["artifact:firefox", "artifact:sudo", "artifact:ssh", "artifact:shell"],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    gt_path = tmp_path / "gt.json"
    gt_path.write_text(
        json.dumps(
            {
                "scenarios": [
                    {
                        "scenario_id": "theia-gt",
                        "dataset": "theia_e3_attack_day1",
                        "stages": [
                            "Initial Compromise",
                            "Establish Foothold",
                            "Privilege Escalation",
                            "Exfiltration",
                        ],
                        "contains_entities": ["firefox", "sudo", "ssh", "shell", "drakon"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    script = Path(__file__).resolve().parents[1] / "scripts" / "compare_holmes_gt_json.py"
    result = subprocess.run(
        [
            sys.executable,
            str(script),
            "--run-dir",
            str(run_dir),
            "--ground-truth",
            str(gt_path),
            "--dataset",
            "theia_e3_attack_day1",
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    report = json.loads(Path(result.stdout.strip()).read_text(encoding="utf-8"))
    scenario = report["scenarios"][0]
    assert report["scenario_status_counts"] == {"partial": 1}
    assert report["stage_status_counts"] == {"matched": 1}
    assert report["entity_status_counts"] == {"partial": 1}
    assert scenario["overall_status"] == "partial"
    assert scenario["stage_status"] == "matched"
    assert scenario["entity_status"] == "partial"
    assert scenario["best_alert"]["missing_stages"] == []
    assert scenario["unreachable_entity_tokens"] == ["drakon"]


def test_compare_holmes_gt_json_excludes_declared_unobservable_entities(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "summary.json").write_text(
        json.dumps(
            {
                "events": 10,
                "matches": 1,
                "alerts": {"count": 1},
                "hsg_nodes": 1,
                "hsg_edges": 0,
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "alerts.jsonl").write_text(
        json.dumps(
            {
                "alert_id": "a1",
                "scenario_id": "summary-campaign-1",
                "severity_score": 10.0,
                "achieved_stages": ["Initial Compromise"],
                "core_entities": ["artifact:Missledefence.doc"],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    gt_path = tmp_path / "gt.json"
    gt_path.write_text(
        json.dumps(
            {
                "scenarios": [
                    {
                        "scenario_id": "fd-gt",
                        "dataset": "fivedirections_e3_full",
                        "stages": ["Initial Compromise"],
                        "contains_entities": ["Missledefence.doc", "drakon"],
                        "unobservable_entities": ["drakon"],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    script = Path(__file__).resolve().parents[1] / "scripts" / "compare_holmes_gt_json.py"
    result = subprocess.run(
        [
            sys.executable,
            str(script),
            "--run-dir",
            str(run_dir),
            "--ground-truth",
            str(gt_path),
            "--dataset",
            "fivedirections_e3_full",
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    report = json.loads(Path(result.stdout.strip()).read_text(encoding="utf-8"))
    scenario = report["scenarios"][0]
    assert scenario["overall_status"] == "matched"
    assert scenario["entity_status"] == "matched"
    assert scenario["required_entity_tokens"] == ["Missledefence.doc"]
    assert scenario["unobservable_entity_tokens"] == ["drakon"]
