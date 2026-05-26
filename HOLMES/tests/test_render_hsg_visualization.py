import json
import subprocess
import sys
from pathlib import Path


def test_render_hsg_visualization_summary_view(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "alerts.jsonl").write_text(
        json.dumps(
            {
                "alert_id": "apt-alert-1",
                "scenario_id": "summary-campaign-1",
                "severity_score": 9.5,
                "threshold": 7.0,
                "achieved_stages": ["Initial Compromise", "Exfiltration"],
                "core_entities": ["artifact:firefox", "file:/etc/shadow", "ip:128.55.12.10"],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (run_dir / "summary.json").write_text(
        json.dumps({"events": 100, "matches": 4, "hsg_nodes": 4, "hsg_edges": 2}),
        encoding="utf-8",
    )
    (run_dir / "gt_json_comparison.json").write_text(
        json.dumps(
            {
                "dataset_filter": "trace_e3_attack_day1",
                "scenarios": [
                    {
                        "scenario_id": "gt-1",
                        "overall_status": "matched",
                        "best_alert": {"alert_id": "apt-alert-1"},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    script = Path(__file__).resolve().parents[1] / "scripts" / "render_hsg_visualization.py"
    result = subprocess.run(
        [sys.executable, str(script), "--run-dir", str(run_dir), "--summary-view"],
        check=True,
        capture_output=True,
        text=True,
    )

    html_path = Path(result.stdout.strip())
    body = html_path.read_text(encoding="utf-8")
    assert "HOLMES HSG summary" in body
    assert "apt-alert-1" in body
    assert "artifact:firefox" in body
    assert "GT gt-1" in body


def test_render_hsg_visualization_raw_hsg(tmp_path):
    hsg_path = tmp_path / "hsg.json"
    hsg_path.write_text(
        json.dumps(
            {
                "nodes": [
                    {"match_id": "m1", "rule_id": "R1", "entities": ["file:/tmp/a"]},
                    {"match_id": "m2", "rule_id": "R2", "entities": ["file:/tmp/a"]},
                ],
                "edges": [{"src": "m1", "dst": "m2", "relation": "shared_entity"}],
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "hsg.html"
    script = Path(__file__).resolve().parents[1] / "scripts" / "render_hsg_visualization.py"
    subprocess.run(
        [sys.executable, str(script), "--hsg", str(hsg_path), "--out", str(out)],
        check=True,
        capture_output=True,
        text=True,
    )

    body = out.read_text(encoding="utf-8")
    assert "raw hsg nodes=2" in body
    assert "m1 R1" in body
    assert "shared_entity" in body
