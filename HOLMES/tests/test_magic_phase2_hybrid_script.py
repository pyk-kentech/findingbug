import json
from pathlib import Path
import subprocess
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.render_holmes_text_report import render_report


def test_run_magic_phase2_hybrid_script_defaults_include_exfil_gate():
    repo_root = Path(__file__).resolve().parents[1]
    script = repo_root / "scripts" / "run_magic_phase2_hybrid.sh"
    text = script.read_text(encoding="utf-8")
    assert 'HOLMES_MAGIC_PHASE2_INCLUDE_FAMILIES="${HOLMES_MAGIC_PHASE2_INCLUDE_FAMILIES:-network,exfil}"' in text
    assert 'HOLMES_MAGIC_PHASE2_MIN_NORMALIZED_DISTANCE_BY_FAMILY="${HOLMES_MAGIC_PHASE2_MIN_NORMALIZED_DISTANCE_BY_FAMILY:-network=0.95,exfil=0.95,service=0.95,recon=1.05,credential=1.0}"' in text
    assert 'HOLMES_MAGIC_PHASE2_BYPASS_FAMILIES="${HOLMES_MAGIC_PHASE2_BYPASS_FAMILIES:-network,exfil}"' in text
    assert 'HOLMES_MAGIC_PHASE2_SCORE_SCALE_BY_FAMILY="${HOLMES_MAGIC_PHASE2_SCORE_SCALE_BY_FAMILY:-exfil=1.35}"' in text
    assert 'HOLMES_MAGIC_PHASE2_SEVERITY_SCALE_BY_FAMILY="${HOLMES_MAGIC_PHASE2_SEVERITY_SCALE_BY_FAMILY:-exfil=1.15}"' in text


def test_run_magic_operational_focus_script_defaults_use_normalized_seed_bank():
    repo_root = Path(__file__).resolve().parents[1]
    script = repo_root / "scripts" / "run_magic_operational_focus_v2.sh"
    text = script.read_text(encoding="utf-8")
    assert 'seed_bank_norm' in text
    assert 'OPERATIONAL_WARMSTART_DEFAULT="$WARMSTART_DIR/operational_focus.jsonl"' in text


def test_run_magic_operational_focus_theia_fast_script_uses_tighter_caps_without_online_prereq():
    repo_root = Path(__file__).resolve().parents[1]
    script = repo_root / "scripts" / "run_magic_operational_focus_theia_fast.sh"
    text = script.read_text(encoding="utf-8")
    assert 'seed_bank_norm' in text
    assert 'theia_6r.canonical.jsonl' in text
    assert 'normalize_to_holmes_intermediate.py' in text
    assert "--max-pending-matches 20000" in text
    assert "--max-active-matches 2000" in text
    assert "--max-hsg-edges 300000" in text
    assert "--max-graph-path-edges 2000" in text
    assert "--use-online-prereq" not in text


def test_run_magic_operational_focus_theia_balanced_script_uses_tighter_caps_with_online_prereq():
    repo_root = Path(__file__).resolve().parents[1]
    script = repo_root / "scripts" / "run_magic_operational_focus_theia_balanced.sh"
    text = script.read_text(encoding="utf-8")
    assert 'seed_bank_norm' in text
    assert 'theia_6r.canonical.jsonl' in text
    assert 'normalize_to_holmes_intermediate.py' in text
    assert "--max-pending-matches 20000" in text
    assert "--max-active-matches 2000" in text
    assert "--max-hsg-edges 300000" in text
    assert "--max-graph-path-edges 2000" in text
    assert "--use-online-prereq" in text


def test_run_magic_operational_focus_theia_fast_summary_script_enables_summary_lite():
    repo_root = Path(__file__).resolve().parents[1]
    script = repo_root / "scripts" / "run_magic_operational_focus_theia_fast_summary.sh"
    text = script.read_text(encoding="utf-8")
    assert 'HOLMES_SUMMARY_LITE=1' in text
    assert 'theia_6r.canonical.jsonl' in text
    assert "--output-mode full-summary" in text
    assert "--use-online-prereq" not in text
    assert "--max-pending-matches 20000" in text


def test_run_magic_operational_focus_theia_balanced_summary_script_enables_summary_lite_with_online_prereq():
    repo_root = Path(__file__).resolve().parents[1]
    script = repo_root / "scripts" / "run_magic_operational_focus_theia_balanced_summary.sh"
    text = script.read_text(encoding="utf-8")
    assert 'HOLMES_SUMMARY_LITE=1' in text
    assert 'theia_6r.canonical.jsonl' in text
    assert "--output-mode full-summary" in text
    assert "--use-online-prereq" in text
    assert "--max-pending-matches 20000" in text


def test_run_magic_phase2_hybrid_script_smoke(tmp_path):
    repo_root = Path(__file__).resolve().parents[1]
    script = repo_root / "scripts" / "run_magic_phase2_hybrid.sh"
    events_path = repo_root / "experiments" / "sample.jsonl"
    out_dir = tmp_path / "phase2_hybrid_out"
    model_path = tmp_path / "phase2_model.json"

    model_path.write_text(
        json.dumps(
            {
                "version": "phase2-centroid-v1",
                "rows": 0,
                "input_dim": 1,
                "projected_dim": 1,
                "projection_indices": [0],
                "feature_means": [0.0],
                "feature_stds": [1.0],
                "family_stats": {},
            }
        ),
        encoding="utf-8",
    )

    result = subprocess.run(
        ["bash", str(script), str(events_path), str(out_dir), str(model_path)],
        check=True,
        capture_output=True,
        text=True,
        cwd=str(repo_root),
        env={
            **__import__("os").environ,
            "PYTHONPATH": str(repo_root),
        },
        timeout=120,
    )

    assert result.returncode == 0
    assert (out_dir / "summary.json").exists()
    assert (out_dir / "result.json").exists()
    assert (out_dir / "matches.json").exists()
    assert (out_dir / "hsg.json").exists()
    assert (out_dir / "magic_family_report.json").exists()

    summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
    assert summary["events"] > 0
    assert summary["magic_family_report"]["synthetic_by_family"] == {}
    assert "magic_story_report" in summary
    assert isinstance(summary["magic_story_report"].get("alerts"), list)


def test_refresh_magic_operational_seed_bank_script_wires_exfil_seed():
    repo_root = Path(__file__).resolve().parents[1]
    script = repo_root / "scripts" / "refresh_magic_operational_seed_bank.sh"
    text = script.read_text(encoding="utf-8")
    assert "--include-prefix burst_external_transfer" in text
    assert '--out "$SEED_DIR/exfil_only.jsonl"' in text
    assert "exfil=$SEED_DIR/operational_focus.jsonl" in text


def test_run_magic_phase2_network_exfil_aux_only_script_defaults_use_lightweight_caps():
    repo_root = Path(__file__).resolve().parents[1]
    script = repo_root / "scripts" / "run_magic_phase2_network_exfil_aux_only.sh"
    text = script.read_text(encoding="utf-8")
    assert 'HOLMES_MAGIC_PHASE2_INCLUDE_FAMILIES="${HOLMES_MAGIC_PHASE2_INCLUDE_FAMILIES:-exfil}"' in text
    assert 'HOLMES_MAGIC_AUX_INCLUDE_FAMILIES="${HOLMES_MAGIC_AUX_INCLUDE_FAMILIES:-exfil}"' in text
    assert 'HOLMES_MAGIC_AUX_USE_ONLINE_PREREQ="${HOLMES_MAGIC_AUX_USE_ONLINE_PREREQ:-0}"' in text
    assert "--max-pending-matches 20000" in text
    assert "--max-active-matches 2000" in text
    assert "--max-hsg-edges 300000" in text
    assert "--max-graph-path-edges 2000" in text
    assert 'cmd+=(--use-online-prereq)' in text


def test_run_theia_canonical_full_summary_script_uses_theia_calibration_defaults():
    repo_root = Path(__file__).resolve().parents[1]
    script = repo_root / "scripts" / "run_theia_canonical_full_summary.sh"
    text = script.read_text(encoding="utf-8")
    assert 'HOLMES_MAGIC_AUX_INCLUDE_FAMILIES="${HOLMES_MAGIC_AUX_INCLUDE_FAMILIES:-network,service,exfil}"' in text
    assert 'HOLMES_MAGIC_AUX_TOP_K="${HOLMES_MAGIC_AUX_TOP_K:-20}"' in text
    assert '--apt-alert-threshold "${HOLMES_THEIA_APT_ALERT_THRESHOLD:-7.0}"' in text


def test_render_report_prefers_magic_story_narrative(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "summary.json").write_text(
        json.dumps(
            {
                "events": 10,
                "rules": 2,
                "matches": 3,
                "hsg_nodes": 3,
                "hsg_edges": 1,
                "alerts": {"count": 1, "threshold": 80.0},
                "magic_story_report": {
                    "alerts": [
                        {
                            "scenario_id": "scenario-m1",
                            "story_class": "outbound_callback_or_exfil_attempt",
                            "confidence": "medium",
                            "narrative": "Low-volume outbound transfer-like activity was observed.",
                        }
                    ]
                },
            }
        ),
        encoding="utf-8",
    )
    (run_dir / "alerts.jsonl").write_text(
        json.dumps(
            {
                "alert_id": "apt-alert-1",
                "scenario_id": "scenario-m1",
                "severity_score": 90.0,
                "achieved_stages": ["Exfiltration"],
                "core_entities": ["ip:1.2.3.4"],
                "match_ids": ["m1"],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    report = render_report(run_dir, top_k=5)
    assert "Low-volume outbound transfer-like activity was observed." in report
    assert "Story class: outbound_callback_or_exfil_attempt" in report
    assert "Confidence: medium" in report
