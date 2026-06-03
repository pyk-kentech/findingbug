import json
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from engine.analysis.stage_semantics import build_alert_substories, explain_alert_stage_semantics
from scripts.explain_holmes_stories import build_story_report


def test_low_volume_exfil_labeled_signal_is_callback_not_confirmed_exfil():
    alert = {
        "achieved_stages": ["Initial Compromise", "Exfiltration"],
        "core_entities": ["proc_guid:p1", "ip:203.0.113.10"],
    }
    matches = [
        {
            "match_id": "m1",
            "rule_id": "MAGIC_ANOMALOUS_EXFIL_PATH",
            "event_ids": ["e1"],
            "metadata": {
                "synthetic": True,
                "magic_family": "exfil",
                "heuristic": "external_transfer",
            },
        }
    ]

    story = explain_alert_stage_semantics(
        alert=alert,
        matches=matches,
        event_bytes_by_id={"e1": 1200},
    )

    assert story["story_class"] == "callback_only"
    assert "Exfiltration" not in story["evidence"]["interpreted_stages"]
    assert story["evidence"]["low_volume_transfer_count"] == 1


def test_high_volume_transfer_remains_exfil_like_activity():
    alert = {
        "achieved_stages": ["Initial Compromise", "Exfiltration"],
        "core_entities": ["proc_guid:p1", "ip:203.0.113.10"],
    }
    matches = [
        {
            "match_id": "m1",
            "rule_id": "MAGIC_ANOMALOUS_EXFIL_PATH",
            "event_ids": ["e1"],
            "metadata": {
                "synthetic": True,
                "magic_family": "exfil",
                "heuristic": "external_transfer",
            },
        }
    ]

    story = explain_alert_stage_semantics(
        alert=alert,
        matches=matches,
        event_bytes_by_id={"e1": 250_000},
    )

    assert story["story_class"] == "exfil_like_activity"
    assert "Exfiltration" in story["evidence"]["interpreted_stages"]
    assert story["evidence"]["high_volume_transfer_count"] == 1


def test_offline_story_report_uses_alerts_and_matches_without_ground_truth(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "alerts.jsonl").write_text(
        json.dumps(
            {
                "alert_id": "apt-alert-1",
                "scenario_id": "scenario-m1",
                "achieved_stages": ["Exfiltration"],
                "core_entities": ["ip:203.0.113.10"],
                "match_ids": ["m1"],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (run_dir / "matches.json").write_text(
        json.dumps(
            [
                {
                    "match_id": "m1",
                    "rule_id": "MAGIC_ANOMALOUS_NETWORK_PATH",
                    "event_ids": ["e1"],
                    "metadata": {
                        "synthetic": True,
                        "magic_family": "network",
                        "heuristic": "rare_external_connect",
                    },
                }
            ]
        ),
        encoding="utf-8",
    )

    report = build_story_report(run_dir)

    assert report["mode"] == "post_detection_stage_semantics"
    assert report["alerts"][0]["story_class"] == "callback_only"
    assert "Exfiltration" not in report["alerts"][0]["evidence"]["interpreted_stages"]


def test_failed_follow_on_attempt_when_late_stage_lacks_independent_network_evidence():
    alert = {
        "achieved_stages": ["Exfiltration"],
        "core_entities": ["proc_guid:p1", "file:/tmp/drop.bin"],
    }
    matches = [
        {
            "match_id": "m1",
            "rule_id": "DARPA_EXFIL_REMOTE_CONNECT",
            "event_ids": ["e1"],
            "metadata": {},
        }
    ]

    story = explain_alert_stage_semantics(
        alert=alert,
        matches=matches,
        event_bytes_by_id={"e1": 0},
    )

    assert story["story_class"] == "failed_follow_on_attempt"
    assert story["confidence"] == "medium"
    assert story["evidence"]["interpreted_stages"] == []


def test_remote_connect_only_exfil_alert_is_failed_follow_on_attempt():
    alert = {
        "achieved_stages": ["Exfiltration"],
        "core_entities": ["proc_guid:p1", "ip:203.0.113.10"],
    }
    matches = [
        {
            "match_id": "m1",
            "rule_id": "DARPA_EXFIL_REMOTE_CONNECT",
            "event_ids": ["e1"],
            "bindings": {"subject": "proc_guid:p1", "object": "ip:203.0.113.10"},
            "metadata": {},
        },
        {
            "match_id": "m2",
            "rule_id": "DARPA_EXFIL_REMOTE_CONNECT",
            "event_ids": ["e2"],
            "bindings": {"subject": "proc_guid:p1", "object": "ip:203.0.113.10"},
            "metadata": {},
        },
    ]

    story = explain_alert_stage_semantics(
        alert=alert,
        matches=matches,
        event_bytes_by_id={"e1": 0, "e2": 0},
    )

    assert story["story_class"] == "failed_follow_on_attempt"
    assert story["evidence"]["remote_connect_rule_count"] == 2


def test_remote_connect_fanout_stays_callback_only():
    alert = {
        "achieved_stages": ["Establish Foothold"],
        "core_entities": ["ip:203.0.113.10"],
    }
    matches = [
        {
            "match_id": "m1",
            "rule_id": "DARPA_EXFIL_REMOTE_CONNECT",
            "event_ids": ["e1"],
            "bindings": {"subject": "proc_guid:p1", "object": "ip:203.0.113.10"},
            "metadata": {},
        },
        {
            "match_id": "m2",
            "rule_id": "DARPA_EXFIL_REMOTE_CONNECT",
            "event_ids": ["e2"],
            "bindings": {"subject": "proc_guid:p2", "object": "ip:203.0.113.10"},
            "metadata": {},
        },
        {
            "match_id": "m3",
            "rule_id": "DARPA_EXFIL_REMOTE_CONNECT",
            "event_ids": ["e3"],
            "bindings": {"subject": "proc_guid:p3", "object": "ip:203.0.113.10"},
            "metadata": {},
        },
    ]

    story = explain_alert_stage_semantics(
        alert=alert,
        matches=matches,
        event_bytes_by_id={"e1": 0, "e2": 0, "e3": 0},
    )

    assert story["story_class"] == "callback_only"
    assert story["evidence"]["remote_connect_subject_count"] == 3


def test_substories_split_service_and_callback_activity():
    alert = {
        "achieved_stages": ["Initial Compromise", "Exfiltration", "Internal Recon"],
        "core_entities": ["proc_guid:p1", "ip:203.0.113.10"],
    }
    matches = [
        {
            "match_id": "m1",
            "rule_id": "MAGIC_ANOMALOUS_PROCESS_TREE",
            "event_ids": ["e1"],
            "metadata": {
                "synthetic": True,
                "magic_family": "service",
                "heuristic": "service_to_shell",
            },
        },
        {
            "match_id": "m2",
            "rule_id": "DARPA_EXFIL_REMOTE_CONNECT",
            "event_ids": ["e2"],
            "metadata": {},
        },
    ]

    substories = build_alert_substories(
        alert=alert,
        matches=matches,
        event_bytes_by_id={"e1": 0, "e2": 0},
    )

    labels = {row["label"]: row["story_class"] for row in substories}
    assert labels["service:service_to_shell"] in {
        "stage_correlated_activity",
        "failed_persistence_or_follow_on",
        "recon_centered",
    }
    assert labels["network_callback"] in {"callback_only", "failed_follow_on_attempt"}
