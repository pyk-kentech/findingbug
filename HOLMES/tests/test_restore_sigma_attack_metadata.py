import json

from scripts.restore_sigma_attack_metadata import load_sigma_attack_metadata, restore_attack_metadata


def test_restore_attack_metadata_by_title_without_touching_detection_fields(tmp_path):
    sigma_root = tmp_path / "sigma"
    sigma_root.mkdir()
    (sigma_root / "proc_creation_win_dump.yml").write_text(
        "\n".join(
            [
                "title: Suspicious Credential Dump",
                "id: 11111111-1111-1111-1111-111111111111",
                "tags:",
                "  - attack.credential-access",
                "  - attack.t1003.001",
                "  - attack.g0010",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    bundle = {
        "rules": [
            {
                "rule_id": "R1",
                "name": "Suspicious Credential Dump",
                "apt_stage": "Internal Recon",
                "severity": 5.0,
                "match_logic": {"engine": "sigma"},
                "metadata": {"source_rule_path": "hholmes_windows/process_creation/other.json"},
            }
        ]
    }

    restored, report = restore_attack_metadata(bundle, load_sigma_attack_metadata([sigma_root]))

    rule = restored["rules"][0]
    assert report["matched"] == 1
    assert rule["apt_stage"] == "Internal Recon"
    assert rule["severity"] == 5.0
    assert rule["match_logic"] == {"engine": "sigma"}
    assert "tactic" not in rule
    assert "technique" not in rule
    assert rule["metadata"]["attack_tags"] == [
        "attack.credential-access",
        "attack.t1003.001",
        "attack.g0010",
    ]
    assert rule["metadata"]["mitre_tactics"] == ["credential-access"]
    assert rule["metadata"]["mitre_techniques"] == ["T1003.001"]
    assert rule["metadata"]["attack_other_tags"] == ["attack.g0010"]


def test_restore_attack_metadata_by_source_stem_when_title_differs(tmp_path):
    sigma_root = tmp_path / "sigma"
    sigma_root.mkdir()
    (sigma_root / "proc_creation_win_encoded_powershell.yml").write_text(
        "\n".join(
            [
                "title: Encoded PowerShell Command",
                "tags:",
                "  - attack.defense-evasion",
                "  - attack.t1027",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    bundle = {
        "rules": [
            {
                "rule_id": "R2",
                "name": "LLM renamed this rule",
                "metadata": {
                    "source_rule_path": "hholmes_windows/process_creation/proc_creation_win_encoded_powershell.json"
                },
            }
        ]
    }

    restored, report = restore_attack_metadata(bundle, load_sigma_attack_metadata([sigma_root]))

    assert report["matched"] == 1
    assert report["matched_by_source_stem"] == 1
    assert restored["rules"][0]["metadata"]["mitre_tactics"] == ["defense-evasion"]
    assert restored["rules"][0]["metadata"]["mitre_techniques"] == ["T1027"]


def test_restore_attack_metadata_cli_round_trip(tmp_path):
    sigma_root = tmp_path / "sigma"
    sigma_root.mkdir()
    (sigma_root / "rule.yml").write_text(
        "title: Test Rule\ntags:\n  - attack.execution\n  - attack.t1059\n",
        encoding="utf-8",
    )
    bundle = tmp_path / "rules.json"
    out = tmp_path / "out.json"
    report = tmp_path / "report.json"
    bundle.write_text(json.dumps({"rules": [{"rule_id": "R", "name": "Test Rule"}]}), encoding="utf-8")

    from scripts.restore_sigma_attack_metadata import main
    import sys

    old_argv = sys.argv
    try:
        sys.argv = [
            "restore_sigma_attack_metadata.py",
            "--input",
            str(bundle),
            "--output",
            str(out),
            "--report",
            str(report),
            "--sigma-root",
            str(sigma_root),
        ]
        assert main() == 0
    finally:
        sys.argv = old_argv

    restored = json.loads(out.read_text(encoding="utf-8"))
    assert restored["rules"][0]["metadata"]["mitre_tactics"] == ["execution"]
    assert json.loads(report.read_text(encoding="utf-8"))["matched_pct"] == 100.0
