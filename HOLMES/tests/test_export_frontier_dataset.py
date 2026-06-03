import json

from scripts.export_frontier_dataset import _infer_magic_family, export_frontier_dataset


def _write_jsonl(path, rows):
    path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")


def test_export_frontier_dataset_labels_next_unseen_technique(tmp_path):
    rules = tmp_path / "rules.yaml"
    rules.write_text(
        """
rules:
  - rule_id: R_A
    name: first
    event_predicate:
      event_type: alpha
    metadata:
      mitre_tactics: [execution]
      mitre_techniques: [T1000]
  - rule_id: R_B
    name: second
    event_predicate:
      event_type: beta
    metadata:
      mitre_tactics: [defense-evasion]
      mitre_techniques: [T1001]
  - rule_id: R_C
    name: third
    event_predicate:
      event_type: gamma
    metadata:
      mitre_tactics: [credential-access]
      mitre_techniques: [T1002]
""".strip(),
        encoding="utf-8",
    )
    events = tmp_path / "events.jsonl"
    _write_jsonl(
        events,
        [
            {"event_id": "e1", "event_type": "alpha", "subject": "proc:p1", "object": "file:f1"},
            {"event_id": "e2", "event_type": "beta", "subject": "proc:p1", "object": "file:f2"},
            {"event_id": "e3", "event_type": "beta", "subject": "proc:p1", "object": "file:f3"},
            {"event_id": "e4", "event_type": "gamma", "subject": "proc:p1", "object": "file:f4"},
        ],
    )
    out = tmp_path / "frontier.jsonl"

    summary = export_frontier_dataset(
        events_path=events,
        rules_path=rules,
        out_path=out,
        event_horizon=3,
        max_hsg_nodes=10,
        max_hsg_edges=10,
        snapshot_format="graph",
    )

    rows = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    assert summary["events_processed"] == 4
    assert summary["matches"] == 4
    assert summary["snapshots"] == 3
    assert summary["labeled_snapshots"] == 2
    assert rows[0]["event_id"] == "e1"
    assert rows[0]["observed_techniques"] == ["T1000"]
    assert rows[0]["label_next_technique"] == "T1001"
    assert rows[0]["label_event_index"] == 2
    assert rows[0]["early_warning_events"] == 1
    assert rows[1]["event_id"] == "e2"
    assert rows[1]["observed_techniques"] == ["T1000", "T1001"]
    assert rows[1]["label_next_technique"] == "T1002"
    assert rows[1]["label_event_index"] == 4
    assert rows[2]["event_id"] == "e4"
    assert rows[2]["label_next_technique"] is None
    assert rows[0]["hsg_nodes"][0]["techniques"] == ["T1000"]


def test_export_frontier_dataset_can_snapshot_every_match_and_use_external_map(tmp_path):
    rules = tmp_path / "rules.yaml"
    rules.write_text(
        """
rules:
  - rule_id: R_A
    name: first
    event_predicate:
      event_type: alpha
  - rule_id: R_B
    name: second
    event_predicate:
      event_type: beta
""".strip(),
        encoding="utf-8",
    )
    attack_map = tmp_path / "attack_map.yaml"
    attack_map.write_text(
        """
rules:
  R_A:
    techniques: [T2000]
    tactics: [execution]
  R_B:
    techniques: [T2001]
    tactics: [persistence]
""".strip(),
        encoding="utf-8",
    )
    events = tmp_path / "events.jsonl"
    _write_jsonl(
        events,
        [
            {"event_id": "e1", "event_type": "alpha", "subject": "proc:p1", "object": "file:f1"},
            {"event_id": "e2", "event_type": "alpha", "subject": "proc:p1", "object": "file:f2"},
            {"event_id": "e3", "event_type": "beta", "subject": "proc:p1", "object": "file:f3"},
        ],
    )
    out = tmp_path / "frontier.jsonl"

    summary = export_frontier_dataset(
        events_path=events,
        rules_path=rules,
        out_path=out,
        event_horizon=5,
        rule_attack_map_path=attack_map,
        snapshot_on="new_match",
        max_hsg_nodes=0,
        max_hsg_edges=0,
    )

    rows = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    assert summary["snapshots"] == 3
    assert rows[0]["observed_techniques"] == ["T2000"]
    assert rows[0]["label_next_technique"] == "T2001"
    assert rows[1]["observed_techniques"] == ["T2000"]
    assert rows[1]["label_next_technique"] == "T2001"
    assert rows[0]["hsg_nodes"] == []
    assert rows[0]["hsg_edges"] == []


def test_export_frontier_dataset_uses_magic_matches_as_features_not_labels(tmp_path, monkeypatch):
    monkeypatch.setenv("HOLMES_MAGIC_ENABLE", "1")
    monkeypatch.setenv("HOLMES_MAGIC_MODE", "stub")
    monkeypatch.setenv("HOLMES_MAGIC_STUB_RULE_ID", "MAGIC_ANOMALOUS_NETWORK_PATH")
    monkeypatch.setenv("HOLMES_MAGIC_COOLDOWN_SECONDS", "0")

    rules = tmp_path / "rules.yaml"
    rules.write_text(
        """
rules:
  - rule_id: R_B
    name: second
    event_predicate:
      event_type: beta
    metadata:
      mitre_tactics: [command-and-control]
      mitre_techniques: [T1105]
""".strip(),
        encoding="utf-8",
    )
    events = tmp_path / "events.jsonl"
    _write_jsonl(
        events,
        [
            {
                "event_id": "e1",
                "event_type": "alpha",
                "subject": "proc:p1",
                "object": "ip:8.8.8.8",
                "holmes_magic_stub": True,
            },
            {"event_id": "e2", "event_type": "beta", "subject": "proc:p1", "object": "file:f1"},
        ],
    )
    out = tmp_path / "frontier.jsonl"

    summary = export_frontier_dataset(
        events_path=events,
        rules_path=rules,
        out_path=out,
        event_horizon=10,
        snapshot_on="new_match",
        max_hsg_nodes=10,
        max_hsg_edges=10,
    )

    rows = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    assert summary["magic_matches"] == 1
    assert rows[0]["observed_magic_families"] == ["network"]
    assert rows[0]["new_matches"][0]["source"] == "magic"
    assert rows[0]["new_matches"][0]["magic_family"] == "network"
    assert rows[0]["new_matches"][0]["label_eligible"] is False
    assert rows[0]["observed_techniques"] == []
    assert rows[0]["label_next_technique"] == "T1105"
    assert rows[1]["new_matches"][0]["source"] == "rule"
    assert rows[1]["new_matches"][0]["label_eligible"] is True


def test_export_frontier_dataset_writes_memory_report_jsonl(tmp_path):
    rules = tmp_path / "rules.yaml"
    rules.write_text(
        """
rules:
  - rule_id: R_A
    name: first
    event_predicate:
      event_type: alpha
    metadata:
      mitre_tactics: [execution]
      mitre_techniques: [T1000]
""".strip(),
        encoding="utf-8",
    )
    events = tmp_path / "events.jsonl"
    _write_jsonl(
        events,
        [
            {"event_id": "e1", "event_type": "alpha", "subject": "proc:p1", "object": "file:f1"},
            {"event_id": "e2", "event_type": "noop", "subject": "proc:p1", "object": "file:f2"},
        ],
    )
    out = tmp_path / "frontier.jsonl"

    summary = export_frontier_dataset(
        events_path=events,
        rules_path=rules,
        out_path=out,
        event_horizon=5,
        memory_report_every=1,
    )

    report_path = tmp_path / "frontier.jsonl.memory.jsonl"
    report_rows = [json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines()]
    assert summary["memory_report_path"] == str(report_path)
    assert summary["memory_reports"] == 2
    assert report_rows[0]["event_index"] == 1
    assert report_rows[1]["event_index"] == 2
    assert report_rows[0]["rss_mb"] >= 0.0
    assert "matches" in report_rows[0]
    assert "hsg_nodes" in report_rows[0]
    assert "hsg_builder_matches" in report_rows[0]
    assert "hsg_builder_pending_matches" in report_rows[0]
    assert "graph_nodes" in report_rows[0]
    assert "version_nodes" in report_rows[0]
    assert "runtime_edges" in report_rows[0]
    assert "ancestor_entries" in report_rows[0]
    assert "min_dist_entries" in report_rows[0]
    assert "online_index_node_mappers" in report_rows[0]
    assert "magic_matches" in report_rows[0]


def test_infer_magic_family_uses_canonical_magic_family_taxonomy():
    assert _infer_magic_family("MAGIC_ANY", {"magic_family": "exfil"}) == "exfil"
    assert _infer_magic_family("MAGIC_ANY", {"heuristic": "credential_file_access"}) == "credential"
    assert _infer_magic_family("MAGIC_ANY", {"heuristic": "generic_sensitive_file_access"}) == "recon"
    assert _infer_magic_family("MAGIC_ANY", {"heuristic": "service_to_shell"}) == "service"
    assert _infer_magic_family("MAGIC_ANY", {"heuristic": "shell_external_connect"}) == "network"
    assert _infer_magic_family("MAGIC_ANY", {"heuristic": "external_transfer"}) == "exfil"
    assert _infer_magic_family("MAGIC_ANOMALOUS_CREDENTIAL_ACCESS") == "credential"
    assert _infer_magic_family("MAGIC_ANOMALOUS_EXFIL_PATH") == "exfil"
    assert _infer_magic_family("MAGIC_ANOMALOUS_NETWORK_PATH") == "network"
    assert _infer_magic_family("MAGIC_ANOMALOUS_PROCESS_TREE") == "service"
    assert _infer_magic_family("MAGIC_ANOMALOUS_PROCESS_EXEC") == "recon"
