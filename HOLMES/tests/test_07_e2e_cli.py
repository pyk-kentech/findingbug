import json
from pathlib import Path

import engine.hsg.builder as hsg_builder
from engine.cli.run_pipeline import run_pipeline
from engine.io.events import EventSchemaError
import pytest
from scripts.render_holmes_text_report import render_report


def test_run_pipeline_e2e_empty_rules_creates_output_dir_files(tmp_path):
    events_path = tmp_path / "events.jsonl"
    rules_path = tmp_path / "rules.yaml"
    out_dir = tmp_path / "out"

    events_path.write_text(
        "\n".join(
            [
                '{"event_id":"e1","event_type":"proc_to_file","subject":"proc:a","object":"file:x"}',
                '{"event_id":"e2","event_type":"file_to_ip","subject":"file:x","object":"ip:1.2.3.4"}',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    rules_path.write_text("rules: []\n", encoding="utf-8")

    result = run_pipeline(str(events_path), str(rules_path), str(out_dir))

    assert out_dir.exists() and out_dir.is_dir()

    result_path = out_dir / "result.json"
    summary_path = out_dir / "summary.json"
    matches_path = out_dir / "matches.json"
    hsg_path = out_dir / "hsg.json"
    dropped_path = out_dir / "debug" / "dropped_matches.jsonl"

    assert result_path.exists()
    assert summary_path.exists()
    assert matches_path.exists()
    assert hsg_path.exists()
    assert dropped_path.exists()

    on_disk_result = json.loads(result_path.read_text(encoding="utf-8"))
    on_disk_summary = json.loads(summary_path.read_text(encoding="utf-8"))
    on_disk_matches = json.loads(matches_path.read_text(encoding="utf-8"))
    on_disk_hsg = json.loads(hsg_path.read_text(encoding="utf-8"))

    assert result["summary"]["rules"] == 0
    assert result["summary"]["matches"] == 0
    assert result["hsg"]["nodes"] == []
    assert result["hsg"]["edges"] == []

    assert on_disk_result["summary"]["matches"] == 0
    assert on_disk_summary["matches"] == 0
    assert on_disk_matches == []
    assert on_disk_hsg == {"nodes": [], "edges": []}


def test_run_pipeline_rejects_raw_darpa_cdm_input(tmp_path):
    events_path = tmp_path / "raw_darpa.jsonl"
    rules_path = tmp_path / "rules.yaml"
    out_dir = tmp_path / "out"
    events_path.write_text(
        json.dumps(
            {
                "datum": {
                    "com.bbn.tc.schema.avro.cdm18.Event": {
                        "uuid": "evt-1",
                        "typeName": "EVENT_EXECVE",
                    }
                }
            }
        )
        + "\n",
        encoding="utf-8",
    )
    rules_path.write_text("rules: []\n", encoding="utf-8")

    with pytest.raises(EventSchemaError, match="canonical event-only JSONL"):
        run_pipeline(str(events_path), str(rules_path), str(out_dir), progress=False)


def test_run_pipeline_full_summary_writes_lightweight_artifacts(tmp_path):
    events_path = tmp_path / "events.jsonl"
    rules_path = tmp_path / "rules.yaml"
    out_dir = tmp_path / "out"
    events_path.write_text(
        '{"event_id":"e1","event_type":"proc_to_file","subject":"proc:a","object":"file:x"}\n',
        encoding="utf-8",
    )
    rules_path.write_text("rules: []\n", encoding="utf-8")

    result = run_pipeline(str(events_path), str(rules_path), str(out_dir), output_mode="full-summary")

    assert result["summary"]["output_mode"] == "full-summary"
    assert (out_dir / "summary.json").exists()
    assert (out_dir / "alerts.jsonl").exists()
    assert (out_dir / "magic_family_report.json").exists()
    assert (out_dir / "story_report.json").exists()
    assert not (out_dir / "matches.json").exists()
    assert not (out_dir / "hsg.json").exists()
    assert "alert_explanation" in result["summary"]
    assert result["summary"]["summary_lite_correlation"]["enabled"] is False


def test_run_pipeline_full_summary_can_build_lightweight_correlation(tmp_path, monkeypatch):
    repo_root = Path(__file__).resolve().parents[1]
    events_path = repo_root / "experiments" / "sample.jsonl"
    rules_path = repo_root / "rules" / "test_rules.yaml"
    out_dir = tmp_path / "out"
    monkeypatch.setenv("HOLMES_FULL_SUMMARY_CORRELATION_MAX_MATCHES", "100")

    result = run_pipeline(
        str(events_path),
        str(rules_path),
        str(out_dir),
        output_mode="full-summary",
        apt_alert_threshold=7.0,
    )

    assert result["summary"]["output_mode"] == "full-summary"
    assert result["summary"]["summary_lite_correlation"]["enabled"] is True
    assert result["summary"]["matches"] == 4
    assert result["summary"]["hsg_edges"] >= 1
    assert not (out_dir / "matches.json").exists()
    assert not (out_dir / "hsg.json").exists()


def test_run_pipeline_full_summary_adds_campaign_aggregate_alert(tmp_path, monkeypatch):
    events_path = tmp_path / "events.jsonl"
    rules_path = tmp_path / "rules.yaml"
    out_dir = tmp_path / "out"
    events_path.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "event_id": "e1",
                        "event_type": "event_execute",
                        "subject": "proc_guid:p1",
                        "object": "entity:file",
                        "Image": "/usr/bin/firefox",
                        "CommandLine": "firefox",
                        "cdr": {"semantic_relations": [{"relation": "execute", "src": "proc_guid:p1", "dst": "entity:file"}]},
                    }
                ),
                json.dumps(
                    {
                        "event_id": "e2",
                        "event_type": "event_sendto",
                        "subject": "proc_guid:p1",
                        "object": "ip:128.55.12.10",
                        "Image": "/usr/bin/firefox",
                        "CommandLine": "firefox",
                        "cdr": {"semantic_relations": [{"relation": "connect", "src": "proc_guid:p1", "dst": "ip:128.55.12.10"}]},
                    }
                ),
                json.dumps(
                    {
                        "event_id": "e3",
                        "event_type": "event_clone",
                        "subject": "proc_guid:p1",
                        "object": "proc_guid:p2",
                        "Image": "bash",
                        "CommandLine": "bash",
                        "TargetImage": "sudo",
                        "cdr": {"semantic_relations": [{"relation": "spawn", "src": "proc_guid:p1", "dst": "proc_guid:p2"}]},
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    rules_path.write_text(
        "\n".join(
            [
                "rules:",
                "  - rule_id: R_FIREFOX",
                "    name: firefox",
                "    apt_stage: Initial Compromise",
                "    stage: 1",
                "    severity: 8",
                "    match_logic:",
                "      engine: sigma",
                "      condition:",
                "        compiled: {type: selector_ref, selector: firefox}",
                "      selectors:",
                "        firefox:",
                "          type: object",
                "          items:",
                "            - type: field_match",
                "              field: Image",
                "              modifiers: [contains]",
                "              value: {type: literal, value: firefox}",
                "  - rule_id: R_CONNECT",
                "    name: connect",
                "    apt_stage: Establish Foothold",
                "    stage: 2",
                "    severity: 9",
                "    match_logic:",
                "      engine: sigma",
                "      condition:",
                "        compiled: {type: selector_ref, selector: connect}",
                "      selectors:",
                "        connect:",
                "          type: object",
                "          items:",
                "            - type: field_match",
                "              field: cdr.semantic_relations",
                "              modifiers: [contains]",
                "              value: {type: literal, value: connect}",
                "  - rule_id: R_SUDO",
                "    name: sudo",
                "    apt_stage: Privilege Escalation",
                "    stage: 4",
                "    severity: 9",
                "    match_logic:",
                "      engine: sigma",
                "      condition:",
                "        compiled: {type: selector_ref, selector: sudo}",
                "      selectors:",
                "        sudo:",
                "          type: object",
                "          items:",
                "            - type: field_match",
                "              field: TargetImage",
                "              modifiers: [contains]",
                "              value: {type: literal, value: sudo}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("HOLMES_MATCHER_BATCH_PRECOMPUTE", "1")
    monkeypatch.setenv("HOLMES_PROCESS_BATCH_SIZE", "3")

    result = run_pipeline(
        str(events_path),
        str(rules_path),
        str(out_dir),
        output_mode="full-summary",
        apt_alert_threshold=7.0,
    )
    alerts = [json.loads(line) for line in (out_dir / "alerts.jsonl").read_text(encoding="utf-8").splitlines()]
    campaign = next(alert for alert in alerts if alert["scenario_id"] == "summary-campaign-1")

    assert result["summary"]["alerts"]["count"] >= 1
    perf = result["summary"]["performance_metrics"]
    assert perf["matcher_batch_precompute_enabled"] is True
    assert perf["graph_edge_hook_time_seconds"] == 0.0
    assert perf["matcher_rule_event_pairs_total"] >= 3
    assert perf["matcher_rule_event_candidates"] >= 3
    assert "matcher_prefilter_saved_ratio" in perf
    assert {"Initial Compromise", "Establish Foothold", "Privilege Escalation"}.issubset(
        set(campaign["achieved_stages"])
    )
    assert "artifact:firefox" in campaign["core_entities"]
    assert "artifact:sudo" in campaign["core_entities"]
    assert "ip:128.55.12.10" in campaign["core_entities"]


def test_summary_lite_campaign_keeps_rare_ips_and_sensitive_files():
    from engine.stream.runner import StreamingEngine

    ordered = sorted(
        [
            "ip:9.9.9.9",
            "file:/var/log/noise",
            "file:/etc/shadow",
            "artifact:firefox",
            "ip:61.130.69.232",
            "file:/usr/home/user/eraseme/www.hbo.com/noise.gif",
        ],
        key=lambda entity: StreamingEngine._summary_lite_entity_sort_key(
            entity,
            {"ip:9.9.9.9": 100, "ip:61.130.69.232": 1}.get(entity, 0),
        ),
    )

    assert ordered[:3] == ["artifact:firefox", "file:/etc/shadow", "ip:61.130.69.232"]
    assert ordered.index("ip:9.9.9.9") < ordered.index("file:/usr/home/user/eraseme/www.hbo.com/noise.gif")


def test_render_report_separates_campaign_coverage_from_representative_traces(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "summary.json").write_text(
        json.dumps(
            {
                "events": 100,
                "rules": 3,
                "matches": 12,
                "hsg_nodes": 12,
                "hsg_edges": 0,
                "alerts": {"count": 2, "threshold": 7.0},
            }
        ),
        encoding="utf-8",
    )
    campaign_entities = [
        "artifact:firefox",
        "artifact:sudo",
        "artifact:ssh",
        "artifact:shell",
        "ip:10.0.0.1",
        "ip:10.0.0.2",
        "ip:10.0.0.3",
        "ip:10.0.0.4",
        "ip:10.0.0.5",
        "ip:10.0.0.6",
        "proc_guid:p1",
        "proc_guid:p2",
        "proc_guid:p3",
        "proc_guid:p4",
        "proc_guid:p5",
        "proc_guid:p6",
    ]
    (run_dir / "alerts.jsonl").write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "alert_id": "a-campaign",
                        "scenario_id": "summary-campaign-1",
                        "severity_score": 10.0,
                        "achieved_stages": [
                            "Initial Compromise",
                            "Establish Foothold",
                            "Privilege Escalation",
                        ],
                        "core_entities": campaign_entities,
                        "match_ids": [f"m{i}" for i in range(12)],
                    }
                ),
                json.dumps(
                    {
                        "alert_id": "a-trace",
                        "scenario_id": "scenario-m7",
                        "severity_score": 9.0,
                        "achieved_stages": ["Establish Foothold"],
                        "core_entities": ["artifact:firefox", "ip:10.0.0.1", "proc_guid:p7"],
                        "match_ids": ["m7"],
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = render_report(run_dir, top_k=5)

    assert "Campaign Coverage Finding" in report
    assert "Representative Findings" in report
    assert "Representative evidence summary:" in report
    assert "Full entity list retained in alerts.jsonl." in report
    assert "1. summary-campaign-1" in report
    assert "1. scenario-m7" in report
    assert "External IPs: ip:10.0.0.1, ip:10.0.0.2, ip:10.0.0.3, ip:10.0.0.4, ip:10.0.0.5 (+1 more)" in report
    assert "Process IDs: proc_guid:p1, proc_guid:p2, proc_guid:p3, proc_guid:p4, proc_guid:p5 (+1 more)" in report


def test_run_pipeline_sample_with_test_rules_has_expected_matches_and_hsg_relations(tmp_path):
    repo_root = Path(__file__).resolve().parents[1]
    events_path = repo_root / "experiments" / "sample.jsonl"
    rules_path = repo_root / "rules" / "test_rules.yaml"
    out_dir = tmp_path / "out"

    result = run_pipeline(str(events_path), str(rules_path), str(out_dir))
    summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))

    assert result["summary"]["matches"] == 4
    assert summary["matches"] == 4
    assert summary["noise_filter"]["dropped"]["matches"] == 0
    hsg = json.loads((out_dir / "hsg.json").read_text(encoding="utf-8"))
    relations = [edge["relation"] for edge in hsg["edges"]]
    assert relations.count("shared_entity") == 1
    assert relations.count("graph_path") >= 1
    # Unified MAC model: graph_path weight is inverse |MAC|, which is 1.0 on the sample chain.
    assert abs(float(summary["top_scenarios"][0]["score"]) - 4.0) <= 1e-9


def test_graph_path_directionality_by_flipped_binding_config(tmp_path, monkeypatch):
    repo_root = Path(__file__).resolve().parents[1]
    events_path = repo_root / "experiments" / "sample.jsonl"
    rules_path = tmp_path / "rules_direction.yaml"
    out_ok = tmp_path / "out_ok"
    out_rev = tmp_path / "out_rev"

    rules_path.write_text(
        "\n".join(
            [
                "rules:",
                "  - rule_id: TEST_PROC_TO_PROC_GP",
                "    name: direction test left",
                "    source_types: [process]",
                "    target_types: [process]",
                "    prerequisites: [graph_path]",
                "    event_predicate:",
                "      event_type: proc_to_proc",
                "  - rule_id: TEST_FILE_TO_IP_GP",
                "    name: direction test right",
                "    source_types: [file]",
                "    target_types: [ip]",
                "    prerequisites: [graph_path]",
                "    event_predicate:",
                "      event_type: file_to_ip",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(
        hsg_builder,
        "GRAPH_PATH_ALLOWLIST",
        {("TEST_PROC_TO_PROC_GP", "TEST_FILE_TO_IP_GP")},
    )
    monkeypatch.setattr(
        hsg_builder,
        "PREREQ_CONFIG",
        {"graph_path": {"from_binding": "subject", "to_binding": "object", "max_path_factor": "0.0"}},
    )
    run_pipeline(str(events_path), str(rules_path), str(out_ok))
    hsg_ok = json.loads((out_ok / "hsg.json").read_text(encoding="utf-8"))
    rel_ok = [e["relation"] for e in hsg_ok["edges"]]
    assert "graph_path" in rel_ok

    monkeypatch.setattr(
        hsg_builder,
        "PREREQ_CONFIG",
        {"graph_path": {"from_binding": "object", "to_binding": "subject", "max_path_factor": "0.0"}},
    )
    run_pipeline(str(events_path), str(rules_path), str(out_rev))
    hsg_rev = json.loads((out_rev / "hsg.json").read_text(encoding="utf-8"))
    rel_rev = [e["relation"] for e in hsg_rev["edges"]]
    assert "graph_path" not in rel_rev


def test_graph_path_edge_weight_is_serialized_and_positive(tmp_path):
    repo_root = Path(__file__).resolve().parents[1]
    events_path = repo_root / "experiments" / "sample.jsonl"
    rules_path = repo_root / "rules" / "test_rules.yaml"
    out_dir = tmp_path / "out"

    run_pipeline(str(events_path), str(rules_path), str(out_dir))
    hsg = json.loads((out_dir / "hsg.json").read_text(encoding="utf-8"))
    nodes = {n["match_id"]: n["rule_id"] for n in hsg["nodes"]}

    target_edges = [
        e
        for e in hsg["edges"]
        if e["relation"] == "graph_path"
        and nodes[e["src"]] == "TEST_PROC_TO_FILE"
        and nodes[e["dst"]] == "TEST_FILE_TO_IP"
    ]
    assert target_edges
    weight = float(target_edges[0]["weight"])
    assert weight > 0.0
    assert abs(weight - 1.0) <= 1e-9


def test_run_pipeline_alpha_changes_top_scenario_score(tmp_path):
    repo_root = Path(__file__).resolve().parents[1]
    events_path = repo_root / "experiments" / "sample.jsonl"
    rules_path = repo_root / "rules" / "test_rules.yaml"
    out0 = tmp_path / "out0"
    out1 = tmp_path / "out1"
    out2 = tmp_path / "out2"

    s0 = run_pipeline(str(events_path), str(rules_path), str(out0), alpha=0.0)["summary"]["top_scenarios"][0]["score"]
    s1 = run_pipeline(str(events_path), str(rules_path), str(out1), alpha=1.0)["summary"]["top_scenarios"][0]["score"]
    s2 = run_pipeline(str(events_path), str(rules_path), str(out2), alpha=2.0)["summary"]["top_scenarios"][0]["score"]

    assert abs(float(s0) - 3.0) <= 1e-9
    assert abs(float(s1) - 4.0) <= 1e-9
    assert abs(float(s2) - 5.0) <= 1e-9
