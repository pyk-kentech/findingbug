from pathlib import Path

from engine.core.graph import ProvenanceGraph
from engine.core.matcher import Matcher
from engine.io.events import Event, normalize_event
from engine.rules.schema import RuleSet, load_rules, load_rules_json, load_rules_yaml


def test_matcher_returns_zero_when_no_rules():
    events = [Event(event_id="e1", ts=None, event_type="x", subject="a", object="b", raw={})]
    graph = ProvenanceGraph()
    graph.add_events(events)

    matches = Matcher().match(graph=graph, ruleset=RuleSet(), events=events)

    assert matches == []


def test_matcher_generates_one_match_for_exec_event_predicate_rule():
    events = [
        Event(
            event_id="e1",
            ts=None,
            event_type="file_to_proc",
            subject="file:/bin/x",
            object="proc:new",
            raw={"op": "exec"},
        ),
        Event(
            event_id="e2",
            ts=None,
            event_type="read",
            subject="proc:new",
            object="file:/tmp/y",
            raw={"op": "read"},
        ),
    ]
    graph = ProvenanceGraph()
    graph.add_events(events)

    rules_path = Path(__file__).resolve().parents[1] / "experiments" / "rules_test.yaml"
    ruleset = load_rules_yaml(rules_path)
    matches = Matcher().match(graph=graph, ruleset=ruleset, events=events)

    assert len(matches) == 1
    assert matches[0].rule_id == "test-op-exec"
    assert matches[0].event_ids == ["e1"]


def test_matcher_generates_one_match_for_event_type_predicate_rule(tmp_path):
    events = [
        Event(event_id="e1", ts=None, event_type="proc_to_file", subject="proc:a", object="file:x", raw={}),
        Event(event_id="e2", ts=None, event_type="read", subject="proc:a", object="file:y", raw={}),
    ]
    graph = ProvenanceGraph()
    graph.add_events(events)

    rules_path = tmp_path / "rules_event_type.yaml"
    rules_path.write_text(
        "\n".join(
            [
                "rules:",
                "  - rule_id: test-event-type",
                "    name: test only",
                "    event_predicate:",
                "      event_type: proc_to_file",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    ruleset = load_rules_yaml(rules_path)
    matches = Matcher().match(graph=graph, ruleset=ruleset, events=events)

    assert len(matches) == 1
    assert matches[0].rule_id == "test-event-type"
    assert matches[0].event_ids == ["e1"]


def test_matcher_records_prefilter_profile_for_event_type_predicates(tmp_path):
    events = [
        Event(event_id="e1", ts=None, event_type="event_sendto", subject="proc:a", object="ip:1.2.3.4", raw={}),
        Event(event_id="e2", ts=None, event_type="event_read", subject="proc:a", object="file:x", raw={}),
    ]
    graph = ProvenanceGraph()
    graph.add_events(events)

    rules_path = tmp_path / "rules_profile.yaml"
    rules_path.write_text(
        "\n".join(
            [
                "rules:",
                "  - rule_id: sendto-only",
                "    name: sendto only",
                "    event_predicate:",
                "      event_type: event_sendto",
                "  - rule_id: all-events",
                "    name: all events",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    ruleset = load_rules_yaml(rules_path)
    matcher = Matcher()
    matches = matcher.match(graph=graph, ruleset=ruleset, events=events)

    assert len(matches) == 3
    assert matcher.last_match_profile["rule_event_pairs_total"] == 4
    assert matcher.last_match_profile["rule_event_candidates"] == 3
    assert matcher.last_match_profile["rule_event_pairs_saved_by_prefilter"] == 1
    assert matcher.last_match_profile["matches_emitted"] == 3


def test_matcher_combines_event_predicate_with_sigma_match_logic(tmp_path):
    events = [
        Event(
            event_id="e1",
            ts=None,
            event_type="event_sendto",
            subject="proc:a",
            object="ip:203.0.113.10",
            raw={"event_type": "event_sendto", "Image": "/usr/bin/firefox"},
        ),
        Event(
            event_id="e2",
            ts=None,
            event_type="event_sendto",
            subject="proc:b",
            object="ip:203.0.113.10",
            raw={"event_type": "event_sendto", "Image": "/usr/bin/curl"},
        ),
        Event(
            event_id="e3",
            ts=None,
            event_type="event_recvfrom",
            subject="proc:c",
            object="ip:203.0.113.10",
            raw={"event_type": "event_recvfrom", "Image": "/usr/bin/firefox"},
        ),
    ]
    graph = ProvenanceGraph()
    graph.add_events(events)

    rules_path = tmp_path / "rules_event_predicate_and_sigma.yaml"
    rules_path.write_text(
        "\n".join(
            [
                "rules:",
                "  - rule_id: sendto-firefox",
                "    name: sendto firefox",
                "    event_predicate:",
                "      event_type: event_sendto",
                "    match_logic:",
                "      engine: sigma",
                "      condition:",
                "        compiled:",
                "          type: selector_ref",
                "          selector: sel_firefox",
                "      selectors:",
                "        sel_firefox:",
                "          type: object",
                "          items:",
                "            - type: field_match",
                "              field: Image",
                "              modifiers: [contains]",
                "              value:",
                "                type: literal",
                "                value: firefox",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    ruleset = load_rules_yaml(rules_path)
    matches = Matcher().match(graph=graph, ruleset=ruleset, events=events)

    assert len(matches) == 1
    assert matches[0].rule_id == "sendto-firefox"
    assert matches[0].event_ids == ["e1"]


def test_matcher_test_rules_yaml_generates_four_matches_on_sample_events():
    events = [
        Event(event_id="e1", ts=None, event_type="proc_to_file", subject="proc:alpha", object="file:/tmp/a.txt", raw={}),
        Event(event_id="e2", ts=None, event_type="file_to_ip", subject="file:/tmp/a.txt", object="ip:203.0.113.10", raw={}),
        Event(event_id="e3", ts=None, event_type="proc_to_proc", subject="proc:alpha", object="proc:beta", raw={}),
        Event(event_id="e4", ts=None, event_type="proc_to_registry", subject="proc:beta", object="reg:HKCU\\Software\\Demo", raw={}),
        Event(event_id="e5", ts=None, event_type="proc_to_file", subject="proc:gamma", object="file:/var/log/demo.log", raw={}),
        Event(event_id="e6", ts=None, event_type="file_to_proc", subject="file:/var/log/demo.log", object="proc:delta", raw={}),
    ]
    graph = ProvenanceGraph()
    graph.add_events(events)

    rules_path = Path(__file__).resolve().parents[1] / "rules" / "test_rules.yaml"
    ruleset = load_rules_yaml(rules_path)
    matches = Matcher().match(graph=graph, ruleset=ruleset, events=events)

    assert len(matches) == 4
    assert [m.event_ids[0] for m in matches] == ["e1", "e5", "e2", "e3"]


def test_matcher_generates_match_for_sigma_json_rule(tmp_path):
    events = [
        Event(
            event_id="e1",
            ts=None,
            event_type="process_creation",
            subject="proc:alpha",
            object=None,
            raw={
                "source_type": "windows/process_creation",
                "Image": "C:\\Windows\\System32\\reg.exe",
                "CommandLine": "reg query HKLM\\Software /v Version",
            },
        ),
        Event(
            event_id="e2",
            ts=None,
            event_type="process_creation",
            subject="proc:beta",
            object=None,
            raw={
                "source_type": "windows/process_creation",
                "Image": "C:\\Windows\\System32\\cmd.exe",
                "CommandLine": "cmd /c echo hi",
            },
        ),
    ]
    graph = ProvenanceGraph()
    graph.add_events(events)

    rules_path = tmp_path / "rules.json"
    rules_path.write_text(
        "\n".join(
            [
                "[",
                "  {",
                '    "rule_id": "sigma-reg-query",',
                '    "name": "Sigma reg query",',
                '    "source_types": ["windows/process_creation", "process_creation"],',
                '    "apt_stage": "Internal Recon",',
                '    "severity_score": 3.0,',
                '    "match_logic": {',
                '      "engine": "sigma",',
                '      "condition": {',
                '        "compiled": {',
                '          "type": "logical",',
                '          "operator": "AND",',
                '          "operands": [',
                '            {"type": "selector_group", "quantifier": "COUNT", "selectors": ["selection_cmd_reg", "selection_cmd_powershell"], "count": 1},',
                '            {"type": "selector_ref", "selector": "selection_keys"}',
                "          ]",
                "        }",
                "      },",
                '      "selectors": {',
                '        "selection_cmd_reg": {',
                '          "type": "object",',
                '          "items": [',
                '            {"type": "field_match", "field": "Image", "modifiers": ["endswith"], "value": {"type": "literal", "value": "\\\\reg.exe"}},',
                '            {"type": "field_match", "field": "CommandLine", "modifiers": ["contains"], "value": {"type": "literal", "value": "query"}},',
                '            {"type": "field_match", "field": "CommandLine", "modifiers": ["contains", "windash"], "value": {"type": "literal", "value": "-v"}}',
                "          ]",
                "        },",
                '        "selection_cmd_powershell": {',
                '          "type": "object",',
                '          "items": [',
                '            {"type": "field_match", "field": "Image", "modifiers": ["endswith"], "value": {"type": "literal", "value": "\\\\powershell.exe"}}',
                "          ]",
                "        },",
                '        "selection_keys": {',
                '          "type": "object",',
                '          "items": [',
                '            {"type": "field_match", "field": "CommandLine", "modifiers": ["contains"], "value": {"type": "literal", "value": "HKLM\\\\Software"}}',
                "          ]",
                "        }",
                "      }",
                "    }",
                "  }",
                "]",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    ruleset = load_rules_json(rules_path)
    matches = Matcher().match(graph=graph, ruleset=ruleset, events=events)

    assert len(matches) == 1
    assert matches[0].rule_id == "sigma-reg-query"
    assert matches[0].event_ids == ["e1"]


def test_matcher_treats_empty_dict_value_as_wildcard(tmp_path):
    events = [
        Event(
            event_id="e1",
            ts=None,
            event_type="process_creation",
            subject="proc:alpha",
            object=None,
            raw={
                "source_type": "test",
                "Image": "C:\\Windows\\System32\\cmd.exe",
            },
        ),
    ]
    graph = ProvenanceGraph()
    graph.add_events(events)

    rules_path = tmp_path / "rules_empty_dict.yaml"
    rules_path.write_text(
        "\n".join(
            [
                "rules:",
                "  - rule_id: sigma-empty-dict",
                "    name: Sigma empty dict wildcard",
                "    source_types: [test]",
                "    prerequisites: []",
                "    match_logic:",
                "      engine: sigma",
                "      condition:",
                "        compiled:",
                "          type: selector_ref",
                "          selector: selection",
                "      selectors:",
                "        selection:",
                "          type: object",
                "          items:",
                "            - type: field_match",
                "              field: Image",
                "              modifiers: [endswith]",
                "              value: {}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    ruleset = load_rules_yaml(rules_path)
    matches = Matcher().match(graph=graph, ruleset=ruleset, events=events)

    assert len(matches) == 1
    assert matches[0].rule_id == "sigma-empty-dict"


def test_matcher_supports_array_traversal_field_brace_subfield(tmp_path):
    events = [
        Event(
            event_id="e1",
            ts=None,
            event_type="azure_activity",
            subject="proc:alpha",
            object=None,
            raw={
                "source_type": "azure/activity_logs",
                "Operation": "Add member to role.",
                "Workload": "AzureActiveDirectory",
                "ModifiedProperties": [
                    {"NewValue": "User Administrator"},
                    {"NewValue": "Global Administrator"},
                ],
            },
        ),
    ]
    graph = ProvenanceGraph()
    graph.add_events(events)

    rules_path = tmp_path / "rules_brace_field.yaml"
    rules_path.write_text(
        "\n".join(
            [
                "rules:",
                "  - rule_id: sigma-brace-field",
                "    name: Sigma array traversal",
                "    source_types: [azure/activity_logs]",
                "    prerequisites: []",
                "    match_logic:",
                "      engine: sigma",
                "      condition:",
                "        compiled:",
                "          type: selector_ref",
                "          selector: selection",
                "      selectors:",
                "        selection:",
                "          type: object",
                "          items:",
                "            - type: field_match",
                "              field: Operation",
                "              modifiers: []",
                "              value:",
                "                type: literal",
                "                value: Add member to role.",
                "            - type: field_match",
                "              field: ModifiedProperties{}.NewValue",
                "              modifiers: [endswith]",
                "              value:",
                "                - type: literal",
                "                  value: Administrator",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    ruleset = load_rules_yaml(rules_path)
    matches = Matcher().match(graph=graph, ruleset=ruleset, events=events)

    assert len(matches) == 1
    assert matches[0].rule_id == "sigma-brace-field"


def test_matcher_supports_list_leaf_field_lookup(tmp_path):
    events = [
        Event(
            event_id="e1",
            ts=None,
            event_type="event_sendmsg",
            subject="proc:alpha",
            object="file:/tmp/demo",
            raw={
                "object": "file:/tmp/demo",
                "cdr": {
                    "semantic_relations": [
                        {"relation": "write", "src": "proc:alpha", "dst": "file:/tmp/demo"},
                    ]
                },
            },
        ),
    ]
    graph = ProvenanceGraph()
    graph.add_events(events)

    rules_path = tmp_path / "rules_list_leaf.yaml"
    rules_path.write_text(
        "\n".join(
            [
                "rules:",
                "  - rule_id: sigma-list-leaf",
                "    name: Sigma list leaf selector",
                "    prerequisites: []",
                "    match_logic:",
                "      engine: sigma",
                "      condition:",
                "        compiled:",
                "          type: logical",
                "          operator: AND",
                "          operands:",
                "            - type: selector_ref",
                "              selector: rel_write",
                "            - type: selector_ref",
                "              selector: target_tmp",
                "      selectors:",
                "        rel_write:",
                "          type: object",
                "          items:",
                "            - type: field_match",
                "              field: cdr.semantic_relations",
                "              modifiers: [contains]",
                "              value:",
                "                type: literal",
                "                value: write",
                "        target_tmp:",
                "          type: object",
                "          items:",
                "            - type: field_match",
                "              field: object",
                "              modifiers: [contains]",
                "              value:",
                "                type: literal",
                "                value: file:/tmp/",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    ruleset = load_rules_yaml(rules_path)
    matches = Matcher().match(graph=graph, ruleset=ruleset, events=events)

    assert len(matches) == 1
    assert matches[0].rule_id == "sigma-list-leaf"


def test_matcher_supports_numeric_gte_field_match(tmp_path):
    events = [
        Event(
            event_id="small",
            ts=None,
            event_type="event_sendto",
            subject="proc:a",
            object="ip:1.2.3.4",
            raw={"bytes_transferred": 999},
        ),
        Event(
            event_id="large",
            ts=None,
            event_type="event_sendto",
            subject="proc:a",
            object="ip:1.2.3.4",
            raw={"bytes_transferred": 1000},
        ),
    ]
    graph = ProvenanceGraph()
    graph.add_events(events)
    rules_path = tmp_path / "rules_numeric.yaml"
    rules_path.write_text(
        "\n".join(
            [
                "rules:",
                "  - rule_id: sigma-numeric-gte",
                "    name: Numeric gte selector",
                "    prerequisites: []",
                "    match_logic:",
                "      engine: sigma",
                "      condition:",
                "        compiled:",
                "          type: selector_ref",
                "          selector: large",
                "      selectors:",
                "        large:",
                "          type: object",
                "          items:",
                "            - type: field_match",
                "              field: bytes_transferred",
                "              modifiers: [gte]",
                "              value:",
                "                type: literal",
                "                value: 1000",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    ruleset = load_rules_yaml(rules_path)
    matches = Matcher().match(graph=graph, ruleset=ruleset, events=events)

    assert [match.event_ids for match in matches] == [["large"]]


def test_darpa_rules_match_theia_canonical_process_fields():
    ruleset = load_rules(Path(__file__).resolve().parents[1] / "rules" / "darpa_tc_e3_rules.yaml")
    rows = [
        {
            "event_id": "theia-firefox",
            "ts": "1",
            "event_type": "event_execute",
            "subject": "proc_guid:parent",
            "object": "entity:file",
            "Image": "fluxbox",
            "CommandLine": "/usr/bin/firefox",
            "cdr": {"semantic_relations": [{"relation": "execute", "src": "proc_guid:parent", "dst": "entity:file"}]},
        },
        {
            "event_id": "theia-sudo-spawn",
            "ts": "2",
            "event_type": "event_clone",
            "subject": "proc_guid:bash",
            "object": "proc_guid:sudo",
            "Image": "-bash",
            "CommandLine": "-bash",
            "TargetImage": "sudo",
            "cdr": {"semantic_relations": [{"relation": "spawn", "src": "proc_guid:bash", "dst": "proc_guid:sudo"}]},
        },
        {
            "event_id": "theia-mmap",
            "ts": "3",
            "event_type": "event_mmap",
            "subject": "proc_guid:sudo",
            "object": "entity:120D00C0-4A22-D17F-0000-000000000050",
            "Image": "sudo",
            "CommandLine": "sudo ./tool",
            "cdr": {
                "semantic_relations": [
                    {"relation": "make_mem_exec", "src": "proc_guid:sudo", "dst": "entity:120D00C0-4A22-D17F-0000-000000000050"}
                ]
            },
        },
        {
            "event_id": "theia-firefox-large-send",
            "ts": "4",
            "event_type": "event_sendto",
            "subject": "proc_guid:firefox",
            "object": "ip:216.163.248.17",
            "bytes_transferred": 1496,
            "Image": "/usr/bin/firefox",
            "CommandLine": "/usr/bin/firefox",
            "cdr": {"semantic_relations": [{"relation": "write", "src": "proc_guid:firefox", "dst": "ip:216.163.248.17"}]},
        },
    ]
    events = [normalize_event(row, idx) for idx, row in enumerate(rows, start=1)]

    matches = Matcher().match_batch(None, ruleset.rules, events)
    pairs = {(match.event_ids[0], match.rule_id) for match in matches}
    entities_by_event = {match.event_ids[0]: set(match.entities) for match in matches}

    assert ("theia-firefox", "DARPA_NGINX_FIREFOX_EXEC") in pairs
    assert ("theia-sudo-spawn", "DARPA_PRIV_ESC_SU_SUDO") in pairs
    assert ("theia-mmap", "DARPA_PRIV_ESC_MEM_EXEC") in pairs
    assert ("theia-firefox-large-send", "DARPA_THEIA_FIREFOX_LARGE_SEND_EXFIL") in pairs
    assert "artifact:firefox" in entities_by_event["theia-firefox"]
    assert "artifact:sudo" in entities_by_event["theia-sudo-spawn"]
    assert "artifact:sudo" in entities_by_event["theia-mmap"]


def test_normalize_event_preserves_existing_canonical_cdr_over_adapter_inference():
    row = {
        "event_id": "canonical-theia",
        "ts": "1",
        "event_type": "event_execute",
        "subject": "proc_guid:parent",
        "object": "entity:file",
        "Image": "fluxbox",
        "CommandLine": "/usr/bin/firefox",
        "cdr": {
            "semantic_relations": [
                {"relation": "execute", "src": "proc_guid:parent", "dst": "entity:file"}
            ],
            "source_type": "darpa/tc/theia",
            "logsource": {"product": "darpa", "service": "tc", "dataset": "darpa_tc_e3", "ta1": "theia"},
        },
    }

    event = normalize_event(row, 1)

    assert event.raw["cdr"]["semantic_relations"] == [
        {"relation": "execute", "src": "proc_guid:parent", "dst": "entity:file"}
    ]
    assert event.raw["cdr"]["source_type"] == "darpa/tc/theia"
