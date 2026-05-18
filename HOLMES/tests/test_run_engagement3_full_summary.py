from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import types


def _load_script_module(path: Path, module_name: str):
    spec = importlib.util.spec_from_file_location(module_name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_dataset_alias_resolves_under_data_root(tmp_path):
    script = Path(__file__).resolve().parents[1] / "scripts" / "run_engagement3_full_summary.py"
    module = _load_script_module(script, "run_engagement3_full_summary_alias_test")

    dataset, path = module.resolve_input_path(
        dataset="trace_e3_attack_day1",
        input_path=None,
        data_root=tmp_path,
    )

    assert dataset == "trace_e3_attack_day1"
    assert path == tmp_path / "trace/ta1-trace-e3-official-1.json.tar.gz"


def test_dataset_has_ground_truth_filters_by_dataset(tmp_path):
    script = Path(__file__).resolve().parents[1] / "scripts" / "run_engagement3_full_summary.py"
    module = _load_script_module(script, "run_engagement3_full_summary_gt_test")
    gt = tmp_path / "gt.json"
    gt.write_text(
        json.dumps({"scenarios": [{"dataset": "trace_e3_attack_day1"}, {"dataset": "theia_e3_attack_day1"}]}),
        encoding="utf-8",
    )

    assert module.dataset_has_ground_truth(gt, "trace_e3_attack_day1") is True
    assert module.dataset_has_ground_truth(gt, "cadets_e3_part0") is False


def test_auto_profile_uses_trace_accurate_for_trace_gt_dataset(tmp_path):
    script = Path(__file__).resolve().parents[1] / "scripts" / "run_engagement3_full_summary.py"
    module = _load_script_module(script, "run_engagement3_full_summary_profile_test")

    assert module.resolve_profile("trace_e3_attack_day1", "auto") == "trace-accurate"
    assert module.resolve_profile("theia_e3_attack_day1", "auto") == "fast-summary"
    assert module.resolve_profile("cadets_e3_part0", "auto") == "fast-summary"


def test_dry_run_emits_fast_path_without_rust_primary(tmp_path, capsys):
    script = Path(__file__).resolve().parents[1] / "scripts" / "run_engagement3_full_summary.py"
    module = _load_script_module(script, "run_engagement3_full_summary_dry_run_test")
    input_path = tmp_path / "input.json.tar.gz"
    gt = tmp_path / "gt.json"
    gt.write_text(json.dumps({"scenarios": []}), encoding="utf-8")

    args = types.SimpleNamespace(
        dataset="cadets_e3_part0",
        input=str(input_path),
        data_root=str(tmp_path),
        out=str(tmp_path / "out"),
        work_dir=str(tmp_path / "work"),
        raw=None,
        canonical=None,
        rules=str(tmp_path / "rules.yaml"),
        ground_truth=str(gt),
        max_records=100,
        reuse_existing=False,
        matcher_workers=1,
        matcher_batch_size=256,
        max_pending_matches=None,
        max_active_matches=None,
        max_hsg_edges=None,
        max_graph_path_edges=None,
        apt_alert_threshold=None,
        use_online_prereq=False,
        no_progress=True,
        top_k=3,
        dry_run=True,
        profile="auto",
    )

    payload = module.run_engagement3_full_summary(args)
    out = capsys.readouterr().out

    assert "--max-records 100" in out
    assert "No ground-truth scenario is registered" in out
    assert payload["dataset"] == "cadets_e3_part0"
    assert payload["profile"] == "fast-summary"
    assert payload["pipeline"]["output_mode"] == "full-summary"
    assert payload["pipeline"]["apt_alert_threshold"] == 7.0
    assert payload["pipeline"]["use_online_prereq"] is False
    assert payload["pipeline"]["max_pending_matches"] == 20000
    assert payload["fast_path"]["summary_lite"] == "1"
    assert payload["fast_path"]["native_graph_write_primary"] is None


def test_dry_run_trace_auto_profile_preserves_full_accurate_path(tmp_path, capsys):
    script = Path(__file__).resolve().parents[1] / "scripts" / "run_engagement3_full_summary.py"
    module = _load_script_module(script, "run_engagement3_full_summary_trace_profile_test")
    input_path = tmp_path / "input.json.tar.gz"
    gt = tmp_path / "gt.json"
    gt.write_text(json.dumps({"scenarios": [{"dataset": "trace_e3_attack_day1"}]}), encoding="utf-8")

    args = types.SimpleNamespace(
        dataset="trace_e3_attack_day1",
        input=str(input_path),
        data_root=str(tmp_path),
        out=str(tmp_path / "out"),
        work_dir=str(tmp_path / "work"),
        raw=None,
        canonical=None,
        rules=str(tmp_path / "rules.yaml"),
        ground_truth=str(gt),
        max_records=None,
        reuse_existing=True,
        matcher_workers=1,
        matcher_batch_size=256,
        max_pending_matches=None,
        max_active_matches=None,
        max_hsg_edges=None,
        max_graph_path_edges=None,
        apt_alert_threshold=None,
        use_online_prereq=False,
        no_progress=True,
        top_k=3,
        dry_run=True,
        profile="auto",
    )

    payload = module.run_engagement3_full_summary(args)
    out = capsys.readouterr().out

    assert "--output-mode full-accurate" in out
    assert "--apt-alert-threshold 80.0" in out
    assert "--max-pending-matches 100000" in out
    assert "--use-online-prereq" in out
    assert "--max-active-matches 0" in out
    assert "--max-hsg-edges 400000" in out
    assert payload["profile"] == "trace-accurate"
    assert payload["pipeline"]["output_mode"] == "full-accurate"
    assert payload["pipeline"]["use_online_prereq"] is True
    assert payload["pipeline"]["max_pending_matches"] == 100000
    assert payload["pipeline"]["max_hsg_edges"] == 400000
    assert payload["fast_path"]["summary_lite"] == "0"
    trace_env = module._profile_env("trace-accurate")
    assert trace_env["HOLMES_MAGIC_ENABLE"] == "0"
    assert trace_env["HOLMES_SUPPRESS_ALERT_ARTIFACTS"] == "1"


def test_trace_accurate_profile_uses_trace_specific_rules_when_default(tmp_path, capsys):
    script = Path(__file__).resolve().parents[1] / "scripts" / "run_engagement3_full_summary.py"
    module = _load_script_module(script, "run_engagement3_full_summary_trace_rules_test")
    gt = tmp_path / "gt.json"
    gt.write_text(json.dumps({"scenarios": [{"dataset": "trace_e3_attack_day1"}]}), encoding="utf-8")

    args = types.SimpleNamespace(
        dataset="trace_e3_attack_day1",
        input=str(tmp_path / "input.json.tar.gz"),
        data_root=str(tmp_path),
        out=str(tmp_path / "out"),
        work_dir=str(tmp_path / "work"),
        raw=None,
        canonical=None,
        rules=str(module.DEFAULT_RULES),
        ground_truth=str(gt),
        max_records=None,
        reuse_existing=True,
        matcher_workers=1,
        matcher_batch_size=256,
        max_pending_matches=None,
        max_active_matches=None,
        max_hsg_edges=100,
        max_graph_path_edges=None,
        apt_alert_threshold=None,
        use_online_prereq=False,
        no_progress=True,
        top_k=3,
        dry_run=True,
        profile="auto",
    )

    payload = module.run_engagement3_full_summary(args)
    out = capsys.readouterr().out

    assert str(module.TRACE_RULES) in out
    assert payload["profile"] == "trace-accurate"
