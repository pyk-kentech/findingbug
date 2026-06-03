import json

from scripts.evaluate_frontier_baselines import evaluate_frontier_baselines


def _write_jsonl(path, rows):
    path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")


def _row(idx, observed, label, magic=None, new=None):
    return {
        "snapshot_id": f"s{idx}",
        "event_index": idx,
        "observed_techniques": observed,
        "observed_magic_families": magic or [],
        "new_matches": [
            {
                "source": "rule",
                "techniques": new if new is not None else observed[-1:],
                "label_eligible": True,
            }
        ],
        "label_next_technique": label,
        "early_warning_events": idx * 10,
    }


def test_frontier_baselines_use_chronological_train_test_split(tmp_path):
    data = tmp_path / "frontier.jsonl"
    _write_jsonl(
        data,
        [
            _row(1, ["T1"], "A"),
            _row(2, ["T1"], "A"),
            _row(3, ["T1"], "B"),
            _row(4, ["T2"], "B"),
        ],
    )
    out = tmp_path / "metrics.json"
    pred = tmp_path / "predictions.jsonl"

    report = evaluate_frontier_baselines(
        input_path=data,
        out_path=out,
        predictions_path=pred,
        train_ratio=0.5,
        top_ks=(1, 3),
    )

    assert report["samples_total"] == 4
    assert report["train_samples"] == 2
    assert report["test_samples"] == 2
    assert report["train_label_distribution"] == {"A": 2}
    assert report["test_label_distribution"] == {"B": 2}
    assert report["baselines"]["most_frequent"]["top1"] == 0.0
    assert report["baselines"]["most_frequent"]["macro_recall"] == 0.0
    assert pred.exists()


def test_magic_aware_transition_can_use_magic_family_key(tmp_path):
    data = tmp_path / "frontier.jsonl"
    _write_jsonl(
        data,
        [
            _row(1, ["T1"], "A", magic=["network"]),
            _row(2, ["T1"], "B", magic=[]),
            _row(3, ["T1"], "A", magic=["network"]),
            _row(4, ["T1"], "B", magic=[]),
        ],
    )
    out = tmp_path / "metrics.json"

    report = evaluate_frontier_baselines(input_path=data, out_path=out, train_ratio=0.5, top_ks=(1,))

    assert report["baselines"]["observed_set_transition"]["top1"] == 0.5
    assert report["baselines"]["magic_aware_transition"]["top1"] == 1.0
    assert report["observed_magic_family_distribution"] == {"network": 2}


def test_early_warning_summary_and_topk_metrics(tmp_path):
    data = tmp_path / "frontier.jsonl"
    _write_jsonl(
        data,
        [
            _row(1, ["T1"], "A"),
            _row(2, ["T2"], "B"),
            _row(3, ["T3"], "C"),
            _row(4, ["T4"], "B"),
        ],
    )
    out = tmp_path / "metrics.json"

    report = evaluate_frontier_baselines(input_path=data, out_path=out, train_ratio=0.75, top_ks=(1, 3, 5))

    assert report["early_warning"] == {"count": 4, "min": 10, "median": 25.0, "mean": 25, "max": 40}
    assert "top1" in report["baselines"]["most_frequent"]
    assert "top3" in report["baselines"]["most_frequent"]
    assert "top5" in report["baselines"]["most_frequent"]
    assert "mrr" in report["baselines"]["most_frequent"]
