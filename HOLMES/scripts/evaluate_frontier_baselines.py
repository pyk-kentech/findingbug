from __future__ import annotations

import argparse
import json
import statistics
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any


def _load_labeled_rows(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as fh:
        for line_no, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            row = json.loads(line)
            label = row.get("label_next_technique")
            if not isinstance(label, str) or not label.strip():
                continue
            row["_line_no"] = line_no
            row["label_next_technique"] = label.strip()
            rows.append(row)
    rows.sort(key=lambda r: (int(r.get("event_index") or 0), int(r.get("_line_no") or 0)))
    return rows


def _as_tuple(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    return tuple(sorted({str(item).strip() for item in value if isinstance(item, str) and item.strip()}))


def _new_match_techniques(row: dict[str, Any]) -> tuple[str, ...]:
    out: list[str] = []
    for match in row.get("new_matches") or []:
        if not isinstance(match, dict) or match.get("source") == "magic":
            continue
        for technique in match.get("techniques") or []:
            if isinstance(technique, str) and technique.strip():
                out.append(technique.strip())
    return tuple(out)


def _last_observed_technique(row: dict[str, Any]) -> str | None:
    new = _new_match_techniques(row)
    if new:
        return new[-1]
    observed = _as_tuple(row.get("observed_techniques"))
    return observed[-1] if observed else None


def _rank_from_counter(counter: Counter[str], fallback: list[str]) -> list[str]:
    ranked = [label for label, _count in counter.most_common()]
    seen = set(ranked)
    ranked.extend(label for label in fallback if label not in seen)
    return ranked


def _split_rows(rows: list[dict[str, Any]], train_ratio: float) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if not rows:
        return [], []
    if len(rows) == 1:
        return rows, []
    ratio = min(0.95, max(0.05, float(train_ratio)))
    split_at = int(len(rows) * ratio)
    split_at = min(len(rows) - 1, max(1, split_at))
    return rows[:split_at], rows[split_at:]


class FrontierBaselineModel:
    def __init__(self, train_rows: list[dict[str, Any]]) -> None:
        self.label_counts: Counter[str] = Counter(row["label_next_technique"] for row in train_rows)
        self.global_rank = _rank_from_counter(self.label_counts, [])
        self.last_transition: dict[str, Counter[str]] = defaultdict(Counter)
        self.observed_set_transition: dict[tuple[str, ...], Counter[str]] = defaultdict(Counter)
        self.magic_aware_transition: dict[tuple[tuple[str, ...], tuple[str, ...]], Counter[str]] = defaultdict(Counter)
        for row in train_rows:
            label = row["label_next_technique"]
            last = _last_observed_technique(row)
            if last is not None:
                self.last_transition[last][label] += 1
            observed_key = _as_tuple(row.get("observed_techniques"))
            self.observed_set_transition[observed_key][label] += 1
            magic_key = _as_tuple(row.get("observed_magic_families"))
            self.magic_aware_transition[(observed_key, magic_key)][label] += 1

    def predict_most_frequent(self, row: dict[str, Any]) -> list[str]:
        return list(self.global_rank)

    def predict_last_transition(self, row: dict[str, Any]) -> list[str]:
        last = _last_observed_technique(row)
        if last is None:
            return self.predict_most_frequent(row)
        return _rank_from_counter(self.last_transition.get(last, Counter()), self.global_rank)

    def predict_observed_set_transition(self, row: dict[str, Any]) -> list[str]:
        observed_key = _as_tuple(row.get("observed_techniques"))
        ranked = _rank_from_counter(self.observed_set_transition.get(observed_key, Counter()), [])
        if ranked:
            return _rank_from_counter(Counter({label: len(ranked) - idx for idx, label in enumerate(ranked)}), self.predict_last_transition(row))
        return self.predict_last_transition(row)

    def predict_magic_aware_transition(self, row: dict[str, Any]) -> list[str]:
        observed_key = _as_tuple(row.get("observed_techniques"))
        magic_key = _as_tuple(row.get("observed_magic_families"))
        ranked = _rank_from_counter(self.magic_aware_transition.get((observed_key, magic_key), Counter()), [])
        if ranked:
            return _rank_from_counter(Counter({label: len(ranked) - idx for idx, label in enumerate(ranked)}), self.predict_observed_set_transition(row))
        return self.predict_observed_set_transition(row)


def _metrics(rows: list[dict[str, Any]], predictions: list[list[str]], top_ks: tuple[int, ...]) -> dict[str, Any]:
    labels = [row["label_next_technique"] for row in rows]
    if not labels:
        return {
            "samples": 0,
            **{f"top{k}": 0.0 for k in top_ks},
            "mrr": 0.0,
            "macro_recall": 0.0,
            "per_label_recall": {},
        }
    out: dict[str, Any] = {"samples": len(labels)}
    for k in top_ks:
        hits = sum(1 for label, ranked in zip(labels, predictions) if label in ranked[:k])
        out[f"top{k}"] = round(hits / len(labels), 6)
    reciprocal_sum = 0.0
    for label, ranked in zip(labels, predictions):
        try:
            reciprocal_sum += 1.0 / float(ranked.index(label) + 1)
        except ValueError:
            reciprocal_sum += 0.0
    out["mrr"] = round(reciprocal_sum / len(labels), 6)

    label_counts = Counter(labels)
    per_label: dict[str, float] = {}
    for label in sorted(label_counts):
        total = label_counts[label]
        hits = sum(1 for row, ranked in zip(rows, predictions) if row["label_next_technique"] == label and label in ranked[:1])
        per_label[label] = round(hits / total, 6)
    out["per_label_recall"] = per_label
    out["macro_recall"] = round(sum(per_label.values()) / len(per_label), 6) if per_label else 0.0
    return out


def _early_warning_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    values = [int(row["early_warning_events"]) for row in rows if isinstance(row.get("early_warning_events"), int)]
    if not values:
        return {"count": 0, "min": None, "median": None, "mean": None, "max": None}
    return {
        "count": len(values),
        "min": min(values),
        "median": statistics.median(values),
        "mean": round(statistics.mean(values), 6),
        "max": max(values),
    }


def evaluate_frontier_baselines(
    *,
    input_path: Path,
    out_path: Path,
    train_ratio: float = 0.7,
    top_ks: tuple[int, ...] = (1, 3, 5),
    predictions_path: Path | None = None,
) -> dict[str, Any]:
    rows = _load_labeled_rows(input_path)
    train_rows, test_rows = _split_rows(rows, train_ratio)
    model = FrontierBaselineModel(train_rows)
    baselines = {
        "most_frequent": model.predict_most_frequent,
        "last_transition": model.predict_last_transition,
        "observed_set_transition": model.predict_observed_set_transition,
        "magic_aware_transition": model.predict_magic_aware_transition,
    }

    baseline_metrics: dict[str, Any] = {}
    prediction_rows: list[dict[str, Any]] = []
    for name, fn in baselines.items():
        predictions = [fn(row) for row in test_rows]
        baseline_metrics[name] = _metrics(test_rows, predictions, top_ks)
        for row, ranked in zip(test_rows, predictions):
            prediction_rows.append(
                {
                    "baseline": name,
                    "snapshot_id": row.get("snapshot_id"),
                    "event_index": row.get("event_index"),
                    "label_next_technique": row.get("label_next_technique"),
                    "predictions": ranked[: max(top_ks) if top_ks else 5],
                    "observed_techniques": row.get("observed_techniques", []),
                    "observed_magic_families": row.get("observed_magic_families", []),
                    "early_warning_events": row.get("early_warning_events"),
                }
            )

    labels_all = [row["label_next_technique"] for row in rows]
    labels_train = [row["label_next_technique"] for row in train_rows]
    labels_test = [row["label_next_technique"] for row in test_rows]
    report = {
        "mode": "frontier_baseline_evaluation",
        "input_path": str(input_path),
        "split": "chronological",
        "train_ratio": float(train_ratio),
        "samples_total": len(rows),
        "train_samples": len(train_rows),
        "test_samples": len(test_rows),
        "label_distribution": dict(sorted(Counter(labels_all).items())),
        "train_label_distribution": dict(sorted(Counter(labels_train).items())),
        "test_label_distribution": dict(sorted(Counter(labels_test).items())),
        "observed_magic_family_distribution": dict(
            sorted(Counter(f for row in rows for f in row.get("observed_magic_families", [])).items())
        ),
        "early_warning": _early_warning_summary(rows),
        "test_early_warning": _early_warning_summary(test_rows),
        "baselines": baseline_metrics,
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    if predictions_path is not None:
        predictions_path.parent.mkdir(parents=True, exist_ok=True)
        with predictions_path.open("w", encoding="utf-8") as fh:
            for row in prediction_rows:
                fh.write(json.dumps(row, ensure_ascii=True) + "\n")
    return report


def _parse_top_ks(raw: str) -> tuple[int, ...]:
    values: list[int] = []
    for piece in raw.split(","):
        piece = piece.strip()
        if not piece:
            continue
        values.append(max(1, int(piece)))
    return tuple(sorted(set(values))) or (1, 3, 5)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Evaluate next-technique frontier dataset baselines.")
    parser.add_argument("--input", required=True, help="Input frontier_dataset.jsonl")
    parser.add_argument("--out", required=True, help="Output baseline_metrics.json")
    parser.add_argument("--predictions-out", default=None, help="Optional prediction rows JSONL")
    parser.add_argument("--split", choices=["chronological"], default="chronological")
    parser.add_argument("--train-ratio", type=float, default=0.7)
    parser.add_argument("--top-k", default="1,3,5")
    return parser


def main() -> int:
    args = _build_parser().parse_args()
    report = evaluate_frontier_baselines(
        input_path=Path(args.input),
        out_path=Path(args.out),
        train_ratio=float(args.train_ratio),
        top_ks=_parse_top_ks(str(args.top_k)),
        predictions_path=Path(args.predictions_out) if args.predictions_out else None,
    )
    print(json.dumps({k: report[k] for k in ("samples_total", "train_samples", "test_samples")}, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
