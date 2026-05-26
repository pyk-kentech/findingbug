from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from engine.anomaly.phase2_corpus import build_phase2_corpus_report, corpus_row_to_dict, iter_phase2_corpus_rows


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Export MAGIC phase2 training corpus from run outputs")
    parser.add_argument("--input", required=True, help="Path to HOLMES run output directory containing matches.json")
    parser.add_argument("--out", required=True, help="Output corpus jsonl path")
    return parser


def main() -> int:
    args = _build_parser().parse_args()
    input_dir = Path(args.input)
    matches_path = input_dir / "matches.json"
    if not matches_path.exists():
        raise SystemExit(f"missing matches.json: {matches_path}")
    matches = json.loads(matches_path.read_text())
    rows = list(iter_phase2_corpus_rows(matches))
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(corpus_row_to_dict(row), ensure_ascii=True) + "\n")
    report = build_phase2_corpus_report(rows)
    report_path = out_path.with_suffix(".report.json")
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps({"out": str(out_path), "report": str(report_path), **report}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
