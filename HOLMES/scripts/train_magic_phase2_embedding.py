from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from engine.anomaly.phase2_corpus import Phase2CorpusRow
from engine.anomaly.phase2_embedding import save_phase2_embedding_model, train_phase2_embedding_model


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Train phase2 MAGIC centroid embedding skeleton")
    parser.add_argument("--input", required=True, help="Phase2 corpus jsonl path")
    parser.add_argument("--out", required=True, help="Model output json path")
    parser.add_argument("--projection-dim", type=int, default=None, help="Optional projected dimension")
    parser.add_argument(
        "--include-family",
        action="append",
        default=[],
        help="Optional family filter; may be passed multiple times",
    )
    return parser


def _load_rows(path: Path) -> list[Phase2CorpusRow]:
    rows: list[Phase2CorpusRow] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            payload = json.loads(line)
            rows.append(Phase2CorpusRow(**payload))
    return rows


def main() -> int:
    args = _build_parser().parse_args()
    rows = _load_rows(Path(args.input))
    include_families = {family.strip().lower() for family in args.include_family if family.strip()}
    if include_families:
        rows = [row for row in rows if row.magic_family.strip().lower() in include_families]
    if not rows:
        raise SystemExit("no phase2 rows after filtering")
    model = train_phase2_embedding_model(rows, projection_dim=args.projection_dim)
    save_phase2_embedding_model(model, args.out)
    print(
        json.dumps(
            {
                "out": str(args.out),
                "rows": model.rows,
                "input_dim": model.input_dim,
                "projected_dim": model.projected_dim,
                "families": sorted(model.family_stats),
                "include_families": sorted(include_families) if include_families else None,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
