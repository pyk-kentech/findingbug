from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path


def _looks_like_guid(value: str) -> bool:
    raw = str(value or "").strip().lower()
    if len(raw) != 36:
        return False
    parts = raw.split("-")
    if [len(part) for part in parts] != [8, 4, 4, 4, 12]:
        return False
    try:
        int(raw.replace("-", ""), 16)
    except ValueError:
        return False
    return True


def _normalize_subject_family(value: str) -> str:
    raw = str(value or "").strip().lower().lstrip("-")
    if _looks_like_guid(raw):
        return "proc_guid"
    if raw in {"bash", "sh", "zsh", "dash"}:
        return "sh"
    if raw in {"powershell", "pwsh", "cmd.exe"}:
        return "powershell"
    if raw in {"python", "python2", "python3", "perl", "ruby", "node", "osascript"}:
        return "script_runtime"
    if raw in {"chrome", "chromium"}:
        return "chromium_family"
    return raw or "unknown"


def _normalize_baseline_key(value: str) -> str:
    parts = [part.strip().lower() for part in str(value or "").split("|")]
    if len(parts) >= 4:
        parts[3] = _normalize_subject_family(parts[3])
    return "|".join(parts)


def _iter_seed_entries(paths: list[Path]):
    for path in paths:
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                try:
                    payload = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(payload, dict):
                    continue
                baseline_key = payload.get("baseline_key")
                feature_vector = payload.get("feature_vector")
                metadata = payload.get("metadata")
                if not isinstance(baseline_key, str) or not baseline_key.strip():
                    if isinstance(metadata, dict):
                        baseline_key = metadata.get("local_subgraph_baseline_key")
                        feature_vector = metadata.get("local_subgraph_feature_vector")
                if not isinstance(baseline_key, str) or not baseline_key.strip():
                    continue
                if not isinstance(feature_vector, list) or not feature_vector:
                    continue
                try:
                    vector = [round(float(value), 4) for value in feature_vector]
                except (TypeError, ValueError):
                    continue
                heuristic = str(payload.get("heuristic") or "")
                stage = str(payload.get("stage") or "")
                metadata_out = metadata if isinstance(metadata, dict) else {}
                yield {
                    "baseline_key": _normalize_baseline_key(baseline_key),
                    "feature_vector": vector,
                    "heuristic": heuristic,
                    "stage": stage,
                    "metadata": dict(metadata_out),
                }


def _matches_prefixes(key: str, prefixes: list[str]) -> bool:
    if not prefixes:
        return True
    return any(key.startswith(prefix.lower()) for prefix in prefixes)


def curate_seed_bank(
    *,
    input_paths: list[Path],
    output_path: Path,
    include_prefixes: list[str],
    exclude_prefixes: list[str],
    max_per_key: int,
) -> dict[str, object]:
    kept_by_key: dict[str, list[dict[str, object]]] = defaultdict(list)
    seen_vectors_by_key: dict[str, set[tuple[float, ...]]] = defaultdict(set)
    scanned = 0
    dedup_dropped = 0
    prefix_dropped = 0

    for entry in _iter_seed_entries(input_paths):
        scanned += 1
        key = str(entry["baseline_key"])
        if not _matches_prefixes(key, include_prefixes):
            prefix_dropped += 1
            continue
        if exclude_prefixes and any(key.startswith(prefix.lower()) for prefix in exclude_prefixes):
            prefix_dropped += 1
            continue
        vector_tuple = tuple(entry["feature_vector"])
        if vector_tuple in seen_vectors_by_key[key]:
            dedup_dropped += 1
            continue
        if len(kept_by_key[key]) >= max_per_key:
            continue
        seen_vectors_by_key[key].add(vector_tuple)
        metadata = dict(entry["metadata"])
        metadata["local_subgraph_baseline_key"] = key
        metadata["local_subgraph_feature_vector"] = list(entry["feature_vector"])
        kept_by_key[key].append(
            {
                "baseline_key": key,
                "feature_vector": list(entry["feature_vector"]),
                "heuristic": entry["heuristic"],
                "stage": entry["stage"],
                "metadata": metadata,
            }
        )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    with output_path.open("w", encoding="utf-8") as fh:
        for key in sorted(kept_by_key):
            for entry in kept_by_key[key]:
                fh.write(json.dumps(entry, ensure_ascii=True) + "\n")
                written += 1

    return {
        "scanned": scanned,
        "written": written,
        "dedup_dropped": dedup_dropped,
        "prefix_dropped": prefix_dropped,
        "key_counts": dict(sorted((key, len(values)) for key, values in kept_by_key.items())),
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Curate MAGIC local-subgraph benign seed banks")
    parser.add_argument("--input", action="append", required=True, help="Input seed JSONL path. Repeatable.")
    parser.add_argument("--out", required=True, help="Output curated seed JSONL path.")
    parser.add_argument(
        "--include-prefix",
        action="append",
        default=[],
        help="Keep only baseline keys starting with this prefix. Repeatable.",
    )
    parser.add_argument(
        "--exclude-prefix",
        action="append",
        default=[],
        help="Drop baseline keys starting with this prefix. Repeatable.",
    )
    parser.add_argument("--max-per-key", type=int, default=64, help="Maximum distinct feature vectors per baseline key.")
    return parser


def main() -> int:
    parser = _build_parser()
    args = parser.parse_args()
    result = curate_seed_bank(
        input_paths=[Path(path) for path in args.input],
        output_path=Path(args.out),
        include_prefixes=[str(prefix).strip().lower() for prefix in args.include_prefix if str(prefix).strip()],
        exclude_prefixes=[str(prefix).strip().lower() for prefix in args.exclude_prefix if str(prefix).strip()],
        max_per_key=max(1, int(args.max_per_key)),
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
