#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DATA_ROOT = Path("/home/yoonkeun/datasets/Engagement3/data")
DEFAULT_RULES = ROOT / "rules/darpa_tc_e3_rules.yaml"
TRACE_RULES = ROOT / "rules/darpa_tc_e3_trace_rules.yaml"

ArchiveSpec = str | tuple[str, ...]


DATASET_ARCHIVES: dict[str, ArchiveSpec] = {
    "cadets_e3_part0": "cadets/ta1-cadets-e3-official.json.tar.gz",
    "cadets_e3_part1": "cadets/ta1-cadets-e3-official-1.json.tar.gz",
    "cadets_e3_part2": "cadets/ta1-cadets-e3-official-2.json.tar.gz",
    "cadets_e3_full": (
        "cadets/ta1-cadets-e3-official.json.tar.gz",
        "cadets/ta1-cadets-e3-official-1.json.tar.gz",
        "cadets/ta1-cadets-e3-official-2.json.tar.gz",
    ),
    "clearscope_e3_part0": "clearscope/ta1-clearscope-e3-official.json.tar.gz",
    "clearscope_e3_part1": "clearscope/ta1-clearscope-e3-official-1.json.tar.gz",
    "clearscope_e3_part2": "clearscope/ta1-clearscope-e3-official-2.json.tar.gz",
    "clearscope_e3_full": (
        "clearscope/ta1-clearscope-e3-official.json.tar.gz",
        "clearscope/ta1-clearscope-e3-official-1.json.tar.gz",
        "clearscope/ta1-clearscope-e3-official-2.json.tar.gz",
    ),
    "fivedirections_e3_part0": "fivedirections/ta1-fivedirections-e3-official.json.tar.gz",
    "fivedirections_e3_part2": "fivedirections/ta1-fivedirections-e3-official-2.json.tar.gz",
    "fivedirections_e3_part3": "fivedirections/ta1-fivedirections-e3-official-3.json.tar.gz",
    "fivedirections_e3_full": (
        "fivedirections/ta1-fivedirections-e3-official.json.tar.gz",
        "fivedirections/ta1-fivedirections-e3-official-2.json.tar.gz",
        "fivedirections/ta1-fivedirections-e3-official-3.json.tar.gz",
    ),
    "theia_e3_attack_day1": "theia/ta1-theia-e3-official-6r.json.tar.gz",
    "theia_e3_1r": "theia/ta1-theia-e3-official-1r.json.tar.gz",
    "theia_e3_3": "theia/ta1-theia-e3-official-3.json.tar.gz",
    "theia_e3_5m": "theia/ta1-theia-e3-official-5m.json.tar.gz",
    "trace_e3_attack_day1": "trace/ta1-trace-e3-official-1.json.tar.gz",
    "trace_e3_part0": "trace/ta1-trace-e3-official.json.tar.gz",
    "trace_e3_full": (
        "trace/ta1-trace-e3-official.json.tar.gz",
        "trace/ta1-trace-e3-official-1.json.tar.gz",
    ),
}

GT_DATASETS = {
    "cadets_e3_full",
    "clearscope_e3_full",
    "fivedirections_e3_full",
    "trace_e3_attack_day1",
    "trace_e3_full",
    "theia_e3_attack_day1",
}

GROUND_TRUTH_DATASET_ALIASES = {
    "trace_e3_full": "trace_e3_attack_day1",
}


def _slug_from_path(path: Path) -> str:
    name = path.name
    for suffix in (".json.tar.gz", ".jsonl.gz", ".json.gz", ".jsonl", ".json"):
        if name.endswith(suffix):
            name = name[: -len(suffix)]
            break
    return name.replace("-", "_").replace(".", "_")


def resolve_input_paths(*, dataset: str | None, input_path: str | None, data_root: Path) -> tuple[str, list[Path]]:
    if input_path:
        src = Path(input_path).expanduser()
        dataset_id = dataset or _slug_from_path(src)
        return dataset_id, [src]
    if not dataset:
        raise ValueError("Either --dataset or --input is required")
    rel = DATASET_ARCHIVES.get(dataset)
    if rel is None:
        known = ", ".join(sorted(DATASET_ARCHIVES))
        raise ValueError(f"Unknown --dataset {dataset!r}. Known datasets: {known}")
    rels = (rel,) if isinstance(rel, str) else rel
    return dataset, [data_root / item for item in rels]


def resolve_input_path(*, dataset: str | None, input_path: str | None, data_root: Path) -> tuple[str, Path]:
    dataset_id, paths = resolve_input_paths(dataset=dataset, input_path=input_path, data_root=data_root)
    return dataset_id, paths[0]


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def dataset_has_ground_truth(ground_truth: Path, dataset: str) -> bool:
    dataset = GROUND_TRUTH_DATASET_ALIASES.get(dataset, dataset)
    if not ground_truth.exists():
        return False
    payload = _load_json(ground_truth)
    if not isinstance(payload, dict):
        return False
    for row in payload.get("scenarios", []):
        if isinstance(row, dict) and str(row.get("dataset") or "") == dataset:
            return True
    return False


def _run(cmd: list[str], *, env: dict[str, str], dry_run: bool) -> None:
    print("+ " + " ".join(cmd), flush=True)
    if dry_run:
        return
    subprocess.run(cmd, check=True, env=env)


def _concat_jsonl_files(paths: list[Path], output_path: Path, *, dry_run: bool) -> None:
    print("+ merge-jsonl " + " ".join(str(path) for path in paths) + " > " + str(output_path), flush=True)
    if dry_run:
        return
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as fout:
        for path in paths:
            with path.open("r", encoding="utf-8") as fin:
                for line in fin:
                    fout.write(line)


def _append_jsonl_file(input_path: Path, output_path: Path, *, dry_run: bool) -> None:
    print("+ append-jsonl " + str(input_path) + " >> " + str(output_path), flush=True)
    if dry_run:
        return
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("a", encoding="utf-8") as fout:
        with input_path.open("r", encoding="utf-8") as fin:
            for line in fin:
                fout.write(line)


def _remove_path(path: Path, *, dry_run: bool) -> None:
    print(f"+ rm {path}", flush=True)
    if dry_run:
        return
    try:
        path.unlink()
    except FileNotFoundError:
        pass


def _base_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT)
    env.setdefault("HOLMES_MAGIC_ENABLE", "1")
    env.setdefault("HOLMES_MAGIC_MODE", "operational_focus")
    env.setdefault(
        "HOLMES_MAGIC_OPERATIONAL_WARMSTART_JSONL",
        str(ROOT / "tmp/magic_seed_refresh_operational_20260501_050000/seed_bank_norm/operational_focus.jsonl"),
    )
    env.setdefault("HOLMES_MAGIC_LOCAL_SUBGRAPH_WARMSTART_STRICT_KEYS", "1")
    env.setdefault("HOLMES_MAGIC_AUX_INCLUDE_FAMILIES", "network,service,exfil")
    env.setdefault("HOLMES_MAGIC_AUX_TOP_K", "20")
    env.setdefault("HOLMES_MAGIC_AUX_ALERT_THRESHOLD", "0.0")
    env.setdefault("HOLMES_MATCHER_BATCH_PRECOMPUTE", "1")
    return env


def resolve_profile(dataset: str, requested: str) -> str:
    if requested != "auto":
        return requested
    if dataset in {"trace_e3_attack_day1", "trace_e3_full"}:
        return "trace-accurate"
    return "fast-summary"


def _profile_env(profile: str, dataset: str | None = None) -> dict[str, str]:
    env = _base_env()
    if profile == "fast-summary":
        env["HOLMES_SUMMARY_LITE"] = "1"
        env.setdefault("HOLMES_STORE_RUNTIME_EDGES", "0")
        if dataset == "clearscope_e3_full":
            env["HOLMES_MAGIC_ENABLE"] = "0"
            env.setdefault("HOLMES_STORE_SEMANTIC_RELATIONS", "0")
            env.setdefault("HOLMES_GRAPH_MAX_VERSION_NODES", "3000000")
            env.setdefault("HOLMES_GRAPH_MAX_EDGES", "0")
            env.setdefault("HOLMES_GRAPH_GC_MAX_EVERY_EVENTS", "50000")
            env.setdefault("HOLMES_GRAPH_GC_CAP_PRESSURE_RATIO", "0.80")
            env.setdefault("HOLMES_GRAPH_PRUNE_LOW_WATERMARK_RATIO", "0.60")
            env.setdefault("HOLMES_EVENT_META_SOFT_LIMIT", "300000")
            env.setdefault("HOLMES_DISABLE_GRAPH_MUTATION", "1")
            env.setdefault("HOLMES_COMPACT_SUMMARY_STORE", "1")
            env.setdefault("HOLMES_COMPACT_SUMMARY_MATCH_STORE_LIMIT", "20000")
    elif profile == "trace-accurate":
        # TRACE GT regression checks compare against the original HSG-correlation
        # path. MAGIC summary augmentation is intentionally off here because it
        # widens the match set and can explode full-accurate HSG memory.
        env["HOLMES_MAGIC_ENABLE"] = "0"
        env["HOLMES_SUMMARY_LITE"] = "0"
        env["HOLMES_STORE_RUNTIME_EDGES"] = "1"
        env.setdefault("HOLMES_SUPPRESS_ALERT_ARTIFACTS", "1")
    else:
        raise ValueError(f"Unknown profile: {profile}")
    return env


def _write_accuracy_status(
    *,
    out_dir: Path,
    dataset: str,
    ground_truth: Path,
    compared: bool,
    reason: str | None = None,
    dry_run: bool = False,
) -> None:
    if dry_run:
        return
    out_dir.mkdir(parents=True, exist_ok=True)
    payload = {
        "dataset": dataset,
        "ground_truth_path": str(ground_truth),
        "gt_comparison": "written" if compared else "not_run",
        "reason": reason,
    }
    (out_dir / "accuracy_status.json").write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


def run_engagement3_full_summary(args: argparse.Namespace) -> dict[str, Any]:
    data_root = Path(args.data_root).expanduser()
    dataset, input_paths = resolve_input_paths(dataset=args.dataset, input_path=args.input, data_root=data_root)
    if not args.dry_run:
        for input_path in input_paths:
            if not input_path.exists():
                raise FileNotFoundError(f"Input archive not found: {input_path}")

    work_dir = Path(args.work_dir).expanduser()
    out_dir = Path(args.out).expanduser() if args.out else ROOT / "tmp" / f"engagement3_{dataset}_full_summary"
    raw_path = Path(args.raw).expanduser() if args.raw else work_dir / f"{dataset}.raw.jsonl"
    canonical_path = Path(args.canonical).expanduser() if args.canonical else work_dir / f"{dataset}.canonical.jsonl"
    rules_path = Path(args.rules).expanduser()
    ground_truth = Path(args.ground_truth).expanduser()
    profile = resolve_profile(dataset, args.profile)
    if profile == "trace-accurate" and rules_path == DEFAULT_RULES and TRACE_RULES.exists():
        rules_path = TRACE_RULES
    env = _profile_env(profile, dataset)
    output_mode = "full-accurate" if profile == "trace-accurate" else "full-summary"
    apt_alert_threshold = args.apt_alert_threshold
    if apt_alert_threshold is None:
        apt_alert_threshold = 80.0 if profile == "trace-accurate" else 7.0
    max_pending_matches = args.max_pending_matches
    if max_pending_matches is None:
        max_pending_matches = 100000 if profile == "trace-accurate" else 20000
    max_active_matches = args.max_active_matches
    max_hsg_edges = args.max_hsg_edges
    max_graph_path_edges = args.max_graph_path_edges
    use_online_prereq = bool(args.use_online_prereq or profile == "trace-accurate")
    if profile == "trace-accurate":
        max_active_matches = 0 if max_active_matches is None else max_active_matches
        max_hsg_edges = 400000 if max_hsg_edges is None else max_hsg_edges
        max_graph_path_edges = 10000 if max_graph_path_edges is None else max_graph_path_edges
    else:
        max_active_matches = 2000 if max_active_matches is None else max_active_matches
        max_hsg_edges = 300000 if max_hsg_edges is None else max_hsg_edges
        max_graph_path_edges = 2000 if max_graph_path_edges is None else max_graph_path_edges

    raw_exists = raw_path.exists() and raw_path.stat().st_size > 0
    canonical_exists = canonical_path.exists() and canonical_path.stat().st_size > 0

    part_raw_paths: list[Path] = []
    part_canonical_paths: list[Path] = []

    if len(input_paths) == 1:
        if not args.reuse_existing or not raw_exists:
            convert_cmd = [
                sys.executable,
                str(ROOT / "scripts/convert_darpa_archive_to_jsonl.py"),
                str(input_paths[0]),
                str(raw_path),
            ]
            if args.max_records is not None:
                convert_cmd += ["--max-records", str(args.max_records)]
            _run(convert_cmd, env=env, dry_run=args.dry_run)
        else:
            print(f"reuse raw: {raw_path}", flush=True)

        if not args.reuse_existing or not canonical_exists:
            _run(
                [
                    sys.executable,
                    str(ROOT / "scripts/normalize_to_holmes_intermediate.py"),
                    str(raw_path),
                    str(canonical_path),
                ],
                env=env,
                dry_run=args.dry_run,
            )
        else:
            print(f"reuse canonical: {canonical_path}", flush=True)
    else:
        part_raw_paths = [work_dir / f"{dataset}.part{idx}.raw.jsonl" for idx, _path in enumerate(input_paths)]
        part_canonical_paths = [
            work_dir / f"{dataset}.part{idx}.canonical.jsonl" for idx, _path in enumerate(input_paths)
        ]
        if not args.reuse_existing or not canonical_exists:
            if not args.dry_run:
                canonical_path.parent.mkdir(parents=True, exist_ok=True)
                try:
                    canonical_path.unlink()
                except FileNotFoundError:
                    pass
            for input_path, part_raw_path, part_canonical_path in zip(
                input_paths, part_raw_paths, part_canonical_paths, strict=True
            ):
                convert_cmd = [
                    sys.executable,
                    str(ROOT / "scripts/convert_darpa_archive_to_jsonl.py"),
                    str(input_path),
                    str(part_raw_path),
                ]
                if args.max_records is not None:
                    convert_cmd += ["--max-records", str(args.max_records)]
                _run(convert_cmd, env=env, dry_run=args.dry_run)
                _run(
                    [
                        sys.executable,
                        str(ROOT / "scripts/normalize_to_holmes_intermediate.py"),
                        str(part_raw_path),
                        str(part_canonical_path),
                    ],
                    env=env,
                    dry_run=args.dry_run,
                )
                if not getattr(args, "keep_part_raw", False):
                    _remove_path(part_raw_path, dry_run=args.dry_run)
                _append_jsonl_file(part_canonical_path, canonical_path, dry_run=args.dry_run)
                if not getattr(args, "keep_part_canonical", False):
                    _remove_path(part_canonical_path, dry_run=args.dry_run)
        else:
            print(f"reuse canonical: {canonical_path}", flush=True)

    pipeline_cmd = [
        sys.executable,
        "-m",
        "engine.cli.run_pipeline",
        "--events",
        str(canonical_path),
        "--rules",
        str(rules_path),
        "--out",
        str(out_dir),
        "--output-mode",
        output_mode,
        "--matcher-workers",
        str(args.matcher_workers),
        "--matcher-batch-size",
        str(args.matcher_batch_size),
        "--max-pending-matches",
        str(max_pending_matches),
        "--max-active-matches",
        str(max_active_matches),
        "--max-hsg-edges",
        str(max_hsg_edges),
        "--max-graph-path-edges",
        str(max_graph_path_edges),
        "--apt-alert-threshold",
        str(apt_alert_threshold),
    ]
    if use_online_prereq:
        pipeline_cmd.append("--use-online-prereq")
    if args.no_progress:
        pipeline_cmd.append("--no-progress")
    _run(pipeline_cmd, env=env, dry_run=args.dry_run)

    compared = False
    gt_reason: str | None = None
    gt_dataset = GROUND_TRUTH_DATASET_ALIASES.get(dataset, dataset)
    if dataset_has_ground_truth(ground_truth, dataset):
        _run(
            [
                sys.executable,
                str(ROOT / "scripts/compare_holmes_gt_json.py"),
                "--run-dir",
                str(out_dir),
                "--ground-truth",
                str(ground_truth),
                "--dataset",
                gt_dataset,
            ],
            env=env,
            dry_run=args.dry_run,
        )
        compared = True
    else:
        gt_reason = f"No ground-truth scenario is registered for dataset {dataset!r}."
        print(gt_reason, flush=True)

    _run(
        [
            sys.executable,
            str(ROOT / "scripts/render_holmes_text_report.py"),
            "--run-dir",
            str(out_dir),
            "--top-k",
            str(args.top_k),
        ],
        env=env,
        dry_run=args.dry_run,
    )
    _write_accuracy_status(
        out_dir=out_dir,
        dataset=dataset,
        ground_truth=ground_truth,
        compared=compared,
        reason=gt_reason,
        dry_run=args.dry_run,
    )

    payload = {
        "dataset": dataset,
        "input_path": str(input_paths[0]) if len(input_paths) == 1 else [str(path) for path in input_paths],
        "raw_path": str(raw_path),
        "canonical_path": str(canonical_path),
        "part_raw_paths": [str(path) for path in part_raw_paths],
        "part_canonical_paths": [str(path) for path in part_canonical_paths],
        "out_dir": str(out_dir),
        "report": str(out_dir / "report.txt"),
        "ground_truth_compared": compared,
        "accuracy_status": str(out_dir / "accuracy_status.json"),
        "profile": profile,
        "pipeline": {
            "output_mode": output_mode,
            "apt_alert_threshold": apt_alert_threshold,
            "use_online_prereq": use_online_prereq,
            "max_pending_matches": max_pending_matches,
            "max_active_matches": max_active_matches,
            "max_hsg_edges": max_hsg_edges,
            "max_graph_path_edges": max_graph_path_edges,
        },
        "fast_path": {
            "native_graph_write_primary": env.get("HOLMES_NATIVE_GRAPH_WRITE_PRIMARY"),
            "native_graph_query_primary": env.get("HOLMES_NATIVE_GRAPH_QUERY_PRIMARY"),
            "summary_lite": env.get("HOLMES_SUMMARY_LITE"),
            "matcher_batch_precompute": env.get("HOLMES_MATCHER_BATCH_PRECOMPUTE"),
        },
    }
    if not args.dry_run and (out_dir / "summary.json").exists():
        summary = _load_json(out_dir / "summary.json")
        if isinstance(summary, dict):
            payload["summary"] = {
                "events": summary.get("events"),
                "matches": summary.get("matches"),
                "alerts": (summary.get("alerts") or {}).get("count") if isinstance(summary.get("alerts"), dict) else None,
                "events_per_second": summary.get("events_per_second"),
            }
    print(json.dumps(payload, indent=2, ensure_ascii=False), flush=True)
    return payload


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run HOLMES full-summary over local DARPA Engagement3 archives.")
    parser.add_argument("--dataset", help="Dataset alias. Use --list-datasets to print known aliases.")
    parser.add_argument("--input", help="Direct input archive/json/jsonl path. Overrides alias archive path.")
    parser.add_argument("--data-root", default=str(DEFAULT_DATA_ROOT), help="Engagement3 data root.")
    parser.add_argument("--out", help="Output run directory. Default: tmp/engagement3_<dataset>_full_summary.")
    parser.add_argument("--work-dir", default=str(ROOT / "tmp/engagement3_work"), help="Raw/canonical work directory.")
    parser.add_argument("--raw", help="Optional explicit raw JSONL path.")
    parser.add_argument("--canonical", help="Optional explicit canonical JSONL path.")
    parser.add_argument("--rules", default=str(DEFAULT_RULES))
    parser.add_argument("--ground-truth", default=str(ROOT / "configs/darpa_e3_ground_truth.json"))
    parser.add_argument("--max-records", type=int, default=None, help="Optional conversion cap for smoke runs.")
    parser.add_argument("--reuse-existing", action="store_true", help="Reuse existing raw/canonical intermediates.")
    parser.add_argument(
        "--keep-part-raw",
        action="store_true",
        help="For merged dataset aliases, keep per-archive raw JSONL files after each part is normalized.",
    )
    parser.add_argument(
        "--keep-part-canonical",
        action="store_true",
        help="For merged dataset aliases, keep per-archive canonical JSONL files after the final canonical merge.",
    )
    parser.add_argument(
        "--profile",
        choices=("auto", "fast-summary", "trace-accurate"),
        default="auto",
        help=(
            "Execution profile. auto uses trace-accurate for trace_e3_attack_day1 and fast-summary otherwise. "
            "trace-accurate preserves full HSG correlation for GT accuracy checks."
        ),
    )
    parser.add_argument("--matcher-workers", type=int, default=int(os.getenv("HOLMES_MATCHER_WORKERS", "1")))
    parser.add_argument("--matcher-batch-size", type=int, default=int(os.getenv("HOLMES_MATCHER_BATCH_SIZE", "256")))
    parser.add_argument("--max-pending-matches", type=int, default=None)
    parser.add_argument("--max-active-matches", type=int, default=None)
    parser.add_argument("--max-hsg-edges", type=int, default=None)
    parser.add_argument("--max-graph-path-edges", type=int, default=None)
    parser.add_argument("--apt-alert-threshold", type=float, default=None)
    parser.add_argument("--use-online-prereq", action="store_true")
    parser.add_argument("--no-progress", action="store_true")
    parser.add_argument("--top-k", type=int, default=10)
    parser.add_argument("--dry-run", action="store_true", help="Print commands without running them.")
    parser.add_argument("--list-datasets", action="store_true", help="Print known dataset aliases and exit.")
    return parser


def main() -> int:
    parser = _build_parser()
    args = parser.parse_args()
    if args.list_datasets:
        for key in sorted(DATASET_ARCHIVES):
            archive_spec = DATASET_ARCHIVES[key]
            archive_label = ", ".join(archive_spec) if isinstance(archive_spec, tuple) else archive_spec
            suffix = " [gt]" if key in GT_DATASETS else ""
            print(f"{key}\t{archive_label}{suffix}")
        return 0
    try:
        run_engagement3_full_summary(args)
    except Exception as exc:
        raise SystemExit(str(exc)) from exc
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
