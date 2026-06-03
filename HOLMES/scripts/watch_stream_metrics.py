#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import math
import os
import sys
import time
from pathlib import Path
from typing import Any


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Compact live watcher for HOLMES metrics.jsonl")
    parser.add_argument(
        "--metrics",
        default="/tmp/holmes_full_metrics_probe_v3/metrics.jsonl",
        help="Path to metrics.jsonl (default: /tmp/holmes_full_metrics_probe_v3/metrics.jsonl)",
    )
    parser.add_argument(
        "--total-events",
        type=int,
        default=5_000_000,
        help="Expected total event count for progress bar (default: 5000000)",
    )
    parser.add_argument(
        "--refresh-sec",
        type=float,
        default=2.0,
        help="Refresh interval in seconds (default: 2.0)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Print one snapshot and exit",
    )
    return parser


def _read_last_nonempty_line(path: Path) -> str:
    if not path.exists() or path.stat().st_size <= 0:
        return ""
    with path.open("rb") as fh:
        fh.seek(0, os.SEEK_END)
        pos = fh.tell()
        chunk = bytearray()
        while pos > 0:
            pos -= 1
            fh.seek(pos)
            b = fh.read(1)
            if b == b"\n" and chunk:
                break
            if b != b"\n":
                chunk.extend(b)
        chunk.reverse()
    return chunk.decode("utf-8", errors="replace").strip()


def _fmt_num(value: float | int | None, *, digits: int = 1) -> str:
    if value is None:
        return "-"
    if isinstance(value, int):
        return f"{value:,}"
    return f"{value:,.{digits}f}"


def _fmt_duration(seconds: float) -> str:
    if not math.isfinite(seconds) or seconds < 0:
        return "-"
    seconds_i = int(seconds)
    h, rem = divmod(seconds_i, 3600)
    m, s = divmod(rem, 60)
    if h > 0:
        return f"{h:d}:{m:02d}:{s:02d}"
    return f"{m:02d}:{s:02d}"


def _progress_bar(current: int, total: int, width: int = 32) -> str:
    if total <= 0:
        return "[" + ("-" * width) + "]"
    ratio = max(0.0, min(1.0, current / total))
    filled = min(width, max(0, int(ratio * width)))
    return "[" + ("#" * filled) + ("-" * (width - filled)) + "]"


def _render(payload: dict[str, Any], total_events: int) -> str:
    pm = payload.get("performance_metrics", {}) or {}
    events = int(payload.get("events_processed", 0))
    total = max(int(total_events), events) if total_events > 0 else max(events, 1)
    eps = float(pm.get("events_per_second", 0.0) or 0.0)
    eps60 = float(pm.get("rolling_events_per_second_60s", 0.0) or 0.0)
    eps300 = float(pm.get("rolling_events_per_second_300s", 0.0) or 0.0)
    pct = (events / total) * 100.0 if total > 0 else 0.0
    remaining = max(total - events, 0)
    eta_seconds = remaining / eps60 if eps60 > 0 else (remaining / eps if eps > 0 else math.inf)

    rss_mb = float(pm.get("process_current_rss_mb", 0.0) or 0.0)
    peak_mb = float(pm.get("process_peak_rss_mb", 0.0) or 0.0)
    entity_count = int(pm.get("graph_entity_count", 0) or 0)
    version_count = int(pm.get("graph_version_node_count", 0) or 0)
    edge_count = int(pm.get("graph_edge_count", 0) or 0)
    event_meta = int(pm.get("retained_event_meta_count", 0) or 0)
    active_matches = int(pm.get("active_match_count", 0) or 0)
    active_edges = int(pm.get("active_hsg_edge_count", 0) or 0)
    pending_matches = int(pm.get("pending_match_count", 0) or 0)
    ancestor_entries = int(pm.get("graph_ancestor_cache_entry_count", 0) or 0)
    min_dist_entries = int(pm.get("graph_min_dist_entry_count", 0) or 0)
    on_demand = bool(int(pm.get("graph_on_demand_ancestor_enabled", 0) or 0))
    rss_switches = int(pm.get("graph_ancestor_rss_switch_count", 0) or 0)

    graph_add_ms = float(pm.get("graph_add_avg_ms_per_event", 0.0) or 0.0)
    matcher_ms = float(pm.get("matcher_avg_ms_per_event", 0.0) or 0.0)
    flush_ms = float(pm.get("online_graph_edge_flush_avg_ms_per_event", 0.0) or 0.0)
    hsg_ms = float(pm.get("hsg_update_avg_ms_per_event", 0.0) or 0.0)
    score_ms = float(pm.get("online_score_refresh_avg_ms_per_event", 0.0) or 0.0)
    gc_ms = float(pm.get("graph_gc_time_seconds", 0.0) or 0.0) * 1000.0 / max(events, 1)

    lines = [
        f"metrics: {payload.get('ts', '-')}",
        f"{_progress_bar(events, total)}  {_fmt_num(pct, digits=2)}%  {_fmt_num(events, digits=0)}/{_fmt_num(total, digits=0)}  eta {_fmt_duration(eta_seconds)}",
        f"speed   avg {_fmt_num(eps)} eps   60s {_fmt_num(eps60)} eps   300s {_fmt_num(eps300)} eps",
        f"memory  rss {_fmt_num(rss_mb)} MB   peak {_fmt_num(peak_mb)} MB",
        f"state   entities {_fmt_num(entity_count, digits=0)}   versions {_fmt_num(version_count, digits=0)}   edges {_fmt_num(edge_count, digits=0)}   event_meta {_fmt_num(event_meta, digits=0)}",
        f"hsg     active_matches {_fmt_num(active_matches, digits=0)}   hsg_edges {_fmt_num(active_edges, digits=0)}   pending {_fmt_num(pending_matches, digits=0)}",
        f"anc     mode {'on-demand' if on_demand else 'incremental'}   rss_switches {_fmt_num(rss_switches, digits=0)}   anc_entries {_fmt_num(ancestor_entries, digits=0)}   min_dist {_fmt_num(min_dist_entries, digits=0)}",
        f"cost    graph_add {_fmt_num(graph_add_ms, digits=3)} ms/e   matcher {_fmt_num(matcher_ms, digits=3)}   flush {_fmt_num(flush_ms, digits=3)}   hsg {_fmt_num(hsg_ms, digits=3)}   score {_fmt_num(score_ms, digits=3)}   gc {_fmt_num(gc_ms, digits=3)}",
    ]
    return "\n".join(lines)


def main() -> int:
    args = _build_parser().parse_args()
    metrics_path = Path(args.metrics)
    last_line = None

    while True:
        raw = _read_last_nonempty_line(metrics_path)
        if raw:
            try:
                payload = json.loads(raw)
            except json.JSONDecodeError:
                screen = f"metrics: {metrics_path}\nwaiting for complete json line..."
            else:
                screen = _render(payload, int(args.total_events))
                last_line = raw
        else:
            screen = f"metrics: {metrics_path}\nwaiting for metrics..."

        sys.stdout.write("\x1b[2J\x1b[H")
        sys.stdout.write(screen + "\n")
        sys.stdout.flush()

        if args.once:
            return 0
        time.sleep(max(0.2, float(args.refresh_sec)))


if __name__ == "__main__":
    raise SystemExit(main())
