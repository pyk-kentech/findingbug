#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import time


def _size(path: Path) -> int:
    try:
        return path.stat().st_size
    except FileNotFoundError:
        return 0


def _fmt_bytes(value: float) -> str:
    units = ("B", "KB", "MB", "GB", "TB")
    n = float(value)
    for unit in units:
        if abs(n) < 1024.0 or unit == units[-1]:
            return f"{n:,.1f}{unit}"
        n /= 1024.0
    return f"{n:,.1f}TB"


def _fmt_duration(seconds: float | None) -> str:
    if seconds is None or seconds < 0 or seconds == float("inf"):
        return "unknown"
    seconds = int(seconds)
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"{h:d}h {m:02d}m {s:02d}s"
    if m:
        return f"{m:d}m {s:02d}s"
    return f"{s:d}s"


def _process_phase() -> str:
    try:
        result = subprocess.run(
            ["pgrep", "-af", "normalize_to_holmes_intermediate|run_pipeline"],
            check=False,
            capture_output=True,
            text=True,
        )
    except OSError:
        return "unknown"
    lines = [
        line
        for line in result.stdout.splitlines()
        if "watch_theia_progress.py" not in line
        and "pgrep -af" not in line
        and "watch -n" not in line
    ]
    text = "\n".join(lines)
    if "run_pipeline" in text:
        return "pipeline"
    if "normalize_to_holmes_intermediate" in text:
        return "canonicalizing"
    return "idle"


def _read_progress(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


def _render_canonical(
    *,
    raw_path: Path,
    canonical_path: Path,
    previous_bytes: int,
    previous_ts: float,
) -> tuple[str, int, float]:
    now = time.time()
    raw_bytes = _size(raw_path)
    canonical_bytes = _size(canonical_path)
    dt = max(now - previous_ts, 1e-9)
    delta = max(0, canonical_bytes - previous_bytes)
    speed = delta / dt
    pct = (canonical_bytes / raw_bytes * 100.0) if raw_bytes > 0 else 0.0
    eta = ((raw_bytes - canonical_bytes) / speed) if speed > 0 and raw_bytes > canonical_bytes else None
    line = (
        f"phase=canonicalizing  "
        f"pct={pct:6.2f}%  "
        f"size={_fmt_bytes(canonical_bytes)}/{_fmt_bytes(raw_bytes)}  "
        f"speed={_fmt_bytes(speed)}/s  "
        f"delta={_fmt_bytes(delta)}  "
        f"eta={_fmt_duration(eta)}"
    )
    return line, canonical_bytes, now


def _render_pipeline(progress_path: Path, previous_events: int, previous_ts: float) -> tuple[str, int, float]:
    now = time.time()
    payload = _read_progress(progress_path)
    phase = str(payload.get("phase") or "pipeline")
    events = int(payload.get("events_processed") or 0)
    total = payload.get("total_events")
    total_events = int(total) if isinstance(total, int) and total > 0 else 0
    dt = max(now - previous_ts, 1e-9)
    delta = max(0, events - previous_events)
    rate = delta / dt
    pct = (events / total_events * 100.0) if total_events > 0 else 0.0
    eta = ((total_events - events) / rate) if rate > 0 and total_events > events else None
    total_text = str(total_events) if total_events > 0 else "unknown"
    line = (
        f"phase={phase}  "
        f"pct={pct:6.2f}%  "
        f"events={events}/{total_text}  "
        f"speed={rate:,.1f} ev/s  "
        f"delta={delta:,d} ev  "
        f"eta={_fmt_duration(eta)}"
    )
    return line, events, now


def _render_completed(progress_path: Path) -> str:
    payload = _read_progress(progress_path)
    events = int(payload.get("events_processed") or 0)
    total = int(payload.get("total_events") or events or 0)
    pct = float(payload.get("pct") or (100.0 if total and events >= total else 0.0))
    summary_path = progress_path.parent.parent / "summary.json"
    alerts = "unknown"
    matches = "unknown"
    top_score = "unknown"
    reason = "unknown"
    if summary_path.exists():
        try:
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            alerts = str((summary.get("alerts") or {}).get("count"))
            matches = str(summary.get("matches"))
            explanation = summary.get("alert_explanation") or {}
            top_score = str(explanation.get("top_score"))
            reason = str(explanation.get("reason"))
        except json.JSONDecodeError:
            pass
    return (
        f"phase=completed  "
        f"pct={pct:6.2f}%  "
        f"events={events}/{total or 'unknown'}  "
        f"matches={matches}  "
        f"alerts={alerts}  "
        f"top_score={top_score}  "
        f"reason={reason}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Watch THEIA canonicalization and HOLMES pipeline progress.")
    parser.add_argument("--raw", default="/home/yoonkeun/SIGMA/HOLMES/tmp/theia_6r.reduced.v2.jsonl")
    parser.add_argument("--canonical", default="/home/yoonkeun/SIGMA/HOLMES/tmp/theia_6r.canonical.jsonl")
    parser.add_argument("--progress", default="/home/yoonkeun/SIGMA/HOLMES/tmp/theia_canonical_full_summary/debug/progress.json")
    parser.add_argument("--interval", type=float, default=10.0)
    args = parser.parse_args()

    raw_path = Path(args.raw)
    canonical_path = Path(args.canonical)
    progress_path = Path(args.progress)
    interval = max(1.0, float(args.interval))

    previous_bytes = _size(canonical_path)
    previous_events = int(_read_progress(progress_path).get("events_processed") or 0)
    previous_ts = time.time()

    while True:
        time.sleep(interval)
        phase = _process_phase()
        progress_payload = _read_progress(progress_path)
        if str(progress_payload.get("phase") or "").lower() == "completed":
            line = _render_completed(progress_path)
            previous_ts = time.time()
        elif phase == "pipeline":
            line, previous_events, previous_ts = _render_pipeline(progress_path, previous_events, previous_ts)
        elif phase == "canonicalizing":
            line, previous_bytes, previous_ts = _render_canonical(
                raw_path=raw_path,
                canonical_path=canonical_path,
                previous_bytes=previous_bytes,
                previous_ts=previous_ts,
            )
        else:
            canonical_bytes = _size(canonical_path)
            summary_exists = progress_path.parent.parent.joinpath("summary.json").exists()
            line = (
                f"phase={phase}  "
                f"canonical_size={_fmt_bytes(canonical_bytes)}  "
                f"summary_exists={str(summary_exists).lower()}"
            )
            previous_ts = time.time()
        print(line, flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
