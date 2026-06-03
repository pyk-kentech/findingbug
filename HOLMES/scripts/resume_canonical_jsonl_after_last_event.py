#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.io.events import normalize_event
from scripts.normalize_to_holmes_intermediate import _canonical_row, _datum_namespace, _is_darpa_event_record


def _last_nonempty_line(path: Path) -> str:
    with path.open("rb") as f:
        f.seek(0, 2)
        pos = f.tell()
        if pos == 0:
            raise ValueError(f"output file is empty: {path}")
        buf = bytearray()
        while pos > 0:
            read_size = min(8192, pos)
            pos -= read_size
            f.seek(pos)
            chunk = f.read(read_size)
            buf[:0] = chunk
            lines = bytes(buf).splitlines()
            if len(lines) > 1:
                for line in reversed(lines):
                    if line.strip():
                        return line.decode("utf-8")
        for line in reversed(bytes(buf).splitlines()):
            if line.strip():
                return line.decode("utf-8")
    raise ValueError(f"no non-empty lines found: {path}")


def _last_event_id(path: Path) -> str:
    row = json.loads(_last_nonempty_line(path))
    event_id = row.get("event_id")
    if not isinstance(event_id, str) or not event_id:
        raise ValueError(f"last output row has no event_id: {path}")
    return event_id


def _emit(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, ensure_ascii=True), flush=True)


def _find_token_offset(
    path: Path,
    token: str,
    *,
    progress_interval_seconds: float,
    chunk_size: int = 16 * 1024 * 1024,
) -> int | None:
    needle = token.encode("utf-8")
    if not needle:
        return None
    raw_size = path.stat().st_size
    overlap = max(0, len(needle) - 1)
    previous_tail = b""
    last_progress = time.monotonic()
    last_pos = 0
    with path.open("rb") as f:
        while True:
            base = f.tell()
            chunk = f.read(chunk_size)
            if not chunk:
                return None
            haystack = previous_tail + chunk
            hit = haystack.find(needle)
            if hit >= 0:
                return base - len(previous_tail) + hit
            previous_tail = haystack[-overlap:] if overlap else b""
            now = time.monotonic()
            if now - last_progress >= progress_interval_seconds:
                pos = f.tell()
                elapsed = max(0.001, now - last_progress)
                _emit(
                    {
                        "phase": "byte_search",
                        "raw_progress_pct": round((pos / raw_size * 100.0) if raw_size else 0.0, 4),
                        "raw_mib_per_sec": round((pos - last_pos) / elapsed / 1024 / 1024, 3),
                    }
                )
                last_progress = now
                last_pos = pos


def resume_after_last_event(
    raw_path: Path,
    out_path: Path,
    *,
    last_event_id: str | None = None,
    progress_interval_seconds: float = 10.0,
    fast_byte_search: bool = False,
) -> dict[str, Any]:
    if last_event_id is None:
        last_event_id = _last_event_id(out_path)

    raw_size = raw_path.stat().st_size
    seen_last = False
    scanned_records = 0
    skipped_events_including_last = 0
    skipped_non_event_after = 0
    appended = 0
    last_progress = time.monotonic()
    last_raw_pos = 0
    last_out_size = out_path.stat().st_size

    _emit(
        {
            "phase": "resume_start",
            "raw_path": str(raw_path),
            "out_path": str(out_path),
            "last_event_id": last_event_id,
            "raw_bytes": raw_size,
            "out_bytes": last_out_size,
        }
    )

    start_after_byte_offset: int | None = None
    if fast_byte_search:
        start_after_byte_offset = _find_token_offset(
            raw_path,
            last_event_id,
            progress_interval_seconds=progress_interval_seconds,
        )
        if start_after_byte_offset is None:
            _emit({"phase": "byte_search_miss", "last_event_id": last_event_id})
        else:
            _emit(
                {
                    "phase": "byte_search_hit",
                    "byte_offset": start_after_byte_offset,
                    "raw_progress_pct": round((start_after_byte_offset / raw_size * 100.0) if raw_size else 0.0, 4),
                    "last_event_id": last_event_id,
                }
            )

    with raw_path.open("rb") as fin, out_path.open("a", encoding="utf-8") as fout:
        if start_after_byte_offset is not None:
            fin.seek(start_after_byte_offset)
            fin.readline()
            seen_last = True
            last_raw_pos = fin.tell()
        idx = 0
        while True:
            raw_line = fin.readline()
            if not raw_line:
                break
            idx += 1
            scanned_records += 1
            raw_pos = fin.tell()
            try:
                line = raw_line.decode("utf-8").strip()
            except UnicodeDecodeError:
                continue
            if not line:
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(raw, dict):
                continue
            event = normalize_event(raw, idx)
            if _datum_namespace(raw) is not None and not _is_darpa_event_record(raw):
                if seen_last:
                    skipped_non_event_after += 1
                continue
            if not seen_last:
                skipped_events_including_last += 1
                if event.event_id == last_event_id:
                    seen_last = True
                    _emit(
                        {
                            "phase": "resume_found_last_event",
                            "raw_record_index": idx,
                            "raw_progress_pct": round((raw_pos / raw_size * 100.0) if raw_size else 0.0, 4),
                            "scanned_records": scanned_records,
                            "skipped_events_including_last": skipped_events_including_last,
                            "last_event_id": last_event_id,
                        }
                    )
                continue

            fout.write(json.dumps(_canonical_row(event), ensure_ascii=True) + "\n")
            appended += 1

            now = time.monotonic()
            if now - last_progress >= progress_interval_seconds:
                out_size = out_path.stat().st_size
                elapsed = max(0.001, now - last_progress)
                _emit(
                    {
                        "phase": "resume_append" if seen_last else "resume_scan",
                        "raw_progress_pct": round((raw_pos / raw_size * 100.0) if raw_size else 0.0, 4),
                        "raw_mib_per_sec": round((raw_pos - last_raw_pos) / elapsed / 1024 / 1024, 3),
                        "out_mib_per_sec": round((out_size - last_out_size) / elapsed / 1024 / 1024, 3),
                        "scanned_records": scanned_records,
                        "appended": appended,
                        "skipped_non_event_after": skipped_non_event_after,
                    }
                )
                last_progress = now
                last_raw_pos = raw_pos
                last_out_size = out_size

    result = {
        "phase": "resume_done",
        "seen_last": seen_last,
        "scanned_records": scanned_records,
        "skipped_events_including_last": skipped_events_including_last,
        "appended": appended,
        "skipped_non_event_after": skipped_non_event_after,
        "out_bytes": out_path.stat().st_size,
    }
    _emit(result)
    if not seen_last:
        raise SystemExit("last event id not found; output was not resumed")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Resume a HOLMES canonical JSONL by appending raw events after the output's last event_id.")
    parser.add_argument("raw_path")
    parser.add_argument("out_path")
    parser.add_argument("--last-event-id", default=None)
    parser.add_argument("--progress-interval-seconds", type=float, default=10.0)
    parser.add_argument("--fast-byte-search", action="store_true", help="Find last event id by raw byte search, then append from the next line.")
    args = parser.parse_args()

    resume_after_last_event(
        Path(args.raw_path),
        Path(args.out_path),
        last_event_id=args.last_event_id,
        progress_interval_seconds=max(1.0, args.progress_interval_seconds),
        fast_byte_search=args.fast_byte_search,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
