from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.io.events import normalize_event, iter_raw_records_jsonl


def _datum_namespace(raw: dict[str, Any]) -> str | None:
    datum = raw.get("datum")
    if not isinstance(datum, dict) or len(datum) != 1:
        return None
    namespace, _payload = next(iter(datum.items()))
    return str(namespace)


def _is_darpa_event_record(raw: dict[str, Any]) -> bool:
    namespace = _datum_namespace(raw)
    return bool(namespace and (namespace == "Event" or namespace.endswith(".Event")))


def _canonical_row(event) -> dict[str, Any]:
    raw = dict(event.raw or {})
    out: dict[str, Any] = {
        "event_id": event.event_id,
        "ts": event.ts,
        "event_type": event.event_type,
        "subject": event.subject,
        "object": event.object,
    }
    if event.bytes_transferred is not None:
        out["bytes_transferred"] = int(event.bytes_transferred)
    if event.subject_state_change:
        out["subject_state_change"] = True
    if event.object_state_change:
        out["object_state_change"] = True
    for key in ("Image", "CommandLine", "TargetImage", "ParentImage", "ta1_parser"):
        value = raw.get(key)
        if value not in (None, ""):
            out[key] = value
    if isinstance(raw.get("logsource"), dict):
        out["logsource"] = raw["logsource"]
    if isinstance(raw.get("cdr"), dict):
        out["cdr"] = raw["cdr"]
    return out


def normalize_to_holmes_intermediate(
    *,
    input_path: str | Path,
    output_path: str | Path,
) -> dict[str, Any]:
    src = Path(input_path)
    dst = Path(output_path)
    total_records = 0
    written = 0
    skipped_non_event = 0

    dst.parent.mkdir(parents=True, exist_ok=True)
    with dst.open("w", encoding="utf-8") as fout:
        for idx, line in iter_raw_records_jsonl(src):
            total_records += 1
            raw = json.loads(line)
            if not isinstance(raw, dict):
                continue

            # Still normalize non-event DARPA object records so adapter caches stay warm,
            # but emit only event records into the canonical intermediate file.
            event = normalize_event(raw, idx)
            if _datum_namespace(raw) is not None and not _is_darpa_event_record(raw):
                skipped_non_event += 1
                continue

            fout.write(json.dumps(_canonical_row(event), ensure_ascii=True) + "\n")
            written += 1

    return {
        "input_path": str(src),
        "output_path": str(dst),
        "total_records": total_records,
        "written": written,
        "skipped_non_event": skipped_non_event,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Normalize raw input into HOLMES canonical event-only intermediate JSONL.")
    parser.add_argument("input_path")
    parser.add_argument("output_path")
    args = parser.parse_args()

    payload = normalize_to_holmes_intermediate(
        input_path=args.input_path,
        output_path=args.output_path,
    )
    print(json.dumps(payload, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
