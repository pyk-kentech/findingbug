from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.io.events import iter_raw_records_jsonl


ALWAYS_KEEP_SUFFIXES = (
    ".Host",
    ".Principal",
)

REFERENCED_KEEP_SUFFIXES = (
    ".Subject",
    ".FileObject",
    ".NetFlowObject",
    ".MemoryObject",
    ".SrcSinkObject",
)

HOLMES_RELEVANT_EVENT_TYPES = {
    "event_execve",
    "execve",
    "event_clone",
    "event_fork",
    "clone",
    "fork",
    "event_open",
    "event_read",
    "read",
    "event_write",
    "write",
    "event_connect",
    "connect",
    "event_sendmsg",
    "event_recvmsg",
    "event_execute",
    "event_accept",
    "accept",
    "event_mmap",
    "event_mprotect",
    "event_sendto",
    "event_recvfrom",
}


def _datum_namespace_and_payload(raw: dict[str, Any]) -> tuple[str | None, dict[str, Any] | None]:
    datum = raw.get("datum")
    if not isinstance(datum, dict) or len(datum) != 1:
        return None, None
    namespace, payload = next(iter(datum.items()))
    if not isinstance(payload, dict):
        return str(namespace), None
    return str(namespace), payload


def _unwrap_uuid(value: Any) -> str | None:
    if isinstance(value, str):
        text = value.strip()
        return text or None
    if isinstance(value, dict):
        if len(value) == 1:
            _key, item = next(iter(value.items()))
            if isinstance(item, str):
                text = item.strip()
                return text or None
    return None


def _collect_event_reference_ids(payload: dict[str, Any]) -> set[str]:
    refs: set[str] = set()
    for key in ("subject", "predicateObject", "predicateObject2", "principal", "hostId"):
        value = _unwrap_uuid(payload.get(key))
        if value:
            refs.add(value)
    return refs


def _payload_uuid(payload: dict[str, Any]) -> str | None:
    return _unwrap_uuid(payload.get("uuid"))


def _event_type(payload: dict[str, Any]) -> str:
    for key in ("typeName", "eventType", "type"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip().lower()
    return ""


def _keep_event_payload(payload: dict[str, Any]) -> bool:
    return _event_type(payload) in HOLMES_RELEVANT_EVENT_TYPES


def reduce_darpa_cdm_for_holmes(
    *,
    input_path: str | Path,
    output_path: str | Path,
) -> dict[str, Any]:
    src = Path(input_path)
    dst = Path(output_path)

    referenced_ids: set[str] = set()
    total_records = 0
    event_records = 0

    for _idx, line in iter_raw_records_jsonl(src):
        total_records += 1
        raw = json.loads(line)
        if not isinstance(raw, dict):
            continue
        namespace, payload = _datum_namespace_and_payload(raw)
        if not namespace or not isinstance(payload, dict):
            continue
        if namespace.endswith(".Event"):
            if not _keep_event_payload(payload):
                continue
            event_records += 1
            referenced_ids |= _collect_event_reference_ids(payload)

    kept_records = 0
    kept_events = 0
    dst.parent.mkdir(parents=True, exist_ok=True)
    with dst.open("w", encoding="utf-8") as fout:
        for _idx, line in iter_raw_records_jsonl(src):
            raw = json.loads(line)
            if not isinstance(raw, dict):
                continue
            namespace, payload = _datum_namespace_and_payload(raw)
            if not namespace or not isinstance(payload, dict):
                continue

            keep = False
            if namespace.endswith(".Event"):
                keep = _keep_event_payload(payload)
            elif namespace.endswith(ALWAYS_KEEP_SUFFIXES):
                keep = True
            elif namespace.endswith(REFERENCED_KEEP_SUFFIXES):
                uuid = _payload_uuid(payload)
                keep = bool(uuid and uuid in referenced_ids)

            if not keep:
                continue
            fout.write(line + "\n")
            kept_records += 1
            if namespace.endswith(".Event"):
                kept_events += 1

    return {
        "input_path": str(src),
        "output_path": str(dst),
        "total_records": total_records,
        "event_records": event_records,
        "referenced_ids": len(referenced_ids),
        "kept_records": kept_records,
        "kept_events": kept_events,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Reduce raw DARPA/THEIA CDM JSONL into a HOLMES-friendly intermediate form.")
    parser.add_argument("input_path", help="Input raw CDM JSONL path")
    parser.add_argument("output_path", help="Output reduced JSONL path")
    args = parser.parse_args()

    payload = reduce_darpa_cdm_for_holmes(
        input_path=args.input_path,
        output_path=args.output_path,
    )
    print(json.dumps(payload, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
