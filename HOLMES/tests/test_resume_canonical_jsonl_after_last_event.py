import json
import subprocess
import sys
from pathlib import Path


def test_resume_canonical_jsonl_after_last_event(tmp_path):
    raw = tmp_path / "raw.jsonl"
    out = tmp_path / "out.jsonl"
    rows = [
        {"event_id": "e1", "ts": "1", "event_type": "read", "subject": "proc:p", "object": "file:a"},
        {"event_id": "e2", "ts": "2", "event_type": "write", "subject": "proc:p", "object": "file:b"},
        {"event_id": "e3", "ts": "3", "event_type": "send", "subject": "proc:p", "object": "ip:1.2.3.4"},
    ]
    raw.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
    out.write_text(json.dumps(rows[0]) + "\n", encoding="utf-8")

    script = Path(__file__).resolve().parents[1] / "scripts" / "resume_canonical_jsonl_after_last_event.py"
    result = subprocess.run(
        [sys.executable, str(script), str(raw), str(out), "--progress-interval-seconds", "1"],
        check=True,
        capture_output=True,
        text=True,
    )

    output_rows = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    phases = [json.loads(line)["phase"] for line in result.stdout.splitlines() if line.strip()]
    assert [row["event_id"] for row in output_rows] == ["e1", "e2", "e3"]
    assert "resume_found_last_event" in phases
    assert phases[-1] == "resume_done"


def test_resume_canonical_jsonl_after_last_event_fast_byte_search(tmp_path):
    raw = tmp_path / "raw.jsonl"
    out = tmp_path / "out.jsonl"
    rows = [
        {"event_id": "e1", "ts": "1", "event_type": "read", "subject": "proc:p", "object": "file:a"},
        {"event_id": "e2", "ts": "2", "event_type": "write", "subject": "proc:p", "object": "file:b"},
        {"event_id": "e3", "ts": "3", "event_type": "send", "subject": "proc:p", "object": "ip:1.2.3.4"},
    ]
    raw.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
    out.write_text(json.dumps(rows[1]) + "\n", encoding="utf-8")

    script = Path(__file__).resolve().parents[1] / "scripts" / "resume_canonical_jsonl_after_last_event.py"
    result = subprocess.run(
        [
            sys.executable,
            str(script),
            str(raw),
            str(out),
            "--progress-interval-seconds",
            "1",
            "--fast-byte-search",
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    output_rows = [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()]
    phases = [json.loads(line)["phase"] for line in result.stdout.splitlines() if line.strip()]
    assert [row["event_id"] for row in output_rows] == ["e2", "e3"]
    assert "byte_search_hit" in phases
    assert phases[-1] == "resume_done"
