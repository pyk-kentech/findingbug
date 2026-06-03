import json
import subprocess
import sys
from pathlib import Path


def test_render_versioned_provenance_graph_from_events(tmp_path):
    events = tmp_path / "events.jsonl"
    rows = [
        {"event_id": "e1", "ts": "1", "event_type": "write", "subject": "proc:p", "object": "file:f"},
        {"event_id": "e2", "ts": "2", "event_type": "read", "subject": "proc:q", "object": "file:f"},
    ]
    events.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
    out = tmp_path / "vpg.html"

    script = Path(__file__).resolve().parents[1] / "scripts" / "render_versioned_provenance_graph.py"
    subprocess.run(
        [
            sys.executable,
            str(script),
            "--events",
            str(events),
            "--out",
            str(out),
            "--max-events",
            "10",
            "--entity",
            "file:f",
            "--hops",
            "2",
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    body = out.read_text(encoding="utf-8")
    assert "Versioned Provenance Graph" in body
    assert "file:f#v1" in body
    assert "file:f#v2" in body
    assert "data_flow" in body
    assert "version_transition" in body
