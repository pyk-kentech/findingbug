import json
from pathlib import Path
import subprocess
import sys


def test_reduce_darpa_cdm_for_holmes_keeps_events_and_referenced_objects(tmp_path):
    src = tmp_path / "raw.jsonl"
    lines = [
        {
            "datum": {
                "com.bbn.tc.schema.avro.cdm18.Host": {
                    "uuid": "h1",
                }
            }
        },
        {
            "datum": {
                "com.bbn.tc.schema.avro.cdm18.Principal": {
                    "uuid": "p1",
                }
            }
        },
        {
            "datum": {
                "com.bbn.tc.schema.avro.cdm18.Subject": {
                    "uuid": "s1",
                }
            }
        },
        {
            "datum": {
                "com.bbn.tc.schema.avro.cdm18.Subject": {
                    "uuid": "s2",
                }
            }
        },
        {
            "datum": {
                "com.bbn.tc.schema.avro.cdm18.FileObject": {
                    "uuid": "f1",
                    "path": "/tmp/a",
                }
            }
        },
        {
            "datum": {
                "com.bbn.tc.schema.avro.cdm18.FileObject": {
                    "uuid": "f2",
                    "path": "/tmp/b",
                }
            }
        },
        {
            "datum": {
                "com.bbn.tc.schema.avro.cdm18.Event": {
                    "uuid": "e1",
                    "typeName": "EVENT_WRITE",
                    "subject": {"com.bbn.tc.schema.avro.cdm18.UUID": "s1"},
                    "predicateObject": {"com.bbn.tc.schema.avro.cdm18.UUID": "f1"},
                    "hostId": "h1",
                }
            }
        },
    ]
    src.write_text("\n".join(json.dumps(item) for item in lines) + "\n", encoding="utf-8")

    out = tmp_path / "reduced.jsonl"
    script = Path(__file__).resolve().parents[1] / "scripts" / "reduce_darpa_cdm_for_holmes.py"
    result = subprocess.run(
        [sys.executable, str(script), str(src), str(out)],
        check=True,
        capture_output=True,
        text=True,
    )

    payload = json.loads(result.stdout.strip())
    assert payload["total_records"] == 7
    assert payload["event_records"] == 1
    assert payload["kept_events"] == 1

    reduced_lines = out.read_text(encoding="utf-8").splitlines()
    assert len(reduced_lines) == 5
    text = "\n".join(reduced_lines)
    assert '"uuid": "s1"' in text
    assert '"uuid": "f1"' in text
    assert '"uuid": "s2"' not in text
    assert '"uuid": "f2"' not in text


def test_reduce_darpa_cdm_for_holmes_drops_irrelevant_events(tmp_path):
    src = tmp_path / "raw.jsonl"
    lines = [
        {
            "datum": {
                "com.bbn.tc.schema.avro.cdm18.Subject": {
                    "uuid": "s1",
                }
            }
        },
        {
            "datum": {
                "com.bbn.tc.schema.avro.cdm18.Event": {
                    "uuid": "e1",
                    "typeName": "EVENT_BOOT",
                    "subject": {"com.bbn.tc.schema.avro.cdm18.UUID": "s1"},
                }
            }
        },
    ]
    src.write_text("\n".join(json.dumps(item) for item in lines) + "\n", encoding="utf-8")

    out = tmp_path / "reduced.jsonl"
    script = Path(__file__).resolve().parents[1] / "scripts" / "reduce_darpa_cdm_for_holmes.py"
    result = subprocess.run(
        [sys.executable, str(script), str(src), str(out)],
        check=True,
        capture_output=True,
        text=True,
    )

    payload = json.loads(result.stdout.strip())
    assert payload["event_records"] == 0
    reduced_lines = out.read_text(encoding="utf-8").splitlines()
    assert reduced_lines == []
