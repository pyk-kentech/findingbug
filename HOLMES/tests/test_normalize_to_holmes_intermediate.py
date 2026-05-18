from __future__ import annotations

import importlib.util
import json
from pathlib import Path


def _load_script_module(path: Path, module_name: str):
    spec = importlib.util.spec_from_file_location(module_name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_short_darpa_event_namespace_is_emitted(tmp_path):
    script = Path(__file__).resolve().parents[1] / "scripts" / "normalize_to_holmes_intermediate.py"
    module = _load_script_module(script, "normalize_to_holmes_intermediate_short_event_test")
    src = tmp_path / "raw.jsonl"
    dst = tmp_path / "canonical.jsonl"
    src.write_text(
        json.dumps(
            {
                "datum": {
                    "Event": {
                        "uuid": "event-1",
                        "type": "EVENT_READ",
                        "subject": {"UUID": "subject-1"},
                        "predicateObject": {"UUID": "object-1"},
                        "timestampNanos": 1,
                    }
                },
                "CDMVersion": "18",
                "source": "SOURCE_WINDOWS_FIVEDIRECTIONS",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    payload = module.normalize_to_holmes_intermediate(input_path=src, output_path=dst)

    assert payload["written"] == 1
    assert payload["skipped_non_event"] == 0
    row = json.loads(dst.read_text(encoding="utf-8"))
    assert row["event_type"] == "event_read"
    assert row["event_id"] == "event-1"
