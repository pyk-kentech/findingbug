import json
from pathlib import Path
import subprocess
import sys
import tarfile


def test_convert_darpa_archive_to_jsonl_from_tar_member_jsonl(tmp_path):
    member = tmp_path / "events.json"
    member.write_text('{"event_id":"e1"}\n{"event_id":"e2"}\n', encoding="utf-8")
    archive = tmp_path / "events.json.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        tf.add(member, arcname="events.json")

    out = tmp_path / "events.jsonl"
    script = Path(__file__).resolve().parents[1] / "scripts" / "convert_darpa_archive_to_jsonl.py"
    result = subprocess.run(
        [sys.executable, str(script), str(archive), str(out)],
        check=True,
        capture_output=True,
        text=True,
    )

    payload = json.loads(result.stdout.strip())
    assert payload["member_name"] == "events.json"
    assert payload["written"] == 2
    assert out.read_text(encoding="utf-8").splitlines() == ['{"event_id":"e1"}', '{"event_id":"e2"}']


def test_convert_darpa_archive_to_jsonl_from_tar_member_array(tmp_path):
    member = tmp_path / "events.json"
    member.write_text('[{"event_id":"e1"},{"event_id":"e2"}]', encoding="utf-8")
    archive = tmp_path / "events.json.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        tf.add(member, arcname="events.json")

    out = tmp_path / "events.jsonl"
    script = Path(__file__).resolve().parents[1] / "scripts" / "convert_darpa_archive_to_jsonl.py"
    subprocess.run(
        [sys.executable, str(script), str(archive), str(out), "--max-records", "1"],
        check=True,
        capture_output=True,
        text=True,
    )

    assert out.read_text(encoding="utf-8").splitlines() == ['{"event_id": "e1"}']


def test_convert_darpa_archive_to_jsonl_strips_json_sequence_commas(tmp_path):
    member = tmp_path / "events.json"
    member.write_text('{"event_id":"e1"},\n{"event_id":"e2"},\n', encoding="utf-8")
    archive = tmp_path / "events.json.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        tf.add(member, arcname="events.json")

    out = tmp_path / "events.jsonl"
    script = Path(__file__).resolve().parents[1] / "scripts" / "convert_darpa_archive_to_jsonl.py"
    subprocess.run(
        [sys.executable, str(script), str(archive), str(out)],
        check=True,
        capture_output=True,
        text=True,
    )

    assert [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()] == [
        {"event_id": "e1"},
        {"event_id": "e2"},
    ]


def test_convert_darpa_archive_to_jsonl_reads_all_regular_tar_members(tmp_path):
    first = tmp_path / "events.json"
    second = tmp_path / "events.json.1"
    first.write_text('{"event_id":"e1"}\n{"event_id":"e2"}\n', encoding="utf-8")
    second.write_text('{"event_id":"e3"}\n', encoding="utf-8")
    archive = tmp_path / "events.json.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        tf.add(first, arcname="events.json")
        tf.add(second, arcname="events.json.1")

    out = tmp_path / "events.jsonl"
    script = Path(__file__).resolve().parents[1] / "scripts" / "convert_darpa_archive_to_jsonl.py"
    result = subprocess.run(
        [sys.executable, str(script), str(archive), str(out)],
        check=True,
        capture_output=True,
        text=True,
    )

    payload = json.loads(result.stdout.strip())
    assert payload["member_name"] == ["events.json", "events.json.1"]
    assert payload["written"] == 3
    assert [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()] == [
        {"event_id": "e1"},
        {"event_id": "e2"},
        {"event_id": "e3"},
    ]


def test_convert_darpa_archive_to_jsonl_caps_across_tar_members(tmp_path):
    first = tmp_path / "events.json"
    second = tmp_path / "events.json.1"
    first.write_text('{"event_id":"e1"}\n{"event_id":"e2"}\n', encoding="utf-8")
    second.write_text('{"event_id":"e3"}\n', encoding="utf-8")
    archive = tmp_path / "events.json.tar.gz"
    with tarfile.open(archive, "w:gz") as tf:
        tf.add(first, arcname="events.json")
        tf.add(second, arcname="events.json.1")

    out = tmp_path / "events.jsonl"
    script = Path(__file__).resolve().parents[1] / "scripts" / "convert_darpa_archive_to_jsonl.py"
    subprocess.run(
        [sys.executable, str(script), str(archive), str(out), "--max-records", "2"],
        check=True,
        capture_output=True,
        text=True,
    )

    assert [json.loads(line) for line in out.read_text(encoding="utf-8").splitlines()] == [
        {"event_id": "e1"},
        {"event_id": "e2"},
    ]
