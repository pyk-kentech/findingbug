from __future__ import annotations

import argparse
import gzip
import io
import json
import tarfile
from pathlib import Path
from typing import TextIO


def _record_line(raw: str) -> str:
    stripped = raw.strip()
    if stripped.endswith(",") and stripped.lstrip().startswith("{"):
        stripped = stripped[:-1].rstrip()
    return stripped


def _write_jsonl_lines(
    stream: TextIO,
    output_path: Path,
    *,
    max_records: int | None,
    first_char: str = "",
    append: bool = False,
) -> int:
    written = 0
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("a" if append else "w", encoding="utf-8") as fout:
        if first_char:
            first_line = first_char + stream.readline()
            raw = _record_line(first_line)
            if raw:
                fout.write(raw + "\n")
                written += 1
                if max_records is not None and written >= max_records:
                    return written
        for line in stream:
            raw = _record_line(line)
            if not raw:
                continue
            fout.write(raw + "\n")
            written += 1
            if max_records is not None and written >= max_records:
                break
    return written


def _write_json_array(stream: TextIO, output_path: Path, *, max_records: int | None, append: bool = False) -> int:
    payload = json.load(stream)
    if not isinstance(payload, list):
        raise ValueError("Expected top-level JSON array when input starts with '['")
    written = 0
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("a" if append else "w", encoding="utf-8") as fout:
        for item in payload:
            fout.write(json.dumps(item, ensure_ascii=True) + "\n")
            written += 1
            if max_records is not None and written >= max_records:
                break
    return written


def _convert_stream_to_jsonl(
    *,
    stream: TextIO,
    output_path: Path,
    max_records: int | None,
    append: bool = False,
) -> int:
    first = stream.read(1)
    if not first:
        return 0
    if first.isspace():
        content = first + stream.read()
        stripped = content.lstrip()
        probe = stripped[:1]
        stream = io.StringIO(content)
        if probe == "[":
            return _write_json_array(stream, output_path, max_records=max_records, append=append)
        return _write_jsonl_lines(stream, output_path, max_records=max_records, append=append)
    if first == "[":
        return _write_json_array(io.StringIO(first + stream.read()), output_path, max_records=max_records, append=append)
    return _write_jsonl_lines(stream, output_path, max_records=max_records, first_char=first, append=append)


def convert_input_to_jsonl(
    *,
    input_path: str | Path,
    output_path: str | Path,
    max_records: int | None = None,
) -> dict:
    src = Path(input_path)
    dst = Path(output_path)
    suffixes = src.suffixes
    if suffixes[-2:] == [".tar", ".gz"]:
        with tarfile.open(src, "r:gz") as tf:
            member_names: list[str] = []
            written = 0
            for member in tf:
                if not member.isfile():
                    continue
                if max_records is not None and written >= max_records:
                    break
                extracted = tf.extractfile(member)
                if extracted is None:
                    continue
                member_names.append(member.name)
                remaining = None if max_records is None else max_records - written
                with io.TextIOWrapper(extracted, encoding="utf-8") as stream:
                    written += _convert_stream_to_jsonl(
                        stream=stream,
                        output_path=dst,
                        max_records=remaining,
                        append=written > 0,
                    )
            if not member_names:
                raise RuntimeError(f"No regular file members found in archive: {src}")
            member_name = member_names[0] if len(member_names) == 1 else member_names
    elif suffixes and suffixes[-1] == ".gz":
        member_name = src.name
        with gzip.open(src, "rt", encoding="utf-8") as stream:
            written = _convert_stream_to_jsonl(
                stream=stream,
                output_path=dst,
                max_records=max_records,
            )
    else:
        member_name = src.name
        with src.open("r", encoding="utf-8") as stream:
            written = _convert_stream_to_jsonl(
                stream=stream,
                output_path=dst,
                max_records=max_records,
            )
    return {
        "input_path": str(src),
        "member_name": member_name,
        "output_path": str(dst),
        "written": written,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Convert DARPA/THEIA JSON(.gz/.tar.gz) inputs into JSONL.")
    parser.add_argument("input_path", help="Input path: .json, .jsonl, .json.gz, or .json.tar.gz")
    parser.add_argument("output_path", help="Output .jsonl path")
    parser.add_argument("--max-records", type=int, default=None, help="Optional cap on written JSONL records")
    args = parser.parse_args()

    payload = convert_input_to_jsonl(
        input_path=args.input_path,
        output_path=args.output_path,
        max_records=args.max_records,
    )
    print(json.dumps(payload, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
