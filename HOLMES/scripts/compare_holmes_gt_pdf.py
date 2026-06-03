#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import re
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any


TRACE_SECTION_IDS = ("3.2", "3.12", "3.15")


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _pdf_to_text(path: Path) -> str:
    proc = subprocess.run(
        ["pdftotext", str(path), "-"],
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout


def _extract_section(text: str, section_id: str) -> str:
    pattern = re.compile(
        rf"(?ms)^{re.escape(section_id)}\s+.*?(?=^\d+\.\d+\s+|\Z)"
    )
    match = pattern.search(text)
    return match.group(0).strip() if match else ""


def _extract_trace_sections(text: str) -> dict[str, str]:
    return {section_id: _extract_section(text, section_id) for section_id in TRACE_SECTION_IDS}


def _story_rows(run_dir: Path) -> list[dict[str, Any]]:
    summary = _load_json(run_dir / "summary.json")
    report = summary.get("magic_story_report")
    if isinstance(report, dict) and isinstance(report.get("alerts"), list):
        return [row for row in report.get("alerts", []) if isinstance(row, dict)]
    story_report_path = run_dir / "story_report.json"
    if story_report_path.exists():
        payload = _load_json(story_report_path)
        if isinstance(payload, dict):
            return [row for row in payload.get("alerts", []) if isinstance(row, dict)]
    return []


def _summarize_story_rows(rows: list[dict[str, Any]]) -> dict[str, Any]:
    classes = Counter()
    interpreted = Counter()
    for row in rows:
        classes[str(row.get("story_class") or "unknown")] += 1
        evidence = row.get("evidence", {})
        if not isinstance(evidence, dict):
            continue
        for stage in evidence.get("interpreted_stages", []):
            if isinstance(stage, str) and stage:
                interpreted[stage] += 1
    return {
        "story_class_counts": dict(sorted(classes.items())),
        "interpreted_stage_counts": dict(sorted(interpreted.items())),
    }


def _build_trace_assessment(rows: list[dict[str, Any]], trace_sections: dict[str, str]) -> dict[str, Any]:
    classes = Counter(str(row.get("story_class") or "unknown") for row in rows)
    callback_like = classes.get("callback_only", 0)
    recon_like = classes.get("recon_centered", 0) + classes.get("failed_persistence_or_follow_on", 0)
    exfil_like = classes.get("exfil_like_activity", 0)
    failed_like = classes.get("failed_follow_on_attempt", 0)

    findings: list[str] = []
    if callback_like or recon_like:
        findings.append(
            "TRACE 후반 activity를 성공 exfil보다 callback / recon / follow-on activity로 읽는 경향이 강하다."
        )
    if exfil_like == 0:
        findings.append(
            "현재 alert story에는 high-confidence exfil_like_activity가 없어, GT의 follow-on 시도 해석과는 더 가깝지만 성공적 exfil 확정과는 거리가 있다."
        )
    if failed_like:
        findings.append(
            "일부 late-stage alert는 failed_follow_on_attempt로 내려가, 실패하거나 미완인 후속 시도로 읽힌다."
        )

    agreements: list[str] = []
    if callback_like:
        agreements.append("GT 3.12/3.15의 callback 또는 후속 시도 성격과 현재 callback_only 해석이 부분적으로 정합적이다.")
    if recon_like:
        agreements.append("GT 3.15의 portscan/follow-on activity와 현재 recon_centered 또는 failed_persistence_or_follow_on 해석이 더 가깝다.")

    mismatches: list[str] = []
    if any("Exfiltration" in (row.get("evidence", {}) or {}).get("kill_chain_stages", []) for row in rows):
        mismatches.append("raw kill-chain에는 여전히 Exfiltration이 남아 있어, semantics를 보지 않으면 과대해석될 수 있다.")
    if callback_like and not failed_like:
        mismatches.append("실패한 시도와 callback-only activity가 아직 완전히 분리되진 않았다.")

    return {
        "trace_sections_present": {k: bool(v) for k, v in trace_sections.items()},
        "agreements": agreements,
        "mismatches": mismatches,
        "findings": findings,
    }


def build_gt_comparison(run_dir: Path, gt_pdf: Path) -> dict[str, Any]:
    text = _pdf_to_text(gt_pdf)
    trace_sections = _extract_trace_sections(text)
    rows = _story_rows(run_dir)
    story_summary = _summarize_story_rows(rows)
    return {
        "mode": "gt_pdf_story_comparison",
        "run_dir": str(run_dir),
        "gt_pdf": str(gt_pdf),
        "story_summary": story_summary,
        "trace_assessment": _build_trace_assessment(rows, trace_sections),
        "gt_trace_sections": trace_sections,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Compare HOLMES post-detection story semantics against the DARPA E3 GT PDF.")
    parser.add_argument("--run-dir", required=True, help="Run directory containing summary.json and/or story_report.json")
    parser.add_argument("--gt-pdf", required=True, help="Path to TC_Ground_Truth_Report_E3_Update.pdf")
    parser.add_argument("--out", default=None, help="Output JSON path. Defaults to <run-dir>/gt_comparison.json")
    args = parser.parse_args()

    run_dir = Path(args.run_dir)
    gt_pdf = Path(args.gt_pdf)
    out_path = Path(args.out) if args.out else (run_dir / "gt_comparison.json")
    report = build_gt_comparison(run_dir, gt_pdf)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(str(out_path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
