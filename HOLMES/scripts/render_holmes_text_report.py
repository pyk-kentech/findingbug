#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Render HOLMES JSON outputs into a human-readable text report.")
    parser.add_argument(
        "--run-dir",
        required=True,
        help="Run output directory containing summary.json and alerts.jsonl",
    )
    parser.add_argument(
        "--out",
        default=None,
        help="Optional output path for the rendered report. Defaults to <run-dir>/report.txt",
    )
    parser.add_argument(
        "--top-k",
        type=int,
        default=5,
        help="Number of top alerts to summarize in detail (default: 5)",
    )
    return parser


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        rows.append(json.loads(line))
    return rows


def _entity_bucket(entity: str) -> str:
    if entity.startswith("artifact:"):
        return "artifact"
    if entity.startswith("file:"):
        return "file"
    if entity.startswith("ip:"):
        return "ip"
    if entity.startswith("proc_guid:"):
        return "process"
    return "other"


def _select_entities(entities: list[str], bucket: str, limit: int) -> list[str]:
    return [entity for entity in entities if _entity_bucket(entity) == bucket][:limit]


def _entity_count(entities: list[str], bucket: str) -> int:
    return sum(1 for entity in entities if _entity_bucket(entity) == bucket)


def _format_limited_entities(entities: list[str], bucket: str, limit: int) -> str | None:
    selected = _select_entities(entities, bucket, limit)
    if not selected:
        return None
    total = _entity_count(entities, bucket)
    suffix = f" (+{total - len(selected)} more)" if total > len(selected) else ""
    return f"{', '.join(selected)}{suffix}"


def _stage_chain(stages: list[str]) -> str:
    if not stages:
        return "Unknown"
    return " -> ".join(stages)


def _interpretation(stages: list[str], core_entities: list[str]) -> str:
    stage_set = set(stages)
    has_file = any(entity.startswith("file:") for entity in core_entities)
    has_ip = any(entity.startswith("ip:") for entity in core_entities)
    if {"Initial Compromise", "Internal Recon", "Exfiltration"}.issubset(stage_set):
        if has_file and has_ip:
            return "Compromise followed by internal reconnaissance and outbound data theft."
        return "Compromise followed by reconnaissance and exfiltration."
    if "Exfiltration" in stage_set and has_ip:
        return "Outbound transfer or exfiltration-focused activity cluster."
    if "Internal Recon" in stage_set:
        return "Internal reconnaissance activity with linked process or file access."
    if "Initial Compromise" in stage_set:
        return "Early-stage compromise behavior."
    return "Suspicious multi-step behavior detected by correlated HOLMES matches."


def _overlap_ratio(left: dict[str, Any], right: dict[str, Any]) -> float:
    left_ids = set(str(x) for x in left.get("match_ids", []))
    right_ids = set(str(x) for x in right.get("match_ids", []))
    if not left_ids or not right_ids:
        return 0.0
    intersection = len(left_ids & right_ids)
    denom = min(len(left_ids), len(right_ids))
    if denom <= 0:
        return 0.0
    return float(intersection) / float(denom)


def _campaign_view(alerts: list[dict[str, Any]]) -> list[str]:
    if not alerts:
        return ["- No alerts crossed the configured threshold."]

    stage_counter: Counter[str] = Counter()
    file_counter: Counter[str] = Counter()
    ip_counter: Counter[str] = Counter()
    for alert in alerts:
        stage_counter.update(str(x) for x in alert.get("achieved_stages", []))
        for entity in alert.get("core_entities", []):
            if not isinstance(entity, str):
                continue
            if entity.startswith("file:"):
                file_counter[entity] += 1
            elif entity.startswith("ip:"):
                ip_counter[entity] += 1

    lines: list[str] = []
    if stage_counter:
        common_stages = ", ".join(stage for stage, _count in stage_counter.most_common(3))
        lines.append(f"- Dominant stages: {common_stages}")
    if file_counter:
        common_files = ", ".join(name for name, _count in file_counter.most_common(3))
        lines.append(f"- Repeated file artifacts: {common_files}")
    if ip_counter:
        common_ips = ", ".join(name for name, _count in ip_counter.most_common(5))
        lines.append(f"- Repeated external IPs: {common_ips}")

    if any({"Initial Compromise", "Internal Recon", "Exfiltration"}.issubset(set(alert.get("achieved_stages", []))) for alert in alerts):
        lines.append("- The strongest raw stage pattern includes compromise, reconnaissance, and exfiltration-labeled evidence.")
    elif any("Exfiltration" in set(alert.get("achieved_stages", [])) for alert in alerts):
        lines.append("- Some components are exfiltration-labeled, but the story layer should be used before treating them as completed exfiltration.")
    return lines


def _dedupe_alerts_by_scenario(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    best_by_scenario: dict[str, dict[str, Any]] = {}
    for alert in alerts:
        scenario_id = str(alert.get("scenario_id") or "")
        if not scenario_id:
            continue
        current = best_by_scenario.get(scenario_id)
        if current is None or float(alert.get("severity_score", 0.0)) > float(current.get("severity_score", 0.0)):
            best_by_scenario[scenario_id] = alert
    return sorted(best_by_scenario.values(), key=lambda row: float(row.get("severity_score", 0.0)), reverse=True)


def _is_campaign_alert(alert: dict[str, Any]) -> bool:
    return str(alert.get("scenario_id") or "").startswith("summary-campaign-")


def _representative_trace_sort_key(alert: dict[str, Any]) -> tuple[int, int, float]:
    stages = {str(x) for x in alert.get("achieved_stages", [])}
    entities = [str(x) for x in alert.get("core_entities", []) if isinstance(x, str)]
    evidence_tokens = sum(1 for entity in entities if entity.startswith("artifact:"))
    return (len(stages), evidence_tokens, float(alert.get("severity_score", 0.0)))


def _append_alert_detail(
    lines: list[str],
    alert: dict[str, Any],
    *,
    idx: int,
    story_by_scenario: dict[str, dict[str, Any]],
    unique_alerts: list[dict[str, Any]],
) -> None:
    stages = [str(x) for x in alert.get("achieved_stages", [])]
    core_entities = [str(x) for x in alert.get("core_entities", []) if isinstance(x, str)]
    lines.append(f"{idx}. {alert.get('scenario_id', 'unknown')}")
    lines.append(f"   Severity: {float(alert.get('severity_score', 0.0)):.1f}")
    artifacts = _format_limited_entities(core_entities, "artifact", 6)
    files = _format_limited_entities(core_entities, "file", 3)
    ips = _format_limited_entities(core_entities, "ip", 5)
    procs = _format_limited_entities(core_entities, "process", 5)
    if artifacts:
        lines.append(f"   Evidence artifacts: {artifacts}")
    if files:
        lines.append(f"   Files: {files}")
    if ips:
        lines.append(f"   External IPs: {ips}")
    if procs:
        lines.append(f"   Process IDs: {procs}")
    lines.append(f"   Match count: {len(alert.get('match_ids', [])):,}")
    story = story_by_scenario.get(str(alert.get("scenario_id") or ""))
    if isinstance(story, dict) and story.get("narrative"):
        lines.append(f"   Interpretation: {story['narrative']}")
        if story.get("story_class"):
            lines.append(f"   Story class: {story['story_class']}")
        if story.get("confidence"):
            lines.append(f"   Confidence: {story['confidence']}")
        evidence = story.get("evidence", {})
        if isinstance(evidence, dict) and evidence.get("interpreted_stages"):
            lines.append(f"   Interpreted stages: {_stage_chain([str(x) for x in evidence['interpreted_stages']])}")
        elif isinstance(evidence, dict):
            lines.append("   Interpreted stages: None")
        substories = story.get("substories", [])
        if isinstance(substories, list):
            for substory in substories[:3]:
                if not isinstance(substory, dict):
                    continue
                label = str(substory.get("label") or substory.get("substory_id") or "substory")
                sclass = str(substory.get("story_class") or "unknown")
                mcount = int(substory.get("match_count") or 0)
                lines.append(f"   Substory: {label} [{sclass}] matches={mcount}")
        lines.append(f"   Debug raw stages: {_stage_chain(stages)}")
    else:
        lines.append(f"   Interpretation: {_interpretation(stages, core_entities)}")
        lines.append(f"   Debug raw stages: {_stage_chain(stages)}")
    if alert.get("graph_artifact_path"):
        lines.append(f"   Graph artifact: {alert['graph_artifact_path']}")

    overlapping: list[str] = []
    for other in unique_alerts:
        if other is alert:
            continue
        ratio = _overlap_ratio(alert, other)
        if ratio >= 0.5:
            overlapping.append(f"{other.get('scenario_id')} ({ratio:.0%} overlap)")
        if len(overlapping) >= 2:
            break
    if overlapping:
        lines.append(f"   Related alerts: {', '.join(overlapping)}")
    lines.append("")


def _append_representative_evidence_summary(lines: list[str], alert: dict[str, Any]) -> None:
    stages = [str(x) for x in alert.get("achieved_stages", [])]
    core_entities = [str(x) for x in alert.get("core_entities", []) if isinstance(x, str)]
    lines.append("   Representative evidence summary:")
    lines.append(f"   - Stage coverage: {_stage_chain(stages)}")
    artifacts = _format_limited_entities(core_entities, "artifact", 8)
    ips = _format_limited_entities(core_entities, "ip", 5)
    procs = _format_limited_entities(core_entities, "process", 5)
    if artifacts:
        lines.append(f"   - Observable artifacts: {artifacts}")
    if ips:
        lines.append(f"   - External IP sample: {ips}")
    if procs:
        lines.append(f"   - Process sample: {procs}")
    lines.append("   - Full entity list retained in alerts.jsonl.")


def _ground_truth_view(run_dir: Path) -> list[str]:
    path = run_dir / "gt_json_comparison.json"
    if not path.exists():
        return []
    try:
        payload = _load_json(path)
    except (OSError, json.JSONDecodeError):
        return []
    if not isinstance(payload, dict):
        return []
    scenarios = payload.get("scenarios")
    if not isinstance(scenarios, list) or not scenarios:
        return []
    lines = ["", "Ground Truth View"]
    for scenario in scenarios[:3]:
        if not isinstance(scenario, dict):
            continue
        scenario_id = str(scenario.get("scenario_id") or "unknown")
        overall = str(scenario.get("overall_status") or scenario.get("status") or "unknown")
        stage_status = str(scenario.get("stage_status") or "unknown")
        entity_status = str(scenario.get("entity_status") or "unknown")
        lines.append(
            f"- {scenario_id}: overall={overall}, stages={stage_status}, entities={entity_status}"
        )
        unreachable = [str(x) for x in scenario.get("unreachable_entity_tokens", []) if isinstance(x, str)]
        if unreachable:
            lines.append(f"  Missing entity tokens: {', '.join(unreachable[:8])}")
        unobservable = [str(x) for x in scenario.get("unobservable_entity_tokens", []) if isinstance(x, str)]
        if unobservable:
            suffix = f" (+{len(unobservable) - 8} more)" if len(unobservable) > 8 else ""
            lines.append(f"  Unobservable in raw audit log: {', '.join(unobservable[:8])}{suffix}")
    return lines


def render_report(run_dir: Path, *, top_k: int) -> str:
    summary = _load_json(run_dir / "summary.json")
    alerts = _load_jsonl(run_dir / "alerts.jsonl")
    alerts_sorted = sorted(alerts, key=lambda row: float(row.get("severity_score", 0.0)), reverse=True)
    unique_alerts = _dedupe_alerts_by_scenario(alerts_sorted)
    story_report_path = run_dir / "story_report.json"
    if story_report_path.exists():
        story_report = _load_json(story_report_path)
    else:
        story_report = summary.get("magic_story_report", {}) or {}
    story_by_scenario = {
        str(row.get("scenario_id") or ""): row
        for row in story_report.get("alerts", [])
        if isinstance(row, dict) and str(row.get("scenario_id") or "")
    }

    lines: list[str] = []
    lines.append("HOLMES Detection Report")
    lines.append("")
    lines.append("Overview")
    lines.append(f"- Events processed: {int(summary.get('events', 0)):,}")
    lines.append(f"- Rules loaded: {int(summary.get('rules', 0)):,}")
    lines.append(f"- Matches: {int(summary.get('matches', 0)):,}")
    lines.append(f"- HSG nodes / edges: {int(summary.get('hsg_nodes', 0)):,} / {int(summary.get('hsg_edges', 0)):,}")
    alert_summary = summary.get("alerts", {}) or {}
    lines.append(f"- Alerts above threshold: {int(alert_summary.get('count', len(alerts))):,}")
    lines.append(f"- Unique scenarios: {len(unique_alerts):,}")
    lines.append(f"- Alert threshold: {float(alert_summary.get('threshold', 0.0)):.1f}")
    lines.append("")
    lines.append("Campaign View")
    lines.extend(_campaign_view(unique_alerts))
    lines.extend(_ground_truth_view(run_dir))
    lines.append("")
    campaign_alerts = [alert for alert in unique_alerts if _is_campaign_alert(alert)]
    trace_alerts = [alert for alert in unique_alerts if not _is_campaign_alert(alert)]

    if campaign_alerts:
        lines.append("Campaign Coverage Finding")
        for idx, alert in enumerate(campaign_alerts[: max(1, top_k)], start=1):
            _append_alert_detail(
                lines,
                alert,
                idx=idx,
                story_by_scenario=story_by_scenario,
                unique_alerts=unique_alerts,
            )
            _append_representative_evidence_summary(lines, alert)
            lines.append("")

    lines.append("Representative Findings")
    representative_alerts = sorted(trace_alerts, key=_representative_trace_sort_key, reverse=True)
    if not representative_alerts:
        lines.append("- No non-aggregate findings crossed the configured threshold.")
        lines.append("")
    for idx, alert in enumerate(representative_alerts[: max(1, top_k)], start=1):
        _append_alert_detail(
            lines,
            alert,
            idx=idx,
            story_by_scenario=story_by_scenario,
            unique_alerts=unique_alerts,
        )

    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    args = _build_parser().parse_args()
    run_dir = Path(args.run_dir)
    out_path = Path(args.out) if args.out else (run_dir / "report.txt")
    report = render_report(run_dir, top_k=max(1, int(args.top_k)))
    out_path.write_text(report, encoding="utf-8")
    print(str(out_path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
