#!/usr/bin/env python3
from __future__ import annotations

import argparse
import html
import json
import math
from collections import Counter
from pathlib import Path
from typing import Any


STAGE_ORDER = [
    "Initial Compromise",
    "Establish Foothold",
    "Internal Recon",
    "Privilege Escalation",
    "Move Laterally",
    "Exfiltration",
    "Cleanup",
]


COLORS = {
    "scenario": "#355c7d",
    "alert": "#c06c45",
    "stage": "#2f855a",
    "artifact": "#6c5ce7",
    "file": "#2b6cb0",
    "ip": "#b7791f",
    "process": "#718096",
    "match": "#4a5568",
    "gt": "#9f1239",
}


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def _short(value: str, limit: int = 34) -> str:
    value = str(value)
    if len(value) <= limit:
        return value
    return value[: limit - 3] + "..."


def _entity_kind(entity: str) -> str:
    if entity.startswith("artifact:"):
        return "artifact"
    if entity.startswith("file:"):
        return "file"
    if entity.startswith("ip:"):
        return "ip"
    if entity.startswith("proc") or entity.startswith("entity:"):
        return "process"
    return "artifact"


def _node(node_id: str, label: str, kind: str, details: str = "", weight: float = 1.0) -> dict[str, Any]:
    return {
        "id": node_id,
        "label": _short(label),
        "kind": kind,
        "details": details or label,
        "weight": weight,
    }


def _edge(src: str, dst: str, label: str = "", kind: str = "link") -> dict[str, str]:
    return {"src": src, "dst": dst, "label": label, "kind": kind}


def _pick_entities(alert: dict[str, Any], limit: int) -> list[str]:
    entities: list[str] = []
    for key in ("core_entities", "root_entities", "tainted_entities"):
        raw = alert.get(key)
        if isinstance(raw, list):
            entities.extend(str(item) for item in raw if isinstance(item, str))

    priority = {"artifact": 0, "file": 1, "ip": 2, "process": 3}
    deduped = sorted(set(entities), key=lambda item: (priority.get(_entity_kind(item), 9), len(item), item))
    return deduped[:limit]


def build_summary_graph(run_dir: Path, max_entities_per_alert: int) -> tuple[list[dict[str, Any]], list[dict[str, str]], str]:
    alerts = _load_jsonl(run_dir / "alerts.jsonl") + _load_jsonl(run_dir / "aux_alerts.jsonl")
    comparison_path = run_dir / "gt_json_comparison.json"
    comparison = _load_json(comparison_path) if comparison_path.exists() else {}
    summary = _load_json(run_dir / "summary.json") if (run_dir / "summary.json").exists() else {}

    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, str]] = []

    title = f"HOLMES HSG summary view: {run_dir}"
    dataset = comparison.get("dataset_filter")
    if dataset:
        title = f"{dataset} HSG summary view"

    scenario_counter: Counter[str] = Counter()
    for alert in alerts:
        scenario_counter[str(alert.get("scenario_id") or "unknown")] += 1

    for scenario_id, count in scenario_counter.items():
        sid = f"scenario:{scenario_id}"
        nodes[sid] = _node(sid, scenario_id, "scenario", f"{scenario_id}\nalerts={count}", weight=2.2)

    for alert in sorted(alerts, key=lambda row: float(row.get("severity_score") or 0.0), reverse=True):
        alert_id = str(alert.get("alert_id") or alert.get("id") or f"alert-{len(nodes)}")
        scenario_id = str(alert.get("scenario_id") or "unknown")
        severity = float(alert.get("severity_score") or 0.0)
        aid = f"alert:{alert_id}"
        nodes[aid] = _node(
            aid,
            f"{alert_id} ({severity:.1f})",
            "alert",
            f"alert_id={alert_id}\nscenario={scenario_id}\nseverity={severity:.2f}\nthreshold={alert.get('threshold')}",
            weight=1.8 + min(severity, 10.0) / 10.0,
        )
        edges.append(_edge(f"scenario:{scenario_id}", aid, "contains", "scenario_alert"))

        stages = alert.get("achieved_stages") or alert.get("kill_chain_stages") or []
        if isinstance(stages, list):
            for stage in sorted({str(item) for item in stages}, key=lambda item: STAGE_ORDER.index(item) if item in STAGE_ORDER else 99):
                stage_id = f"stage:{stage}"
                nodes.setdefault(stage_id, _node(stage_id, stage, "stage", stage, weight=1.4))
                edges.append(_edge(aid, stage_id, "stage", "alert_stage"))

        for entity in _pick_entities(alert, max_entities_per_alert):
            kind = _entity_kind(entity)
            eid = f"entity:{entity}"
            nodes.setdefault(eid, _node(eid, entity, kind, entity, weight=1.0))
            edges.append(_edge(aid, eid, "evidence", "alert_entity"))

        related = alert.get("related_alerts")
        if isinstance(related, list):
            for item in related:
                if isinstance(item, dict) and item.get("alert_id"):
                    other_id = f"alert:{item['alert_id']}"
                    if other_id != aid:
                        edges.append(_edge(aid, other_id, f"overlap {item.get('overlap_pct', '')}", "related"))

    if isinstance(comparison.get("scenarios"), list):
        for scenario in comparison["scenarios"]:
            if not isinstance(scenario, dict):
                continue
            gt_id = str(scenario.get("scenario_id") or "gt")
            gid = f"gt:{gt_id}"
            status = str(scenario.get("overall_status") or scenario.get("status") or "unknown")
            nodes[gid] = _node(gid, f"GT {gt_id}", "gt", f"{gt_id}\nstatus={status}", weight=2.0)
            best = scenario.get("best_alert") if isinstance(scenario.get("best_alert"), dict) else {}
            if best.get("alert_id"):
                edges.append(_edge(gid, f"alert:{best['alert_id']}", status, "gt_best_alert"))

    counts = {
        "events": summary.get("events"),
        "matches": summary.get("matches"),
        "alerts": len(alerts),
        "hsg_nodes": summary.get("hsg_nodes"),
        "hsg_edges": summary.get("hsg_edges"),
    }
    subtitle = " · ".join(f"{k}={v:,}" for k, v in counts.items() if isinstance(v, int))
    return list(nodes.values()), edges, subtitle


def build_raw_hsg_graph(hsg_path: Path, max_nodes: int, max_edges: int) -> tuple[list[dict[str, Any]], list[dict[str, str]], str]:
    hsg = _load_json(hsg_path)
    raw_nodes = hsg.get("nodes", []) if isinstance(hsg, dict) else []
    raw_edges = hsg.get("edges", []) if isinstance(hsg, dict) else []

    kept_ids: set[str] = set()
    nodes: list[dict[str, Any]] = []
    for raw in raw_nodes[:max_nodes]:
        if not isinstance(raw, dict):
            continue
        match_id = str(raw.get("match_id") or raw.get("id") or f"m{len(nodes)}")
        rule_id = str(raw.get("rule_id") or "match")
        entities = raw.get("entities") if isinstance(raw.get("entities"), list) else []
        detail = f"match_id={match_id}\nrule_id={rule_id}\nentities={len(entities)}"
        nodes.append(_node(match_id, f"{match_id} {rule_id}", "match", detail, weight=1.0))
        kept_ids.add(match_id)

    edges: list[dict[str, str]] = []
    for raw in raw_edges:
        if len(edges) >= max_edges:
            break
        if not isinstance(raw, dict):
            continue
        src = str(raw.get("src") or raw.get("source") or "")
        dst = str(raw.get("dst") or raw.get("target") or "")
        if src in kept_ids and dst in kept_ids:
            edges.append(_edge(src, dst, str(raw.get("relation") or ""), "hsg_edge"))

    subtitle = f"raw hsg nodes={len(raw_nodes):,}, edges={len(raw_edges):,}; rendered nodes={len(nodes):,}, edges={len(edges):,}"
    return nodes, edges, subtitle


def _layout(nodes: list[dict[str, Any]], edges: list[dict[str, str]]) -> tuple[int, int]:
    kind_order = ["gt", "scenario", "alert", "stage", "artifact", "file", "ip", "process", "match"]
    groups: dict[str, list[dict[str, Any]]] = {kind: [] for kind in kind_order}
    for node in nodes:
        groups.setdefault(str(node.get("kind")), []).append(node)

    width = 1400
    max_group = max((len(group) for group in groups.values()), default=1)
    height = max(720, min(3200, 120 + max_group * 54))

    for col, kind in enumerate(kind_order):
        group = groups.get(kind, [])
        if not group:
            continue
        x = 90 + col * ((width - 180) / max(1, len(kind_order) - 1))
        step = min(58, max(24, (height - 150) / max(1, len(group))))
        y0 = 86
        for idx, node in enumerate(sorted(group, key=lambda item: str(item.get("label")))):
            node["x"] = round(x, 2)
            node["y"] = round(y0 + idx * step, 2)
    return width, height


def _render_html(nodes: list[dict[str, Any]], edges: list[dict[str, str]], title: str, subtitle: str) -> str:
    width, height = _layout(nodes, edges)
    node_by_id = {str(node["id"]): node for node in nodes}

    link_svg: list[str] = []
    for edge in edges:
        src = node_by_id.get(edge["src"])
        dst = node_by_id.get(edge["dst"])
        if not src or not dst:
            continue
        link_svg.append(
            f'<line class="edge {html.escape(edge["kind"])}" x1="{src["x"]}" y1="{src["y"]}" '
            f'x2="{dst["x"]}" y2="{dst["y"]}"><title>{html.escape(edge.get("label", ""))}</title></line>'
        )

    node_svg: list[str] = []
    for node in nodes:
        kind = str(node.get("kind"))
        color = COLORS.get(kind, "#4a5568")
        radius = 7 + min(10, math.sqrt(float(node.get("weight") or 1.0)) * 3)
        node_svg.append(
            f'<g class="node {html.escape(kind)}" transform="translate({node["x"]},{node["y"]})">'
            f'<circle r="{radius:.1f}" fill="{color}"><title>{html.escape(str(node.get("details", "")))}</title></circle>'
            f'<text x="{radius + 5:.1f}" y="4">{html.escape(str(node.get("label", "")))}</text>'
            f'</g>'
        )

    legend = " ".join(
        f'<span><i style="background:{color}"></i>{html.escape(kind)}</span>'
        for kind, color in COLORS.items()
        if any(node.get("kind") == kind for node in nodes)
    )
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{html.escape(title)}</title>
<style>
body {{ margin: 0; font-family: Inter, Arial, sans-serif; color: #1a202c; background: #f7fafc; }}
header {{ padding: 16px 20px 12px; background: #ffffff; border-bottom: 1px solid #d8dee9; position: sticky; top: 0; z-index: 2; }}
h1 {{ margin: 0 0 6px; font-size: 19px; font-weight: 700; }}
.meta {{ color: #4a5568; font-size: 13px; }}
.legend {{ margin-top: 10px; display: flex; flex-wrap: wrap; gap: 12px; font-size: 12px; color: #2d3748; }}
.legend i {{ display: inline-block; width: 10px; height: 10px; border-radius: 10px; margin-right: 5px; vertical-align: -1px; }}
.wrap {{ overflow: auto; height: calc(100vh - 96px); }}
svg {{ background: #fbfdff; }}
.edge {{ stroke: #a0aec0; stroke-width: 1.1; opacity: 0.42; }}
.edge.gt_best_alert {{ stroke: #9f1239; stroke-width: 2.5; opacity: 0.9; }}
.edge.scenario_alert {{ stroke: #355c7d; stroke-width: 1.8; opacity: 0.72; }}
.edge.related {{ stroke-dasharray: 5 4; stroke: #dd6b20; opacity: 0.75; }}
.node circle {{ stroke: #ffffff; stroke-width: 1.5; }}
.node text {{ font-size: 11px; fill: #1a202c; paint-order: stroke; stroke: #fbfdff; stroke-width: 3px; stroke-linejoin: round; }}
</style>
</head>
<body>
<header>
  <h1>{html.escape(title)}</h1>
  <div class="meta">{html.escape(subtitle)} · rendered nodes={len(nodes):,}, edges={len(edges):,}</div>
  <div class="legend">{legend}</div>
</header>
<div class="wrap">
<svg width="{width}" height="{height}" viewBox="0 0 {width} {height}">
{"".join(link_svg)}
{"".join(node_svg)}
</svg>
</div>
</body>
</html>
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Render a standalone HTML visualization for HOLMES HSG/run artifacts.")
    parser.add_argument("--run-dir", default=None, help="Run directory containing alerts.jsonl/summary.json/gt_json_comparison.json")
    parser.add_argument("--hsg", default=None, help="Raw hsg.json path. If omitted, <run-dir>/hsg.json is used when present.")
    parser.add_argument("--out", default=None, help="Output HTML path. Defaults to <run-dir>/hsg_visualization.html")
    parser.add_argument("--max-nodes", type=int, default=600, help="Max raw HSG nodes to render.")
    parser.add_argument("--max-edges", type=int, default=2000, help="Max raw HSG edges to render.")
    parser.add_argument("--max-entities-per-alert", type=int, default=45, help="Max evidence entities per alert in summary view.")
    parser.add_argument("--summary-view", action="store_true", help="Force alert/scenario/evidence summary view.")
    args = parser.parse_args()

    if not args.run_dir and not args.hsg:
        parser.error("one of --run-dir or --hsg is required")

    run_dir = Path(args.run_dir) if args.run_dir else None
    hsg_path = Path(args.hsg) if args.hsg else (run_dir / "hsg.json" if run_dir else None)
    out_path = Path(args.out) if args.out else ((run_dir / "hsg_visualization.html") if run_dir else hsg_path.with_suffix(".html"))

    if args.summary_view or not hsg_path or not hsg_path.exists():
        if not run_dir:
            parser.error("--summary-view requires --run-dir")
        nodes, edges, subtitle = build_summary_graph(run_dir, args.max_entities_per_alert)
        title = f"HOLMES HSG summary: {run_dir.name}"
    else:
        nodes, edges, subtitle = build_raw_hsg_graph(hsg_path, args.max_nodes, args.max_edges)
        title = f"HOLMES raw HSG: {hsg_path}"

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(_render_html(nodes, edges, title, subtitle), encoding="utf-8")
    print(str(out_path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
