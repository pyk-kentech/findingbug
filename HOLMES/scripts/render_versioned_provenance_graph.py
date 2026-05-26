#!/usr/bin/env python3
from __future__ import annotations

import argparse
import html
import json
import os
import sys
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from engine.core.graph import EdgeType, ProvenanceGraph
from engine.io.events import EventSchemaError, normalize_event


COLORS = {
    "proc": "#2b6cb0",
    "file": "#2f855a",
    "ip": "#b7791f",
    "artifact": "#6c5ce7",
    "mem": "#9f1239",
    "entity": "#4a5568",
}


def _entity_kind(entity_id: str) -> str:
    lowered = entity_id.lower()
    if lowered.startswith("proc"):
        return "proc"
    if lowered.startswith("file:"):
        return "file"
    if lowered.startswith("ip:") or lowered.startswith("sock:"):
        return "ip"
    if lowered.startswith("artifact:"):
        return "artifact"
    if lowered.startswith("mem:"):
        return "mem"
    return "entity"


def _short(value: str, limit: int = 42) -> str:
    value = str(value)
    if len(value) <= limit:
        return value
    return value[: limit - 3] + "..."


def _load_events(path: Path, max_events: int) -> list[Any]:
    events = []
    with path.open("rt", encoding="utf-8") as f:
        for index, line in enumerate(f, start=1):
            if max_events and len(events) >= max_events:
                break
            line = line.strip()
            if not line:
                continue
            try:
                events.append(normalize_event(json.loads(line), index))
            except (json.JSONDecodeError, EventSchemaError):
                continue
    return events


def _edge_pairs(graph: ProvenanceGraph) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for src, dsts in graph.adj_version_transition.items():
        for dst in dsts:
            out.append({"src": src, "dst": dst, "kind": EdgeType.VERSION_TRANSITION.value, "label": "version"})
    for src, dsts in graph.adj_data_flow.items():
        for dst in dsts:
            out.append({"src": src, "dst": dst, "kind": EdgeType.DATA_FLOW.value, "label": "flow"})
    return out


def _select_nodes(
    graph: ProvenanceGraph,
    edges: list[dict[str, str]],
    entity_filters: list[str],
    hops: int,
    max_nodes: int,
) -> set[str]:
    all_nodes = set(graph.version_nodes)
    if not entity_filters:
        return set(sorted(all_nodes, key=lambda node_id: graph.version_nodes[node_id].created_at)[:max_nodes])

    needles = [item.lower() for item in entity_filters]
    selected = {
        node_id
        for node_id, meta in graph.version_nodes.items()
        if any(needle in meta.entity_id.lower() or needle in node_id.lower() for needle in needles)
    }
    if not selected:
        return set()

    undirected: dict[str, set[str]] = defaultdict(set)
    for edge in edges:
        undirected[edge["src"]].add(edge["dst"])
        undirected[edge["dst"]].add(edge["src"])

    queue: deque[tuple[str, int]] = deque((node, 0) for node in selected)
    while queue and len(selected) < max_nodes:
        node, depth = queue.popleft()
        if depth >= hops:
            continue
        for nxt in sorted(undirected.get(node, ())):
            if nxt in selected:
                continue
            selected.add(nxt)
            queue.append((nxt, depth + 1))
            if len(selected) >= max_nodes:
                break
    return selected


def build_versioned_graph_payload(
    events_path: Path,
    *,
    max_events: int,
    max_nodes: int,
    max_edges: int,
    entity_filters: list[str],
    hops: int,
) -> tuple[list[dict[str, Any]], list[dict[str, str]], str]:
    os.environ.setdefault("HOLMES_STORE_RUNTIME_EDGES", "1")
    graph = ProvenanceGraph(ancestor_index_mode="lazy")
    events = _load_events(events_path, max_events)
    graph.add_events(events)

    all_edges = _edge_pairs(graph)
    selected = _select_nodes(graph, all_edges, entity_filters, hops, max_nodes)
    selected_edges = [edge for edge in all_edges if edge["src"] in selected and edge["dst"] in selected][:max_edges]

    nodes: list[dict[str, Any]] = []
    for node_id in sorted(selected, key=lambda item: graph.version_nodes[item].created_at):
        meta = graph.version_nodes[node_id]
        nodes.append(
            {
                "id": node_id,
                "entity_id": meta.entity_id,
                "version": meta.version,
                "created_at": meta.created_at,
                "kind": _entity_kind(meta.entity_id),
                "label": f"{_short(meta.entity_id)}#v{meta.version}",
            }
        )

    subtitle = (
        f"events_replayed={len(events):,} · graph_version_nodes={len(graph.version_nodes):,} "
        f"· graph_edges={len(all_edges):,} · rendered_nodes={len(nodes):,} · rendered_edges={len(selected_edges):,}"
    )
    return nodes, selected_edges, subtitle


def _layout(nodes: list[dict[str, Any]]) -> tuple[int, int]:
    by_entity: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for node in nodes:
        by_entity[str(node["entity_id"])].append(node)

    entities = sorted(by_entity, key=lambda entity: (len(by_entity[entity]), entity), reverse=True)
    width = max(1000, min(5000, 180 + len(entities) * 180))
    max_versions = max((len(items) for items in by_entity.values()), default=1)
    height = max(720, min(5000, 120 + max_versions * 70))

    for col, entity in enumerate(entities):
        x = 90 + col * 180
        for row, node in enumerate(sorted(by_entity[entity], key=lambda item: int(item["version"]))):
            node["x"] = x
            node["y"] = 86 + row * 66
    return width, height


def render_html(nodes: list[dict[str, Any]], edges: list[dict[str, str]], title: str, subtitle: str) -> str:
    width, height = _layout(nodes)
    node_by_id = {str(node["id"]): node for node in nodes}

    link_svg: list[str] = []
    for edge in edges:
        src = node_by_id.get(edge["src"])
        dst = node_by_id.get(edge["dst"])
        if not src or not dst:
            continue
        kind = html.escape(edge["kind"])
        link_svg.append(
            f'<line class="edge {kind}" x1="{src["x"]}" y1="{src["y"]}" '
            f'x2="{dst["x"]}" y2="{dst["y"]}"><title>{html.escape(edge["label"])}</title></line>'
        )

    node_svg: list[str] = []
    for node in nodes:
        kind = str(node["kind"])
        color = COLORS.get(kind, COLORS["entity"])
        detail = f'{node["id"]}\nentity={node["entity_id"]}\nversion={node["version"]}\ncreated_at={node["created_at"]}'
        node_svg.append(
            f'<g class="node {html.escape(kind)}" transform="translate({node["x"]},{node["y"]})">'
            f'<circle r="11" fill="{color}"><title>{html.escape(detail)}</title></circle>'
            f'<text x="16" y="4">{html.escape(str(node["label"]))}</text>'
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
.edge {{ stroke: #a0aec0; stroke-width: 1.2; opacity: 0.50; }}
.edge.data_flow {{ stroke: #c06c45; stroke-width: 2.0; opacity: 0.80; }}
.edge.version_transition {{ stroke: #4a5568; stroke-dasharray: 6 5; opacity: 0.70; }}
.node circle {{ stroke: #ffffff; stroke-width: 1.5; }}
.node text {{ font-size: 11px; fill: #1a202c; paint-order: stroke; stroke: #fbfdff; stroke-width: 3px; stroke-linejoin: round; }}
</style>
</head>
<body>
<header>
  <h1>{html.escape(title)}</h1>
  <div class="meta">{html.escape(subtitle)}</div>
  <div class="legend">{legend}<span><i style="background:#c06c45"></i>solid=data flow</span><span><i style="background:#4a5568"></i>dashed=version transition</span></div>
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
    parser = argparse.ArgumentParser(description="Render a bounded Versioned Provenance Graph HTML view from HOLMES events.")
    parser.add_argument("--events", required=True, help="HOLMES canonical JSONL events path")
    parser.add_argument("--out", default=None, help="Output HTML path")
    parser.add_argument("--max-events", type=int, default=1000, help="Max input events to replay")
    parser.add_argument("--max-nodes", type=int, default=500, help="Max version nodes to render")
    parser.add_argument("--max-edges", type=int, default=1500, help="Max version edges to render")
    parser.add_argument("--entity", action="append", default=[], help="Entity substring to focus on. Can be repeated.")
    parser.add_argument("--hops", type=int, default=1, help="Neighbor hops around focused entities")
    args = parser.parse_args()

    events_path = Path(args.events)
    out_path = Path(args.out) if args.out else events_path.with_name(events_path.stem + ".vpg.html")
    nodes, edges, subtitle = build_versioned_graph_payload(
        events_path,
        max_events=max(0, args.max_events),
        max_nodes=max(1, args.max_nodes),
        max_edges=max(0, args.max_edges),
        entity_filters=list(args.entity),
        hops=max(0, args.hops),
    )
    title = f"Versioned Provenance Graph: {events_path.name}"
    if args.entity:
        title += " focus=" + ", ".join(args.entity)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(render_html(nodes, edges, title, subtitle), encoding="utf-8")
    print(str(out_path))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
