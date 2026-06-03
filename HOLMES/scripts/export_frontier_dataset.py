from __future__ import annotations

import argparse
import json
import resource
import sys
from collections import Counter
from collections import deque
from contextlib import nullcontext
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from engine.io.events import load_events_jsonl
from engine.rules.schema import Rule, load_rules
from engine.stream.runner import StreamingEngine


MAGIC_HEURISTIC_TO_FAMILY = {
    "credential_file_access": "credential",
    "generic_sensitive_file_access": "recon",
    "service_to_shell": "service",
    "rare_external_connect": "network",
    "shell_external_connect": "network",
    "transfer_external_connect": "network",
    "generic_external_connect": "network",
    "external_transfer": "exfil",
    "burst_external_transfer": "exfil",
    "browser_to_shell": "recon",
}


@dataclass(slots=True)
class FrontierSnapshot:
    snapshot_id: str
    event_index: int
    event_id: str
    observed_techniques: list[str]
    observed_tactics: list[str]
    observed_magic_families: list[str]
    new_matches: list[dict[str, Any]]
    hsg_nodes: list[dict[str, Any]] = field(default_factory=list)
    hsg_edges: list[dict[str, Any]] = field(default_factory=list)
    label_next_technique: str | None = None
    label_event_index: int | None = None
    early_warning_events: int | None = None
    horizon_events: int = 0


def _as_list_of_str(value: Any) -> list[str]:
    if isinstance(value, str) and value.strip():
        return [value.strip()]
    if not isinstance(value, list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, str):
            continue
        raw = item.strip()
        if raw and raw not in seen:
            seen.add(raw)
            out.append(raw)
    return out


def _load_external_attack_map(path: str | Path | None) -> dict[str, dict[str, list[str]]]:
    if path is None:
        return {}
    p = Path(path)
    payload = yaml.safe_load(p.read_text(encoding="utf-8")) if p.suffix.lower() in {".yaml", ".yml"} else json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("rule attack map must be a mapping")
    raw_rules = payload.get("rules", payload)
    if not isinstance(raw_rules, dict):
        raise ValueError("rule attack map rules must be a mapping")

    out: dict[str, dict[str, list[str]]] = {}
    for rule_id, item in raw_rules.items():
        if not isinstance(rule_id, str) or not isinstance(item, dict):
            continue
        out[rule_id] = {
            "techniques": _as_list_of_str(item.get("mitre_techniques", item.get("techniques", item.get("technique")))),
            "tactics": _as_list_of_str(item.get("mitre_tactics", item.get("tactics", item.get("tactic")))),
        }
    return out


def _rule_techniques(rule: Rule, external_map: dict[str, dict[str, list[str]]]) -> list[str]:
    metadata = rule.metadata if isinstance(rule.metadata, dict) else {}
    techniques = _as_list_of_str(metadata.get("mitre_techniques"))
    if techniques:
        return techniques
    techniques = _as_list_of_str(rule.technique)
    if techniques:
        return techniques
    return list(external_map.get(rule.rule_id, {}).get("techniques", []))


def _rule_tactics(rule: Rule, external_map: dict[str, dict[str, list[str]]]) -> list[str]:
    metadata = rule.metadata if isinstance(rule.metadata, dict) else {}
    tactics = _as_list_of_str(metadata.get("mitre_tactics"))
    if tactics:
        return tactics
    tactics = _as_list_of_str(rule.tactic)
    if tactics:
        return tactics
    return list(external_map.get(rule.rule_id, {}).get("tactics", []))


def _infer_magic_family(rule_id: str, metadata: dict[str, Any] | None = None) -> str:
    if isinstance(metadata, dict):
        family = str(metadata.get("magic_family") or "").strip().lower()
        if family:
            return family
        heuristic = str(metadata.get("heuristic") or "").strip().lower()
        if heuristic:
            mapped = MAGIC_HEURISTIC_TO_FAMILY.get(heuristic)
            if mapped:
                return mapped
            if "credential" in heuristic:
                return "credential"
            if "exfil" in heuristic or "transfer" in heuristic:
                return "exfil"
            if "network" in heuristic or "connect" in heuristic:
                return "network"
            if "service" in heuristic or "tree" in heuristic:
                return "service"
            if "process" in heuristic or "shell" in heuristic:
                return "recon"
    rid = str(rule_id or "").upper()
    if "CREDENTIAL" in rid:
        return "credential"
    if "EXFIL" in rid:
        return "exfil"
    if "NETWORK" in rid:
        return "network"
    if "PROCESS_TREE" in rid:
        return "service"
    if "PROCESS_EXEC" in rid or "PROCESS" in rid:
        return "recon"
    return "unknown"


def _match_row(match, rule_by_id: dict[str, Rule], external_map: dict[str, dict[str, list[str]]]) -> dict[str, Any]:
    metadata = dict(getattr(match, "metadata", {}) or {})
    is_magic = str(match.rule_id).startswith("MAGIC_") or metadata.get("source") == "magic" or metadata.get("synthetic") is True
    if is_magic:
        return {
            "match_id": match.match_id,
            "rule_id": match.rule_id,
            "source": "magic",
            "event_ids": list(match.event_ids),
            "entities": list(match.entities),
            "techniques": [],
            "tactics": [],
            "magic_family": _infer_magic_family(match.rule_id, metadata),
            "label_eligible": False,
            "sequence": match.sequence,
        }
    rule = rule_by_id.get(match.rule_id)
    techniques = _rule_techniques(rule, external_map) if rule is not None else []
    tactics = _rule_tactics(rule, external_map) if rule is not None else []
    return {
        "match_id": match.match_id,
        "rule_id": match.rule_id,
        "source": "rule",
        "event_ids": list(match.event_ids),
        "entities": list(match.entities),
        "techniques": techniques,
        "tactics": tactics,
        "magic_family": None,
        "label_eligible": True,
        "sequence": match.sequence,
    }


def _hsg_node_rows(engine: StreamingEngine, rule_by_id: dict[str, Rule], external_map: dict[str, dict[str, list[str]]], limit: int) -> list[dict[str, Any]]:
    if limit == 0:
        return []
    nodes = list(engine.hsg_nodes.values())
    if limit > 0:
        nodes = nodes[-limit:]
    out: list[dict[str, Any]] = []
    for node in nodes:
        rule = rule_by_id.get(node.rule_id)
        out.append(
            {
                "match_id": node.match_id,
                "rule_id": node.rule_id,
                "source": "magic" if str(node.rule_id).startswith("MAGIC_") else "rule",
                "event_ids": list(node.event_ids),
                "entities": list(node.entities),
                "techniques": _rule_techniques(rule, external_map) if rule is not None else [],
                "tactics": _rule_tactics(rule, external_map) if rule is not None else [],
                "magic_family": _infer_magic_family(node.rule_id) if str(node.rule_id).startswith("MAGIC_") else None,
            }
        )
    return out


def _hsg_edge_rows(engine: StreamingEngine, limit: int) -> list[dict[str, Any]]:
    if limit == 0:
        return []
    edges = list(engine.hsg_edges)
    if limit > 0:
        edges = edges[-limit:]
    out: list[dict[str, Any]] = []
    for edge in edges:
        row: dict[str, Any] = {
            "src": edge.src,
            "dst": edge.dst,
            "relation": edge.relation,
        }
        if edge.weight is not None:
            row["weight"] = edge.weight
        if edge.path_factor is not None:
            row["path_factor"] = edge.path_factor
        if edge.dependency_strength is not None:
            row["dependency_strength"] = edge.dependency_strength
        out.append(row)
    return out


def _current_rss_mb() -> float:
    status_path = Path("/proc/self/status")
    if status_path.exists():
        for line in status_path.read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                parts = line.split()
                if len(parts) >= 2:
                    return round(float(parts[1]) / 1024.0, 3)
    # Fallback is peak RSS on Unix platforms; Linux reports KiB, macOS reports bytes.
    maxrss = float(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    if sys.platform == "darwin":
        return round(maxrss / (1024.0 * 1024.0), 3)
    return round(maxrss / 1024.0, 3)


def _online_index_counts(engine: StreamingEngine) -> dict[str, int]:
    index = getattr(engine, "online_index", None)
    if index is None:
        return {
            "online_index_node_mappers": 0,
            "online_index_match_refs": 0,
            "online_index_origin_refs": 0,
            "online_index_out_edges": 0,
            "online_index_in_edges": 0,
            "online_index_local_matches": 0,
            "online_index_pending_edges": 0,
        }
    node_mappers = getattr(index, "_node_mapper", {}) or {}
    out_edges = getattr(index, "out_edges", {}) or {}
    in_edges = getattr(index, "in_edges", {}) or {}
    local_matches = getattr(index, "_local_matches", {}) or {}
    pending_edges = getattr(index, "_pending_new_edges", []) or []
    return {
        "online_index_node_mappers": len(node_mappers),
        "online_index_match_refs": sum(len(getattr(mapper, "match_ids", set())) for mapper in node_mappers.values()),
        "online_index_origin_refs": sum(
            len(origins)
            for mapper in node_mappers.values()
            for origins in getattr(mapper, "hops_by_match_origin", {}).values()
        ),
        "online_index_out_edges": sum(len(edges) for edges in out_edges.values()),
        "online_index_in_edges": sum(len(edges) for edges in in_edges.values()),
        "online_index_local_matches": sum(len(matches) for matches in local_matches.values()),
        "online_index_pending_edges": len(pending_edges),
    }


def _match_source(match: Any | None) -> str:
    if match is None:
        return "unknown"
    metadata = getattr(match, "metadata", {}) or {}
    if str(getattr(match, "rule_id", "")).startswith("MAGIC_") or metadata.get("source") == "magic" or metadata.get("synthetic") is True:
        return "magic"
    return "rule"


def _match_descriptor(match_id: str, match_by_id: dict[str, Any], degree: int) -> dict[str, Any]:
    match = match_by_id.get(match_id)
    rule_id = str(getattr(match, "rule_id", "")) if match is not None else ""
    metadata = getattr(match, "metadata", {}) if match is not None else {}
    source = _match_source(match)
    return {
        "match_id": match_id,
        "rule_id": rule_id,
        "source": source,
        "magic_family": _infer_magic_family(rule_id, metadata) if source == "magic" else None,
        "degree": int(degree),
    }


def _top_degree_rows(counter: Counter[str], match_by_id: dict[str, Any], *, limit: int = 10) -> list[dict[str, Any]]:
    return [
        _match_descriptor(match_id, match_by_id, degree)
        for match_id, degree in sorted(counter.items(), key=lambda item: (-int(item[1]), str(item[0])))[:limit]
    ]


def _hsg_edge_breakdown(engine: StreamingEngine) -> dict[str, Any]:
    builder = engine.hsg_builder
    match_by_id: dict[str, Any] = {}
    match_by_id.update(getattr(engine, "match_by_id", {}) or {})
    match_by_id.update(getattr(builder, "matches_by_id", {}) or {})
    match_by_id.update(getattr(builder, "pending_matches_by_id", {}) or {})

    relation_counts: Counter[str] = Counter()
    source_pair_counts: Counter[str] = Counter()
    out_degree: Counter[str] = Counter()
    in_degree: Counter[str] = Counter()
    for edge in getattr(builder, "edges", []) or []:
        src = str(getattr(edge, "src", ""))
        dst = str(getattr(edge, "dst", ""))
        relation_counts[str(getattr(edge, "relation", "unknown") or "unknown")] += 1
        source_pair = f"{_match_source(match_by_id.get(src))}_to_{_match_source(match_by_id.get(dst))}"
        source_pair_counts[source_pair] += 1
        if src:
            out_degree[src] += 1
        if dst:
            in_degree[dst] += 1

    return {
        "hsg_edges_by_relation": dict(sorted(relation_counts.items())),
        "hsg_edges_by_source_pair": dict(sorted(source_pair_counts.items())),
        "top_out_degree_matches": _top_degree_rows(out_degree, match_by_id),
        "top_in_degree_matches": _top_degree_rows(in_degree, match_by_id),
    }


def _top_online_index_ref_nodes(engine: StreamingEngine, *, limit: int = 10) -> list[dict[str, Any]]:
    index = getattr(engine, "online_index", None)
    if index is None:
        return []
    node_mappers = getattr(index, "_node_mapper", {}) or {}
    version_nodes = getattr(engine.graph, "version_nodes", {}) or {}
    rows: list[dict[str, Any]] = []
    for node_id, mapper in node_mappers.items():
        match_refs = len(getattr(mapper, "match_ids", set()) or set())
        origin_refs = sum(len(origins) for origins in (getattr(mapper, "hops_by_match_origin", {}) or {}).values())
        node_meta = version_nodes.get(node_id)
        rows.append(
            {
                "node_id": str(node_id),
                "entity_id": getattr(node_meta, "entity_id", None),
                "match_refs": int(match_refs),
                "origin_refs": int(origin_refs),
                "total_refs": int(match_refs + origin_refs),
            }
        )
    return sorted(rows, key=lambda row: (-int(row["total_refs"]), str(row["node_id"])))[:limit]


def _memory_report_row(
    *,
    engine: StreamingEngine,
    event_index: int,
    accepted_matches: int,
    magic_matches: int,
) -> dict[str, Any]:
    graph = engine.graph
    builder = engine.hsg_builder
    ancestor_entries, min_dist_entries = graph.ancestor_entry_counts()
    row: dict[str, Any] = {
        "event_index": event_index,
        "events_processed": event_index,
        "rss_mb": _current_rss_mb(),
        "matches": len(engine.matches),
        "match_by_id": len(engine.match_by_id),
        "hsg_nodes": len(engine.hsg_nodes),
        "hsg_edges": len(engine.hsg_edges),
        "hsg_builder_matches": len(builder.matches_by_id),
        "hsg_builder_matches_by_id": len(builder.matches_by_id),
        "hsg_builder_pending_matches": len(builder.pending_matches_by_id),
        "hsg_builder_pending_matches_by_id": len(builder.pending_matches_by_id),
        "hsg_builder_edges": len(builder.edges),
        "graph_nodes": len(graph.nodes),
        "version_nodes": len(graph.version_nodes),
        "current_versions": len(graph.current_version),
        "graph_edges": graph.edge_count,
        "runtime_edges": len(graph.runtime_edges),
        "runtime_edge_count": graph.edge_count,
        "stored_runtime_edges": len(graph.runtime_edges),
        "ancestor_entries": ancestor_entries,
        "min_dist_entries": min_dist_entries,
        "ancestor_index_on_demand": bool(getattr(graph, "_use_on_demand_ancestor", False)),
        "accepted_matches": accepted_matches,
        "active_matches": len(builder.matches_by_id),
        "pending_matches": len(builder.pending_matches_by_id),
        "magic_matches": magic_matches,
    }
    row.update(_online_index_counts(engine))
    row.update(_hsg_edge_breakdown(engine))
    row["top_online_index_ref_nodes"] = _top_online_index_ref_nodes(engine)
    return row


def export_frontier_dataset(
    *,
    events_path: Path,
    rules_path: Path,
    out_path: Path,
    event_horizon: int,
    rule_attack_map_path: Path | None = None,
    snapshot_on: str = "new_technique",
    max_samples: int = 0,
    max_hsg_nodes: int = 250,
    max_hsg_edges: int = 500,
    max_pending_matches: int = 100000,
    max_active_matches: int = 0,
    max_total_hsg_edges: int = 0,
    max_graph_path_edges: int = 10000,
    snapshot_format: str = "light",
    memory_report_every: int = 0,
) -> dict[str, Any]:
    ruleset = load_rules(rules_path)
    rule_by_id = {rule.rule_id: rule for rule in ruleset.rules}
    external_map = _load_external_attack_map(rule_attack_map_path)
    engine = StreamingEngine(
        ruleset,
        global_refine_mode="off",
        max_pending_matches=max_pending_matches,
        max_active_matches=max_active_matches,
        max_hsg_edges=max_total_hsg_edges,
        max_graph_path_edges=max_graph_path_edges,
    )

    observed_techniques: set[str] = set()
    observed_tactics: set[str] = set()
    observed_magic_families: set[str] = set()
    pending_snapshots: deque[FrontierSnapshot] = deque()
    events_processed = 0
    matches_with_technique = 0
    magic_matches = 0
    accepted_matches = 0
    snapshots = 0
    labeled = 0
    memory_reports = 0
    last_memory_rss_mb: float | None = None
    memory_report_path = out_path.with_suffix(out_path.suffix + ".memory.jsonl") if memory_report_every > 0 else None

    def write_ready(fh, *, final: bool = False) -> None:
        nonlocal labeled
        while pending_snapshots:
            head = pending_snapshots[0]
            if not final and head.event_index + event_horizon >= events_processed:
                break
            snapshot = pending_snapshots.popleft()
            if snapshot.label_event_index is not None:
                labeled += 1
            fh.write(json.dumps(asdict(snapshot), ensure_ascii=True) + "\n")

    def write_memory_report(fh) -> None:
        nonlocal last_memory_rss_mb, memory_reports
        if fh is None or memory_report_every <= 0 or events_processed % memory_report_every != 0:
            return
        row = _memory_report_row(
            engine=engine,
            event_index=events_processed,
            accepted_matches=accepted_matches,
            magic_matches=magic_matches,
        )
        last_memory_rss_mb = float(row["rss_mb"])
        memory_reports += 1
        fh.write(json.dumps(row, ensure_ascii=True) + "\n")
        fh.flush()

    out_path.parent.mkdir(parents=True, exist_ok=True)
    if memory_report_path is not None:
        memory_report_path.parent.mkdir(parents=True, exist_ok=True)
    include_graph = snapshot_format == "graph"
    memory_report_context = memory_report_path.open("w", encoding="utf-8") if memory_report_path is not None else nullcontext()
    with out_path.open("w", encoding="utf-8") as fh, memory_report_context as memory_fh:
        for event in load_events_jsonl(events_path):
            events_processed += 1
            engine.process_event(event)
            new_matches = list(getattr(engine, "last_new_matches", []))
            accepted_matches += len(new_matches)
            if not new_matches:
                write_memory_report(memory_fh)
                write_ready(fh)
                continue

            new_rows: list[dict[str, Any]] = []
            event_new_techniques: list[str] = []
            event_new_tactics: list[str] = []
            event_new_magic_families: list[str] = []
            label_candidates: list[str] = []
            for match in new_matches:
                row = _match_row(match, rule_by_id, external_map)
                new_rows.append(row)
                techniques = list(row["techniques"])
                tactics = list(row["tactics"])
                if row["source"] == "magic":
                    magic_matches += 1
                if techniques:
                    matches_with_technique += 1
                if bool(row["label_eligible"]):
                    label_candidates.extend(techniques)
                event_new_techniques.extend([t for t in techniques if t not in observed_techniques])
                event_new_tactics.extend([t for t in tactics if t not in observed_tactics])
                if row["magic_family"] is not None and row["magic_family"] not in observed_magic_families:
                    event_new_magic_families.append(str(row["magic_family"]))

            for snapshot in pending_snapshots:
                if snapshot.label_next_technique is not None:
                    continue
                if events_processed > snapshot.event_index + event_horizon:
                    continue
                snapshot_observed = set(snapshot.observed_techniques)
                for technique in label_candidates:
                    if technique not in snapshot_observed:
                        snapshot.label_next_technique = technique
                        snapshot.label_event_index = events_processed
                        snapshot.early_warning_events = events_processed - snapshot.event_index
                        break

            observed_techniques.update(t for row in new_rows for t in row["techniques"])
            observed_tactics.update(t for row in new_rows for t in row["tactics"])
            observed_magic_families.update(event_new_magic_families)

            should_snapshot = snapshot_on == "new_match" or bool(event_new_techniques) or bool(event_new_magic_families)
            if should_snapshot and (max_samples <= 0 or snapshots < max_samples):
                snapshots += 1
                pending_snapshots.append(
                    FrontierSnapshot(
                        snapshot_id=f"{events_path.stem}-e{events_processed}-s{snapshots}",
                        event_index=events_processed,
                        event_id=event.event_id,
                        observed_techniques=sorted(observed_techniques),
                        observed_tactics=sorted(observed_tactics),
                        observed_magic_families=sorted(observed_magic_families),
                        new_matches=new_rows,
                        hsg_nodes=_hsg_node_rows(engine, rule_by_id, external_map, max_hsg_nodes) if include_graph else [],
                        hsg_edges=_hsg_edge_rows(engine, max_hsg_edges) if include_graph else [],
                        horizon_events=event_horizon,
                    )
                )
            write_ready(fh)
            write_memory_report(memory_fh)
        write_ready(fh, final=True)

    summary = {
        "mode": "frontier_dataset_export",
        "events_path": str(events_path),
        "rules_path": str(rules_path),
        "out_path": str(out_path),
        "event_horizon": event_horizon,
        "snapshot_on": snapshot_on,
        "snapshot_format": snapshot_format,
        "events_processed": events_processed,
        "matches": accepted_matches,
        "matches_with_technique": matches_with_technique,
        "magic_matches": magic_matches,
        "snapshots": snapshots,
        "labeled_snapshots": labeled,
        "unlabeled_snapshots": snapshots - labeled,
        "observed_techniques": sorted(observed_techniques),
        "observed_tactics": sorted(observed_tactics),
        "observed_magic_families": sorted(observed_magic_families),
    }
    if memory_report_path is not None:
        summary["memory_report_path"] = str(memory_report_path)
        summary["memory_report_every"] = int(memory_report_every)
        summary["memory_reports"] = memory_reports
        summary["last_memory_rss_mb"] = last_memory_rss_mb
    summary_path = out_path.with_suffix(out_path.suffix + ".summary.json")
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    return summary


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Export prefix HSG frontier samples for next ATT&CK technique prediction.")
    parser.add_argument("--events", required=True, help="Input HOLMES events JSONL")
    parser.add_argument("--rules", required=True, help="HOLMES rules YAML/JSON, preferably ATT&CK-restored")
    parser.add_argument("--out", required=True, help="Output frontier_dataset.jsonl")
    parser.add_argument("--event-horizon", type=int, default=10000, help="Future event window for next unseen technique labels")
    parser.add_argument("--rule-attack-map", default=None, help="Optional fallback rule_id -> MITRE tactic/technique map")
    parser.add_argument("--snapshot-on", choices=["new_technique", "new_match"], default="new_technique")
    parser.add_argument("--max-samples", type=int, default=0, help="Maximum snapshots to retain, 0 means unlimited")
    parser.add_argument("--max-hsg-nodes", type=int, default=250, help="-1 unlimited, 0 omit, positive tail cap")
    parser.add_argument("--max-hsg-edges", type=int, default=500, help="-1 unlimited, 0 omit, positive tail cap")
    parser.add_argument("--max-pending-matches", type=int, default=100000)
    parser.add_argument("--max-active-matches", type=int, default=0)
    parser.add_argument("--max-total-hsg-edges", type=int, default=0)
    parser.add_argument("--max-graph-path-edges", type=int, default=10000)
    parser.add_argument("--snapshot-format", choices=["light", "graph"], default="light")
    parser.add_argument("--memory-report-every", type=int, default=0, help="Write engine memory attribution JSONL every N events")
    return parser


def main() -> int:
    args = _build_parser().parse_args()
    summary = export_frontier_dataset(
        events_path=Path(args.events),
        rules_path=Path(args.rules),
        out_path=Path(args.out),
        event_horizon=max(1, int(args.event_horizon)),
        rule_attack_map_path=Path(args.rule_attack_map) if args.rule_attack_map else None,
        snapshot_on=str(args.snapshot_on),
        max_samples=max(0, int(args.max_samples)),
        max_hsg_nodes=int(args.max_hsg_nodes),
        max_hsg_edges=int(args.max_hsg_edges),
        max_pending_matches=max(0, int(args.max_pending_matches)),
        max_active_matches=max(0, int(args.max_active_matches)),
        max_total_hsg_edges=max(0, int(args.max_total_hsg_edges)),
        max_graph_path_edges=max(0, int(args.max_graph_path_edges)),
        snapshot_format=str(args.snapshot_format),
        memory_report_every=max(0, int(args.memory_report_every)),
    )
    print(json.dumps(summary, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
