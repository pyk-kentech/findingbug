from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from enum import Enum
import math
import os
import time
from typing import Callable, Iterable

from engine.io.cdr.base import canonical_relation
from engine.io.events import Event
from engine.native import NativeEngineBackend, NoopNativeBackend

try:
    from engine.core import _acmin_native
except Exception:
    _acmin_native = None


def path_factor_passes(pf: float | None, threshold: float, op: str = "ge") -> bool:
    """
    Compare path_factor threshold with consistent semantics across pipeline modules.

    - pf is None or pf <= 0.0 -> fail
    - op == "ge": pf >= threshold
    - op == "le": pf <= threshold
    """
    if pf is None:
        return False
    try:
        pf_value = float(pf)
        th_value = float(threshold)
    except (TypeError, ValueError):
        return False

    if pf_value <= 0.0:
        return False
    if op == "ge":
        return pf_value >= th_value
    if op == "le":
        return pf_value <= th_value
    raise ValueError(f"Unsupported path_factor op: {op}")


@dataclass(slots=True)
class VersionedNode:
    entity_id: str
    version: int
    created_at: int


class EdgeType(str, Enum):
    DATA_FLOW = "data_flow"
    VERSION_TRANSITION = "version_transition"


@dataclass(slots=True)
class Edge:
    src: str
    dst: str
    event_id: str
    event_type: str
    ts: str | None
    edge_type: EdgeType = EdgeType.DATA_FLOW
    relation: str = "flow"
    src_entity: str | None = None
    dst_entity: str | None = None


@dataclass(slots=True)
class RuntimeEdge:
    edge_id: int
    src: str
    dst: str
    event_id: str
    event_type: str
    ts: str | None
    edge_type: EdgeType = EdgeType.DATA_FLOW
    relation: str = "flow"


class ProvenanceEdgeView(Sequence[Edge]):
    def __init__(self, graph: ProvenanceGraph) -> None:
        self._graph = graph

    def __len__(self) -> int:
        return len(self._graph.runtime_edges)

    def __iter__(self) -> Iterator[Edge]:
        for idx in range(len(self)):
            yield self._graph._materialize_edge(idx)

    def __getitem__(self, index: int | slice) -> Edge | list[Edge]:
        if isinstance(index, slice):
            return [self._graph._materialize_edge(idx) for idx in range(*index.indices(len(self)))]
        return self._graph._materialize_edge(index)


class ProvenanceGraph:
    """
    Directed provenance graph with node versioning.

    External API remains entity-id based for compatibility, while internal reachability
    and edge storage operate on versioned nodes.
    """

    def __init__(
        self,
        *,
        ancestor_index_mode: str = "incremental",
        ac_min_method: str = "set_diff",
        native_backend: NativeEngineBackend | None = None,
    ) -> None:
        if ancestor_index_mode not in {"incremental", "lazy"}:
            raise ValueError("ancestor_index_mode must be one of: incremental, lazy")
        if ac_min_method not in {"pairwise", "set_diff"}:
            raise ValueError("ac_min_method must be one of: pairwise, set_diff")
        # Backward-compatible entity index.
        self.nodes: set[str] = set()
        # Backward-compatible union adjacency for callers that inspect `adj`.
        self.adj: dict[str, set[str]] = defaultdict(set)
        self.rev_adj: dict[str, set[str]] = defaultdict(set)
        # Internal typed adjacency (required for version-transition cost semantics).
        self.adj_data_flow: dict[str, set[str]] = defaultdict(set)
        self.rev_adj_data_flow: dict[str, set[str]] = defaultdict(set)
        self.adj_version_transition: dict[str, set[str]] = defaultdict(set)
        self.rev_adj_version_transition: dict[str, set[str]] = defaultdict(set)
        self._store_runtime_edges = os.getenv("HOLMES_STORE_RUNTIME_EDGES", "1").strip().lower() not in {
            "0",
            "false",
            "no",
            "off",
        }
        self.runtime_edges: list[RuntimeEdge] = []
        self._runtime_edge_count = 0
        self._edges_view = ProvenanceEdgeView(self)
        self.version_nodes: dict[str, VersionedNode] = {}
        self.entity_versions: dict[str, list[str]] = defaultdict(list)
        self.current_version: dict[str, str] = {}
        self._version_counter: dict[str, int] = defaultdict(int)
        self._creation_tick: int = 0
        self.process_parents: dict[str, set[str]] = defaultdict(set)
        self._process_ancestor_cache: dict[str, set[str]] = {}
        self._path_factor_cache: dict[str, dict[str, float]] = {}
        self._edge_hooks: list[Callable[[Edge], None]] = []
        self._prune_hooks: list[Callable[[set[str], set[str]], None]] = []
        # Incremental summaries (delta-propagated on edge addition):
        # - ancestors_by_node[n]: all ancestors (inclusive) of n
        # - min_dist_from_ancestor[n][a]: shortest weighted distance a -> n
        #   where DATA_FLOW=1 and VERSION_TRANSITION=0
        self._ancestors_by_node: dict[str, set[str]] = {}
        self._min_dist_from_ancestor: dict[str, dict[str, int]] = {}
        self.semantic_adj: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
        self.semantic_rev_adj: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
        self.semantic_relations: list[tuple[str, str, str]] = []
        self._store_semantic_relations = os.getenv("HOLMES_STORE_SEMANTIC_RELATIONS", "1").strip().lower() not in {
            "0",
            "false",
            "no",
            "off",
        }
        self._memory_vma_current_entity: dict[str, str] = {}
        self._entity_last_seen_ts: dict[str, datetime] = {}
        self._version_last_seen_ts: dict[str, datetime] = {}
        self.ancestor_index_mode = ancestor_index_mode
        self.ac_min_method = ac_min_method
        self._use_native_acmin = (
            _acmin_native is not None and os.getenv("HOLMES_ACMIN_NATIVE", "1").strip().lower() not in {"0", "false", "no"}
        )
        self._ancestor_index_dirty = False
        self._union_adj_dirty = False
        self._edge_id_counter = 0
        self._runtime_edge_append_time_seconds = 0.0
        self._provenance_edge_append_time_seconds = 0.0
        self._edge_hook_time_seconds = 0.0
        self._native_record_graph_event_time_seconds = 0.0
        self._detailed_graph_timers = os.getenv("HOLMES_GRAPH_DETAILED_TIMERS", "0").strip().lower() in {
            "1",
            "true",
            "yes",
        }
        self._event_ts_parse_time_seconds = 0.0
        self._entity_last_seen_update_time_seconds = 0.0
        self._memory_semantic_rewrite_time_seconds = 0.0
        self._memory_sync_time_seconds = 0.0
        self._ensure_entity_time_seconds = 0.0
        self._changed_entities_time_seconds = 0.0
        self._changed_entities_finalize_time_seconds = 0.0
        self._bump_entities_time_seconds = 0.0
        self._prev_by_entity_snapshot_time_seconds = 0.0
        self._changed_entities_sort_time_seconds = 0.0
        self._bump_entity_new_version_time_seconds = 0.0
        self._bump_entity_prev_version_link_time_seconds = 0.0
        self._flow_link_time_seconds = 0.0
        self._memory_transition_link_time_seconds = 0.0
        self._semantic_register_time_seconds = 0.0
        self._typed_adjacency_add_time_seconds = 0.0
        self._event_semantic_extract_time_seconds = 0.0
        self._flow_direction_time_seconds = 0.0
        self._event_version_change_eval_time_seconds = 0.0
        self._path_factor_cache_clear_time_seconds = 0.0
        self._process_parent_update_time_seconds = 0.0
        self._add_event_return_payload_time_seconds = 0.0
        self._ancestor_delta_propagation_time_seconds = 0.0
        self._event_endpoint_resolve_time_seconds = 0.0
        self._events_with_memory_sync = 0
        self._changed_entities_total = 0
        self._max_changed_entities = 0
        self._edges_linked_total = 0
        self._max_edges_linked_in_event = 0
        self._node_meta_time_seconds = 0.0
        self._current_version_lookup_time_seconds = 0.0
        self._new_version_node_time_seconds = 0.0
        self._semantic_current_version_lookup_time_seconds = 0.0
        self._use_on_demand_ancestor = os.getenv("HOLMES_USE_ON_DEMAND_ANCESTOR", "0").strip().lower() in {
            "1",
            "true",
            "yes",
        }
        cap_raw = os.getenv("HOLMES_ANCESTOR_ENTRY_CAP", "12000").strip()
        try:
            self._ancestor_entry_cap = max(0, int(cap_raw))
        except ValueError:
            self._ancestor_entry_cap = 12000
        total_budget_raw = os.getenv("HOLMES_ANCESTOR_TOTAL_ENTRY_BUDGET", "25000000").strip()
        try:
            self._ancestor_total_entry_budget = max(0, int(total_budget_raw))
        except ValueError:
            self._ancestor_total_entry_budget = 25_000_000
        self._ancestor_budget_switch_count = 0
        ancestor_check_every_raw = os.getenv("HOLMES_ANCESTOR_BUDGET_CHECK_EVERY", "5000").strip()
        try:
            self._ancestor_budget_check_every = max(1, int(ancestor_check_every_raw))
        except ValueError:
            self._ancestor_budget_check_every = 5000
        self._ancestor_budget_check_events = 0
        self._native_backend = native_backend if native_backend is not None else NoopNativeBackend()
        self._native_graph_shadow_enabled = bool(getattr(self._native_backend, "available", False))
        self._native_graph_write_primary_enabled = self._native_graph_shadow_enabled and bool(
            getattr(self._native_backend, "graph_write_primary_available", False)
        ) and (
            os.getenv("HOLMES_NATIVE_GRAPH_WRITE_PRIMARY", "0").strip().lower() in {"1", "true", "yes", "on"}
        )
        self._native_graph_query_primary_enabled = self._native_graph_write_primary_enabled and bool(
            getattr(self._native_backend, "graph_query_primary_available", False)
        ) and (
            os.getenv("HOLMES_NATIVE_GRAPH_QUERY_PRIMARY", "0").strip().lower() in {"1", "true", "yes", "on"}
        )
        self._native_graph_skip_python_edge_indexes_enabled = self._native_graph_query_primary_enabled and (
            os.getenv("HOLMES_NATIVE_GRAPH_SKIP_PY_EDGE_INDEXES", "1").strip().lower()
            not in {"0", "false", "no", "off"}
        )
        self._pending_native_graph_payloads: list[dict] = []
        native_shadow_check_raw = os.getenv("HOLMES_NATIVE_SHADOW_CHECK", "0").strip().lower()
        self._native_graph_shadow_check_enabled = self._native_graph_shadow_enabled and (
            native_shadow_check_raw not in {"", "0", "false", "no", "off"}
        )
        self._native_graph_current_version_check_total = 0
        self._native_graph_current_version_mismatch_total = 0
        self._native_graph_prune_preview_check_total = 0
        self._native_graph_prune_preview_mismatch_total = 0
        if self._native_graph_shadow_enabled:
            self._native_backend.reset_graph()

    def set_native_backend(self, native_backend: NativeEngineBackend | None) -> None:
        self._native_backend = native_backend if native_backend is not None else NoopNativeBackend()
        self._native_graph_shadow_enabled = bool(getattr(self._native_backend, "available", False))
        self._native_graph_write_primary_enabled = self._native_graph_shadow_enabled and bool(
            getattr(self._native_backend, "graph_write_primary_available", False)
        ) and (
            os.getenv("HOLMES_NATIVE_GRAPH_WRITE_PRIMARY", "0").strip().lower() in {"1", "true", "yes", "on"}
        )
        self._native_graph_query_primary_enabled = self._native_graph_write_primary_enabled and bool(
            getattr(self._native_backend, "graph_query_primary_available", False)
        ) and (
            os.getenv("HOLMES_NATIVE_GRAPH_QUERY_PRIMARY", "0").strip().lower() in {"1", "true", "yes", "on"}
        )
        self._native_graph_skip_python_edge_indexes_enabled = self._native_graph_query_primary_enabled and (
            os.getenv("HOLMES_NATIVE_GRAPH_SKIP_PY_EDGE_INDEXES", "1").strip().lower()
            not in {"0", "false", "no", "off"}
        )
        self._pending_native_graph_payloads = []
        native_shadow_check_raw = os.getenv("HOLMES_NATIVE_SHADOW_CHECK", "0").strip().lower()
        self._native_graph_shadow_check_enabled = self._native_graph_shadow_enabled and (
            native_shadow_check_raw not in {"", "0", "false", "no", "off"}
        )
        if self._native_graph_shadow_enabled:
            self._native_backend.reset_graph()

    def native_graph_shadow_stats(self) -> tuple[int, int, int, int]:
        return (
            int(self._native_graph_current_version_check_total),
            int(self._native_graph_current_version_mismatch_total),
            int(self._native_graph_prune_preview_check_total),
            int(self._native_graph_prune_preview_mismatch_total),
        )

    @property
    def edges(self) -> Sequence[Edge]:
        return self._edges_view

    @property
    def edge_count(self) -> int:
        return len(self.runtime_edges) if self._store_runtime_edges else self._runtime_edge_count

    def _materialize_edge(self, index: int) -> Edge:
        return self._materialize_runtime_edge(self.runtime_edges[index])

    def _materialize_runtime_edge(self, runtime_edge: RuntimeEdge) -> Edge:
        src_meta = self.version_nodes.get(runtime_edge.src)
        dst_meta = self.version_nodes.get(runtime_edge.dst)
        return Edge(
            src=runtime_edge.src,
            dst=runtime_edge.dst,
            event_id=runtime_edge.event_id,
            event_type=runtime_edge.event_type,
            ts=runtime_edge.ts,
            edge_type=runtime_edge.edge_type,
            relation=runtime_edge.relation,
            src_entity=src_meta.entity_id if src_meta is not None else None,
            dst_entity=dst_meta.entity_id if dst_meta is not None else None,
        )

    def _append_runtime_edge(self, edge: RuntimeEdge) -> None:
        self._runtime_edge_count += 1
        if self._store_runtime_edges:
            self.runtime_edges.append(edge)

    @staticmethod
    def _native_graph_payload_for_event(event: Event) -> dict:
        return {
            "event_id": event.event_id,
            "ts": event.ts,
            "event_type": event.event_type,
            "subject": event.subject,
            "object": event.object,
            "bytes_transferred": event.bytes_transferred,
            "event_type_lower": event.event_type_lower,
            "subject_state_change": event.subject_state_change,
            "object_state_change": event.object_state_change,
            "is_memory_object": event.is_memory_object,
            "semantic_relations": list(event.semantic_relations),
        }

    def flush_pending_native_graph_shadow(self) -> None:
        if not self._native_graph_shadow_enabled or not self._pending_native_graph_payloads:
            return
        native_record_started = time.perf_counter()
        payloads = self._pending_native_graph_payloads
        self._pending_native_graph_payloads = []
        self._native_backend.record_graph_payloads(payloads)
        self._native_record_graph_event_time_seconds += time.perf_counter() - native_record_started

    def register_edge_hook(self, hook: Callable[[Edge], None]) -> None:
        self._edge_hooks.append(hook)

    def register_prune_hook(self, hook: Callable[[set[str], set[str]], None]) -> None:
        self._prune_hooks.append(hook)

    def clear_prune_hooks(self) -> None:
        self._prune_hooks.clear()

    @staticmethod
    def _semantic_relations_for_event(event: Event) -> Sequence[tuple[str, str, str]]:
        return event.semantic_relations

    def _register_semantic_edge(self, relation: str, src_entity: str, dst_entity: str) -> None:
        if not self._store_semantic_relations:
            return
        current_version = self.current_version
        if self._native_graph_shadow_check_enabled:
            src_node = self.current_version_node(src_entity)
            dst_node = self.current_version_node(dst_entity)
        elif self._detailed_graph_timers:
            lookup_started = time.perf_counter()
            src_node = current_version.get(src_entity)
            dst_node = current_version.get(dst_entity)
            self._semantic_current_version_lookup_time_seconds += time.perf_counter() - lookup_started
        else:
            src_node = current_version.get(src_entity)
            dst_node = current_version.get(dst_entity)
        if not src_node or not dst_node:
            return
        self.semantic_relations.append((relation, src_entity, dst_entity))
        self.semantic_adj[relation][src_node].add(dst_node)
        self.semantic_rev_adj[relation][dst_node].add(src_node)

    @staticmethod
    def _flow_direction(event: Event) -> tuple[str, str]:
        """Resolve information-flow edge direction by operation type."""
        op = event.event_type_lower or event.event_type.lower()

        if op in {"write", "fork", "connect", "send"}:
            return event.subject, event.object
        if op in {"read", "exec", "recv"}:
            return event.object, event.subject

        # Fallback for unknown/custom operations: keep declared order.
        return event.subject, event.object

    def _entities_requiring_new_version(self, event: Event) -> set[str]:
        """
        Taint propagation rule (explicit):
        1) write/modify/send   -> object version++
        2) read/recv           -> subject version++
        3) exec/privilege chg  -> process(subject) version++
        4) subject/object may both change in one event (independent bumps)
           via explicit raw flags: subject_state_change/object_state_change.
        """
        if not event.subject or not event.object:
            return set()

        op = event.event_type_lower or event.event_type.lower()
        changed: set[str] = set()

        if op in {"write", "modify", "send", "proc_to_file", "proc_to_registry", "proc_to_ip", "file_to_ip"}:
            changed.add(event.object)
        if op in {"read", "recv", "file_to_proc"}:
            changed.add(event.subject)
        if op in {"exec", "execute", "setuid", "setgid", "privilege_change", "privilege_escalation"}:
            if self._is_process_node(event.subject):
                changed.add(event.subject)

        if event.subject_state_change:
            changed.add(event.subject)
        if event.object_state_change:
            changed.add(event.object)

        # Safety fallback for unknown/custom operations: mutate object state so flow
        # edges remain forward in version-time and the internal graph stays acyclic.
        if not changed:
            changed.add(event.object)
        return changed

    def _next_tick(self) -> int:
        self._creation_tick += 1
        return self._creation_tick

    @staticmethod
    def _parse_ts(value: str | None) -> datetime | None:
        if value is None:
            return None
        raw = str(value).strip()
        if not raw:
            return None
        try:
            numeric = float(raw)
            abs_numeric = abs(numeric)
            if abs_numeric >= 1e17:
                numeric /= 1_000_000_000.0
            elif abs_numeric >= 1e14:
                numeric /= 1_000_000.0
            elif abs_numeric >= 1e11:
                numeric /= 1_000.0
            return datetime.fromtimestamp(numeric, tz=timezone.utc)
        except (ValueError, OSError, OverflowError):
            pass
        normalized = raw.replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(normalized)
        except ValueError:
            return None
        return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)

    def _node_meta(self, node_id: str) -> VersionedNode:
        started = time.perf_counter()
        try:
            return self.version_nodes[node_id]
        finally:
            self._node_meta_time_seconds += time.perf_counter() - started

    def _node_entity(self, node_id: str) -> str:
        return self.version_nodes[node_id].entity_id

    def _new_version_node(
        self,
        entity_id: str,
        *,
        observed_dt: datetime | None = None,
    ) -> str:
        started = time.perf_counter() if self._detailed_graph_timers else 0.0
        next_version = self._version_counter[entity_id] + 1
        self._version_counter[entity_id] = next_version
        node_id = f"{entity_id}#v{next_version}"
        node = VersionedNode(
            entity_id=entity_id,
            version=next_version,
            created_at=self._next_tick(),
        )
        self.version_nodes[node_id] = node
        self.entity_versions[entity_id].append(node_id)
        self.nodes.add(entity_id)
        if not self._use_on_demand_ancestor:
            self._ancestors_by_node[node_id] = {node_id}
            self._min_dist_from_ancestor[node_id] = {node_id: 0}
        if observed_dt is not None:
            self._version_last_seen_ts[node_id] = observed_dt
            prev_entity_ts = self._entity_last_seen_ts.get(entity_id)
            if prev_entity_ts is None or observed_dt > prev_entity_ts:
                self._entity_last_seen_ts[entity_id] = observed_dt
        if self._detailed_graph_timers:
            self._new_version_node_time_seconds += time.perf_counter() - started
        return node_id

    def current_version_node(self, entity_id: str | None) -> str | None:
        if not entity_id:
            return None
        if self._detailed_graph_timers:
            started = time.perf_counter()
            try:
                python_value = self.current_version.get(entity_id)
                if self._native_graph_shadow_check_enabled:
                    self.flush_pending_native_graph_shadow()
                    self._native_graph_current_version_check_total += 1
                    native_value = self._native_backend.graph_current_version_node(entity_id)
                    if native_value != python_value:
                        self._native_graph_current_version_mismatch_total += 1
                return python_value
            finally:
                self._current_version_lookup_time_seconds += time.perf_counter() - started

        python_value = self.current_version.get(entity_id)
        if self._native_graph_shadow_check_enabled:
            self.flush_pending_native_graph_shadow()
            self._native_graph_current_version_check_total += 1
            native_value = self._native_backend.graph_current_version_node(entity_id)
            if native_value != python_value:
                self._native_graph_current_version_mismatch_total += 1
        return python_value

    def _ensure_entity(self, entity_id: str) -> str:
        cur = self.current_version.get(entity_id)
        if cur is not None:
            return cur
        node_id = self._new_version_node(entity_id)
        self.current_version[entity_id] = node_id
        return node_id

    def _link_version_edge(
        self,
        src_node: str,
        dst_node: str,
        event: Event,
        edge_type: EdgeType,
        relation: str,
        *,
        propagate_ancestor_delta: bool = True,
    ) -> None:
        version_nodes = self.version_nodes
        if self._detailed_graph_timers:
            node_meta_started = time.perf_counter()
            try:
                src_meta = version_nodes[src_node]
                dst_meta = version_nodes[dst_node]
            finally:
                self._node_meta_time_seconds += time.perf_counter() - node_meta_started
        else:
            src_meta = version_nodes[src_node]
            dst_meta = version_nodes[dst_node]
        if src_meta.created_at >= dst_meta.created_at:
            raise ValueError("Versioned DAG invariant violated: non-forward edge creation attempted")

        if self._detailed_graph_timers:
            typed_adjacency_started = time.perf_counter()
        if edge_type == EdgeType.DATA_FLOW:
            adj_data_flow = self.adj_data_flow
            rev_adj_data_flow = self.rev_adj_data_flow
            adj_data_flow[src_node].add(dst_node)
            rev_adj_data_flow[dst_node].add(src_node)
        elif edge_type == EdgeType.VERSION_TRANSITION:
            adj_version_transition = self.adj_version_transition
            rev_adj_version_transition = self.rev_adj_version_transition
            adj_version_transition[src_node].add(dst_node)
            rev_adj_version_transition[dst_node].add(src_node)
        else:
            raise ValueError(f"Unsupported edge_type: {edge_type}")
        if self._detailed_graph_timers:
            self._typed_adjacency_add_time_seconds += time.perf_counter() - typed_adjacency_started

        self._union_adj_dirty = True
        if self._detailed_graph_timers:
            runtime_edge_started = time.perf_counter()
        runtime_edge: RuntimeEdge | None = None
        if self._store_runtime_edges or self._edge_hooks:
            edge_id = self._edge_id_counter
            self._edge_id_counter += 1
            runtime_edge = RuntimeEdge(
                edge_id=edge_id,
                src=src_node,
                dst=dst_node,
                event_id=event.event_id,
                event_type=event.event_type,
                ts=event.ts,
                edge_type=edge_type,
                relation=relation,
            )
            self._append_runtime_edge(runtime_edge)
        else:
            self._runtime_edge_count += 1
        if self._detailed_graph_timers:
            self._runtime_edge_append_time_seconds += time.perf_counter() - runtime_edge_started
        if self.ancestor_index_mode == "incremental" and propagate_ancestor_delta:
            if self._detailed_graph_timers:
                ancestor_delta_started = time.perf_counter()
            self._propagate_ancestor_distance_delta(src_node, dst_node, edge_type)
            if self._detailed_graph_timers:
                self._ancestor_delta_propagation_time_seconds += time.perf_counter() - ancestor_delta_started
        elif self.ancestor_index_mode != "incremental":
            self._ancestor_index_dirty = True
        if self._edge_hooks:
            assert runtime_edge is not None
            emitted = self._materialize_runtime_edge(runtime_edge)
            if self._detailed_graph_timers:
                edge_hook_started = time.perf_counter()
            for hook in self._edge_hooks:
                hook(emitted)
            if self._detailed_graph_timers:
                self._edge_hook_time_seconds += time.perf_counter() - edge_hook_started

    def _link_prev_version_edge(self, prev_node: str, new_node: str, event: Event) -> None:
        if self._detailed_graph_timers:
            typed_adjacency_started = time.perf_counter()
        self.adj_version_transition[prev_node].add(new_node)
        self.rev_adj_version_transition[new_node].add(prev_node)
        if self._detailed_graph_timers:
            self._typed_adjacency_add_time_seconds += time.perf_counter() - typed_adjacency_started

        self._union_adj_dirty = True
        if self._detailed_graph_timers:
            runtime_edge_started = time.perf_counter()
        runtime_edge: RuntimeEdge | None = None
        if self._store_runtime_edges or self._edge_hooks:
            edge_id = self._edge_id_counter
            self._edge_id_counter += 1
            runtime_edge = RuntimeEdge(
                edge_id=edge_id,
                src=prev_node,
                dst=new_node,
                event_id=event.event_id,
                event_type=event.event_type,
                ts=event.ts,
                edge_type=EdgeType.VERSION_TRANSITION,
                relation="prev_version",
            )
            self._append_runtime_edge(runtime_edge)
        else:
            self._runtime_edge_count += 1
        if self._detailed_graph_timers:
            self._runtime_edge_append_time_seconds += time.perf_counter() - runtime_edge_started
        if self.ancestor_index_mode != "incremental":
            self._ancestor_index_dirty = True
        if self._edge_hooks:
            assert runtime_edge is not None
            emitted = self._materialize_runtime_edge(runtime_edge)
            if self._detailed_graph_timers:
                edge_hook_started = time.perf_counter()
            for hook in self._edge_hooks:
                hook(emitted)
            if self._detailed_graph_timers:
                self._edge_hook_time_seconds += time.perf_counter() - edge_hook_started

    def _mirror_native_graph_edge_fast(
        self,
        src_node: str,
        dst_node: str,
        event: Event,
        edge_type: EdgeType,
        relation: str,
    ) -> None:
        if not self._native_graph_skip_python_edge_indexes_enabled:
            if edge_type == EdgeType.VERSION_TRANSITION:
                self.adj_version_transition[src_node].add(dst_node)
                self.rev_adj_version_transition[dst_node].add(src_node)
            else:
                self.adj_data_flow[src_node].add(dst_node)
                self.rev_adj_data_flow[dst_node].add(src_node)
            self._union_adj_dirty = True

        runtime_edge: RuntimeEdge | None = None
        if self._store_runtime_edges or self._edge_hooks:
            edge_id = self._edge_id_counter
            self._edge_id_counter += 1
            runtime_edge = RuntimeEdge(
                edge_id=edge_id,
                src=src_node,
                dst=dst_node,
                event_id=event.event_id,
                event_type=event.event_type,
                ts=event.ts,
                edge_type=edge_type,
                relation=relation,
            )
            self._append_runtime_edge(runtime_edge)
        else:
            self._runtime_edge_count += 1

        if self._native_graph_query_primary_enabled:
            self._ancestor_index_dirty = True
        elif edge_type == EdgeType.DATA_FLOW:
            if self.ancestor_index_mode == "incremental":
                self._propagate_ancestor_distance_delta(src_node, dst_node, edge_type)
            else:
                self._ancestor_index_dirty = True
        elif self.ancestor_index_mode != "incremental":
            self._ancestor_index_dirty = True

        if self._edge_hooks:
            assert runtime_edge is not None
            emitted = self._materialize_runtime_edge(runtime_edge)
            for hook in self._edge_hooks:
                hook(emitted)

    def _inherit_zero_cost_ancestor_state(self, src_node: str, dst_node: str) -> None:
        if self._use_on_demand_ancestor:
            return
        src_dist = self._min_dist_from_ancestor.get(src_node)
        src_anc = self._ancestors_by_node.get(src_node)
        if not src_dist or not src_anc:
            return
        inherited_dist = dict(src_dist)
        inherited_dist[dst_node] = 0
        inherited_anc = set(src_anc)
        inherited_anc.add(dst_node)
        self._min_dist_from_ancestor[dst_node] = inherited_dist
        self._ancestors_by_node[dst_node] = inherited_anc
        self._apply_ancestor_entry_cap(dst_node)

    def _ensure_ancestor_index(self) -> None:
        if self._use_on_demand_ancestor:
            return
        if self.ancestor_index_mode == "incremental" and not self._ancestor_index_dirty:
            return
        if self.ancestor_index_mode == "lazy" and not self._ancestor_index_dirty:
            return
        self._rebuild_indexes_from_current_state()

    def _ensure_union_adjacency(self) -> None:
        if not self._union_adj_dirty:
            return
        self.adj = defaultdict(set)
        self.rev_adj = defaultdict(set)
        for src, nbrs in self.adj_data_flow.items():
            for dst in nbrs:
                self.adj[src].add(dst)
                self.rev_adj[dst].add(src)
        for src, nbrs in self.adj_version_transition.items():
            for dst in nbrs:
                self.adj[src].add(dst)
                self.rev_adj[dst].add(src)
        self._union_adj_dirty = False

    def _propagate_ancestor_distance_delta(self, src_node: str, dst_node: str, edge_type: EdgeType) -> None:
        if self._use_on_demand_ancestor:
            return
        edge_cost = self._edge_cost(edge_type)
        src_dist = self._min_dist_from_ancestor.get(src_node, {})
        if not src_dist:
            return

        # Queue items: (source, destination, edge_cost, delta_from_source)
        q: deque[tuple[str, str, int, dict[str, int]]] = deque([(src_node, dst_node, edge_cost, dict(src_dist))])
        while q:
            _src, cur_dst, cur_cost, delta = q.popleft()
            dst_dist = self._min_dist_from_ancestor.setdefault(cur_dst, {cur_dst: 0})
            dst_anc = self._ancestors_by_node.setdefault(cur_dst, {cur_dst})

            changed_delta: dict[str, int] = {}
            for anc, anc_to_src in delta.items():
                cand = int(anc_to_src) + int(cur_cost)
                prev = dst_dist.get(anc)
                if prev is None or cand < prev:
                    dst_dist[anc] = cand
                    dst_anc.add(anc)
                    changed_delta[anc] = cand

            if not changed_delta:
                continue

            self._apply_ancestor_entry_cap(cur_dst)

            for nxt, nxt_type in self._iter_neighbors(cur_dst):
                nxt_cost = self._edge_cost(nxt_type)
                q.append((cur_dst, nxt, nxt_cost, changed_delta))

    def _apply_ancestor_entry_cap(self, node_id: str) -> None:
        cap = int(self._ancestor_entry_cap)
        if cap <= 0:
            return
        dist = self._min_dist_from_ancestor.get(node_id)
        anc = self._ancestors_by_node.get(node_id)
        if not dist or not anc or len(dist) <= cap:
            return

        self_dist = dist.get(node_id, 0)
        # Keep the node itself + lowest-distance ancestors.
        items = sorted(dist.items(), key=lambda kv: (int(kv[1]), str(kv[0])))
        kept_pairs = items[: cap]
        kept_keys = {k for k, _ in kept_pairs}
        if node_id not in kept_keys:
            # Ensure self entry is retained.
            if kept_pairs:
                drop_key = kept_pairs[-1][0]
                kept_keys.discard(drop_key)
            kept_keys.add(node_id)

        self._min_dist_from_ancestor[node_id] = {k: (self_dist if k == node_id else int(dist[k])) for k in kept_keys}
        self._ancestors_by_node[node_id] = set(kept_keys)

    def ancestor_entry_counts(self) -> tuple[int, int]:
        ancestor_entries = sum(len(v) for v in self._ancestors_by_node.values())
        min_dist_entries = sum(len(v) for v in self._min_dist_from_ancestor.values())
        return int(ancestor_entries), int(min_dist_entries)

    def switch_to_on_demand_ancestor_mode(self) -> bool:
        if self._use_on_demand_ancestor:
            return False
        self._ancestors_by_node.clear()
        self._min_dist_from_ancestor.clear()
        self._path_factor_cache.clear()
        self._ancestor_index_dirty = False
        self._use_on_demand_ancestor = True
        self._ancestor_budget_switch_count += 1
        return True

    def maybe_switch_to_on_demand_ancestor_mode(self) -> bool:
        budget = int(self._ancestor_total_entry_budget)
        if budget <= 0 or self._use_on_demand_ancestor:
            return False
        self._ancestor_budget_check_events += 1
        if self._ancestor_budget_check_events < self._ancestor_budget_check_every:
            return False
        self._ancestor_budget_check_events = 0
        ancestor_entries, min_dist_entries = self.ancestor_entry_counts()
        if (ancestor_entries + min_dist_entries) <= budget:
            return False
        return self.switch_to_on_demand_ancestor_mode()

    def _bump_entity(
        self,
        entity_id: str,
        event: Event,
        *,
        event_dt: datetime | None = None,
        prev_node: str | None = None,
    ) -> str:
        prev = prev_node if prev_node is not None else self._ensure_entity(entity_id)
        if self._detailed_graph_timers:
            new_version_started = time.perf_counter()
        new_node = self._new_version_node(entity_id, observed_dt=event_dt)
        if self._detailed_graph_timers:
            self._bump_entity_new_version_time_seconds += time.perf_counter() - new_version_started
        self._inherit_zero_cost_ancestor_state(prev, new_node)
        self.current_version[entity_id] = new_node
        if self._detailed_graph_timers:
            prev_version_link_started = time.perf_counter()
        self._link_prev_version_edge(prev, new_node, event)
        if self._detailed_graph_timers:
            self._bump_entity_prev_version_link_time_seconds += time.perf_counter() - prev_version_link_started
        return new_node

    def _all_versions(self, entity_id: str) -> list[str]:
        return list(self.entity_versions.get(entity_id, []))

    def _resolve_query_nodes(self, token: str) -> list[str]:
        if token in self.version_nodes:
            return [token]
        if token in self.nodes:
            return self._all_versions(token)
        return []

    def _iter_neighbors(self, node_id: str) -> Iterable[tuple[str, EdgeType]]:
        for nxt in self.adj_data_flow.get(node_id, set()):
            yield nxt, EdgeType.DATA_FLOW
        for nxt in self.adj_version_transition.get(node_id, set()):
            yield nxt, EdgeType.VERSION_TRANSITION

    def _iter_prev(self, node_id: str) -> Iterable[str]:
        for prev in self.rev_adj_data_flow.get(node_id, set()):
            yield prev
        for prev in self.rev_adj_version_transition.get(node_id, set()):
            yield prev

    @staticmethod
    def _edge_cost(edge_type: EdgeType) -> int:
        return 0 if edge_type == EdgeType.VERSION_TRANSITION else 1

    def _bfs_desc_version(self, starts: list[str]) -> set[str]:
        if not starts:
            return set()
        seen: set[str] = set(starts)
        q: deque[str] = deque(starts)
        while q:
            cur = q.popleft()
            for nxt, _edge_type in self._iter_neighbors(cur):
                if nxt in seen:
                    continue
                seen.add(nxt)
                q.append(nxt)
        return seen

    def _bfs_anc_version(self, starts: list[str]) -> set[str]:
        if not starts:
            return set()
        seen: set[str] = set(starts)
        q: deque[str] = deque(starts)
        while q:
            cur = q.popleft()
            for prev in self._iter_prev(cur):
                if prev in seen:
                    continue
                seen.add(prev)
                q.append(prev)
        return seen

    def _shortest_version_path(self, src: str, dst: str) -> list[str] | None:
        starts = self._resolve_query_nodes(src)
        targets = set(self._resolve_query_nodes(dst))
        if not starts or not targets:
            return None

        q: deque[str] = deque(starts)
        parent: dict[str, str | None] = {s: None for s in starts}
        hit: str | None = None
        while q and hit is None:
            cur = q.popleft()
            if cur in targets:
                hit = cur
                break
            for nxt in self._iter_neighbors(cur):
                node = nxt[0]
                if node in parent:
                    continue
                parent[node] = cur
                q.append(node)

        if hit is None:
            return None

        out: list[str] = []
        cur: str | None = hit
        while cur is not None:
            out.append(cur)
            cur = parent.get(cur)
        out.reverse()
        return out

    def _shortest_version_distance(self, src: str, dst: str) -> int | None:
        starts = self._resolve_query_nodes(src)
        targets = set(self._resolve_query_nodes(dst))
        if not starts or not targets:
            return None
        best: int | None = None
        for t in targets:
            t_dist = self._min_dist_from_ancestor.get(t, {})
            for s in starts:
                d = t_dist.get(s)
                if d is None:
                    continue
                if best is None or int(d) < best:
                    best = int(d)
        return best

    def add_event(self, event: Event) -> dict[str, str] | None:
        """
        Add event-derived edges and return endpoint version-node ids.

        Return shape:
        {
          "flow_src_version": "<entity#vN>",
          "flow_dst_version": "<entity#vM>",
        }
        """
        if not event.subject or not event.object:
            return None
        if self._native_graph_write_primary_enabled and not event.is_memory_object:
            return self._add_event_native_write_primary(event)
        if self._native_graph_query_primary_enabled:
            self._native_graph_query_primary_enabled = False
            self._native_graph_skip_python_edge_indexes_enabled = False
        if self._native_graph_shadow_enabled:
            self._pending_native_graph_payloads.append(self._native_graph_payload_for_event(event))
        if not self._detailed_graph_timers:
            return self._add_event_fast(event)
        ensure_entity = self._ensure_entity
        bump_entity = self._bump_entity
        link_version_edge = self._link_version_edge
        register_semantic_edge = self._register_semantic_edge
        current_version = self.current_version
        entity_last_seen_ts = self._entity_last_seen_ts
        event_ts_parse_started = time.perf_counter()
        event_dt = event.parsed_ts if event.parsed_ts is not None else self._parse_ts(event.ts)
        self._event_ts_parse_time_seconds += time.perf_counter() - event_ts_parse_started
        event_semantic_extract_started = time.perf_counter() if self._detailed_graph_timers else 0.0
        semantic_relations = self._semantic_relations_for_event(event)
        if self._detailed_graph_timers:
            self._event_semantic_extract_time_seconds += time.perf_counter() - event_semantic_extract_started
        memory_transition: tuple[str, str] | None = None
        edges_linked_this_event = 0
        if event.is_memory_object:
            memory_sync_started = time.perf_counter()
            original_object = event.object
            synchronized_object, memory_transition = self._synchronize_memory_vma(
                event,
                semantic_relations=semantic_relations,
            )
            event.object = synchronized_object
            memory_semantic_rewrite_started = time.perf_counter()
            raw = event.raw if isinstance(event.raw, dict) else None
            cdr = raw.get("cdr") if isinstance(raw, dict) and isinstance(raw.get("cdr"), dict) else None
            relations = cdr.get("semantic_relations") if isinstance(cdr, dict) and isinstance(cdr.get("semantic_relations"), list) else None
            if relations is not None:
                for item in relations:
                    if not isinstance(item, dict):
                        continue
                    if item.get("dst") == original_object:
                        item["dst"] = synchronized_object
            if synchronized_object != original_object:
                semantic_relations = [
                    (relation, semantic_src, synchronized_object if semantic_dst == original_object else semantic_dst)
                    for relation, semantic_src, semantic_dst in semantic_relations
                ]
            self._memory_semantic_rewrite_time_seconds += time.perf_counter() - memory_semantic_rewrite_started
            self._memory_sync_time_seconds += time.perf_counter() - memory_sync_started
            self._events_with_memory_sync += 1

        flow_direction_started = time.perf_counter()
        src_entity, dst_entity = self._flow_direction(event)
        self._flow_direction_time_seconds += time.perf_counter() - flow_direction_started
        ensure_entity_started = time.perf_counter()
        ensure_entity(src_entity)
        ensure_entity(dst_entity)
        self._ensure_entity_time_seconds += time.perf_counter() - ensure_entity_started
        if event_dt is not None:
            last_seen_update_started = time.perf_counter()
            entity_last_seen_ts[src_entity] = event_dt
            entity_last_seen_ts[dst_entity] = event_dt
            self._entity_last_seen_update_time_seconds += time.perf_counter() - last_seen_update_started

        endpoint_resolve_started = time.perf_counter()
        pre_src = current_version[src_entity]
        pre_dst = current_version[dst_entity]
        self._event_endpoint_resolve_time_seconds += time.perf_counter() - endpoint_resolve_started

        changed_entities_started = time.perf_counter()
        changed_entities = self._entities_requiring_new_version(event)
        self._event_version_change_eval_time_seconds += time.perf_counter() - changed_entities_started
        # Enforce receiver-post-state modeling so all flow edges stay forward in version-time.
        changed_entities_finalize_started = time.perf_counter()
        if dst_entity not in changed_entities:
            changed_entities.add(dst_entity)
        self._changed_entities_total += len(changed_entities)
        self._max_changed_entities = max(self._max_changed_entities, len(changed_entities))
        self._changed_entities_finalize_time_seconds += time.perf_counter() - changed_entities_finalize_started
        self._changed_entities_time_seconds += time.perf_counter() - changed_entities_started

        post_by_entity: dict[str, str] = {}
        prev_snapshot_started = time.perf_counter()
        prev_by_entity = {entity_id: current_version[entity_id] for entity_id in changed_entities}
        self._prev_by_entity_snapshot_time_seconds += time.perf_counter() - prev_snapshot_started
        bump_entities_started = time.perf_counter()
        changed_entities_sort_started = time.perf_counter()
        changed_entities_sorted = sorted(changed_entities)
        self._changed_entities_sort_time_seconds += time.perf_counter() - changed_entities_sort_started
        for entity_id in changed_entities_sorted:
            post_by_entity[entity_id] = bump_entity(
                entity_id,
                event,
                event_dt=event_dt,
                prev_node=prev_by_entity[entity_id],
            )
            edges_linked_this_event += 1
        self._bump_entities_time_seconds += time.perf_counter() - bump_entities_started

        endpoint_resolve_started = time.perf_counter()
        flow_src = pre_src
        flow_dst = post_by_entity.get(dst_entity, pre_dst)
        self._event_endpoint_resolve_time_seconds += time.perf_counter() - endpoint_resolve_started
        flow_link_started = time.perf_counter()
        link_version_edge(
            flow_src,
            flow_dst,
            event,
            edge_type=EdgeType.DATA_FLOW,
            relation="flow",
        )
        edges_linked_this_event += 1
        self._flow_link_time_seconds += time.perf_counter() - flow_link_started
        if memory_transition is not None:
            memory_transition_link_started = time.perf_counter()
            previous_memory_entity, current_memory_entity = memory_transition
            previous_memory_node = ensure_entity(previous_memory_entity)
            current_memory_node = current_version[current_memory_entity]
            if previous_memory_node != current_memory_node:
                link_version_edge(
                    previous_memory_node,
                    current_memory_node,
                    event,
                    edge_type=EdgeType.VERSION_TRANSITION,
                    relation="vma_prev_version",
                )
                edges_linked_this_event += 1
            self._memory_transition_link_time_seconds += time.perf_counter() - memory_transition_link_started
        self._edges_linked_total += edges_linked_this_event
        self._max_edges_linked_in_event = max(self._max_edges_linked_in_event, edges_linked_this_event)
        path_factor_cache_clear_started = time.perf_counter()
        self._path_factor_cache.clear()
        self._path_factor_cache_clear_time_seconds += time.perf_counter() - path_factor_cache_clear_started

        # Process lineage relation for common-ancestor checks.
        if event.event_type_lower in {"proc_to_proc", "fork"} and self._is_process_node(event.subject) and self._is_process_node(event.object):
            process_parent_update_started = time.perf_counter()
            self.process_parents[event.object].add(event.subject)
            self._process_ancestor_cache.clear()
            self._process_parent_update_time_seconds += time.perf_counter() - process_parent_update_started
        if semantic_relations:
            semantic_register_started = time.perf_counter() if self._detailed_graph_timers else 0.0
            for relation, semantic_src, semantic_dst in semantic_relations:
                register_semantic_edge(relation, semantic_src, semantic_dst)
            if self._detailed_graph_timers:
                self._semantic_register_time_seconds += time.perf_counter() - semantic_register_started
        self.maybe_switch_to_on_demand_ancestor_mode()
        return_payload_started = time.perf_counter()
        payload = {
            "flow_src_version": flow_src,
            "flow_dst_version": flow_dst,
            "subject_node_id": current_version[event.subject],
            "object_node_id": current_version[event.object],
        }
        self._add_event_return_payload_time_seconds += time.perf_counter() - return_payload_started
        return payload

    def _add_event_fast(self, event: Event) -> dict[str, str] | None:
        ensure_entity = self._ensure_entity
        bump_entity = self._bump_entity
        link_version_edge = self._link_version_edge
        current_version = self.current_version

        event_dt = event.parsed_ts if event.parsed_ts is not None else self._parse_ts(event.ts)
        semantic_relations = self._semantic_relations_for_event(event)
        memory_transition: tuple[str, str] | None = None
        edges_linked_this_event = 0
        if event.is_memory_object:
            original_object = event.object
            synchronized_object, memory_transition = self._synchronize_memory_vma(
                event,
                semantic_relations=semantic_relations,
            )
            event.object = synchronized_object
            raw = event.raw if isinstance(event.raw, dict) else None
            cdr = raw.get("cdr") if isinstance(raw, dict) and isinstance(raw.get("cdr"), dict) else None
            relations = cdr.get("semantic_relations") if isinstance(cdr, dict) and isinstance(cdr.get("semantic_relations"), list) else None
            if relations is not None:
                for item in relations:
                    if isinstance(item, dict) and item.get("dst") == original_object:
                        item["dst"] = synchronized_object
            if synchronized_object != original_object:
                semantic_relations = [
                    (relation, semantic_src, synchronized_object if semantic_dst == original_object else semantic_dst)
                    for relation, semantic_src, semantic_dst in semantic_relations
                ]
            self._events_with_memory_sync += 1

        src_entity, dst_entity = self._flow_direction(event)
        ensure_entity(src_entity)
        ensure_entity(dst_entity)
        if event_dt is not None:
            self._entity_last_seen_ts[src_entity] = event_dt
            self._entity_last_seen_ts[dst_entity] = event_dt

        pre_src = current_version[src_entity]
        pre_dst = current_version[dst_entity]
        changed_entities = self._entities_requiring_new_version(event)
        if dst_entity not in changed_entities:
            changed_entities.add(dst_entity)
        changed_count = len(changed_entities)
        self._changed_entities_total += changed_count
        self._max_changed_entities = max(self._max_changed_entities, changed_count)

        if changed_count == 1:
            changed_entity = next(iter(changed_entities))
            changed_prev = current_version[changed_entity]
            changed_post = bump_entity(
                changed_entity,
                event,
                event_dt=event_dt,
                prev_node=changed_prev,
            )
            edges_linked_this_event += 1
            flow_dst = changed_post if changed_entity == dst_entity else pre_dst
        else:
            post_by_entity: dict[str, str] = {}
            prev_by_entity = {entity_id: current_version[entity_id] for entity_id in changed_entities}
            for entity_id in sorted(changed_entities):
                post_by_entity[entity_id] = bump_entity(
                    entity_id,
                    event,
                    event_dt=event_dt,
                    prev_node=prev_by_entity[entity_id],
                )
                edges_linked_this_event += 1
            flow_dst = post_by_entity.get(dst_entity, pre_dst)

        flow_src = pre_src
        link_version_edge(
            flow_src,
            flow_dst,
            event,
            edge_type=EdgeType.DATA_FLOW,
            relation="flow",
        )
        edges_linked_this_event += 1
        if memory_transition is not None:
            previous_memory_entity, current_memory_entity = memory_transition
            previous_memory_node = ensure_entity(previous_memory_entity)
            current_memory_node = current_version[current_memory_entity]
            if previous_memory_node != current_memory_node:
                link_version_edge(
                    previous_memory_node,
                    current_memory_node,
                    event,
                    edge_type=EdgeType.VERSION_TRANSITION,
                    relation="vma_prev_version",
                )
                edges_linked_this_event += 1

        self._edges_linked_total += edges_linked_this_event
        self._max_edges_linked_in_event = max(self._max_edges_linked_in_event, edges_linked_this_event)
        if self._path_factor_cache:
            self._path_factor_cache.clear()

        # Process lineage relation for common-ancestor checks.
        if event.event_type_lower in {"proc_to_proc", "fork"} and self._is_process_node(event.subject) and self._is_process_node(event.object):
            self.process_parents[event.object].add(event.subject)
            self._process_ancestor_cache.clear()
        if semantic_relations:
            for relation, semantic_src, semantic_dst in semantic_relations:
                self._register_semantic_edge(relation, semantic_src, semantic_dst)
        self.maybe_switch_to_on_demand_ancestor_mode()
        return {
            "flow_src_version": flow_src,
            "flow_dst_version": flow_dst,
            "subject_node_id": current_version[event.subject],
            "object_node_id": current_version[event.object],
        }

    def _add_event_native_write_primary(self, event: Event) -> dict[str, str] | None:
        payload = self._native_graph_payload_for_event(event)
        results = self._native_backend.apply_graph_payloads([payload])
        result = results[0] if results else None
        if not isinstance(result, dict):
            return None
        return self._apply_native_graph_result(event, result)

    def add_event_batch_native_write_primary(self, events: list[Event]) -> list[dict[str, str] | None] | None:
        if not self._native_graph_write_primary_enabled:
            return None
        if any(event.is_memory_object for event in events):
            return None
        payloads = [self._native_graph_payload_for_event(event) for event in events]
        if (
            self._native_graph_skip_python_edge_indexes_enabled
            and not self._store_runtime_edges
            and not self._edge_hooks
            and hasattr(self._native_backend, "apply_graph_payloads_compact")
        ):
            results = self._native_backend.apply_graph_payloads_compact(payloads)
        else:
            results = self._native_backend.apply_graph_payloads(payloads)
        if len(results) != len(events):
            return None
        out: list[dict[str, str] | None] = []
        for event, result in zip(events, results, strict=True):
            if not isinstance(result, dict):
                out.append(None)
                continue
            out.append(self._apply_native_graph_result(event, result))
        return out

    def _apply_native_graph_result(self, event: Event, result: dict) -> dict[str, str] | None:
        flow_src = result.get("flow_src_version")
        flow_dst = result.get("flow_dst_version")
        subject_node = result.get("subject_node_id")
        object_node = result.get("object_node_id")
        if not all(isinstance(value, str) and value for value in (flow_src, flow_dst, subject_node, object_node)):
            return None

        event_dt = event.parsed_ts if event.parsed_ts is not None else self._parse_ts(event.ts)
        semantic_relations = self._semantic_relations_for_event(event)
        created_nodes = result.get("created_version_nodes")
        if isinstance(created_nodes, list):
            for item in created_nodes:
                if not isinstance(item, (list, tuple)) or len(item) < 3:
                    continue
                node_id = str(item[0])
                entity_id = str(item[1])
                try:
                    version = int(item[2])
                except (TypeError, ValueError):
                    continue
                observed = bool(item[3]) if len(item) >= 4 else False
                if node_id not in self.version_nodes:
                    self.version_nodes[node_id] = VersionedNode(
                        entity_id=entity_id,
                        version=version,
                        created_at=self._next_tick(),
                    )
                    self.entity_versions[entity_id].append(node_id)
                    self.nodes.add(entity_id)
                    if self._native_graph_query_primary_enabled:
                        self._ancestor_index_dirty = True
                    elif not self._use_on_demand_ancestor:
                        self._ancestors_by_node[node_id] = {node_id}
                        self._min_dist_from_ancestor[node_id] = {node_id: 0}
                if self._version_counter[entity_id] < version:
                    self._version_counter[entity_id] = version
                if observed and event_dt is not None:
                    self._version_last_seen_ts[node_id] = event_dt
                    prev_entity_ts = self._entity_last_seen_ts.get(entity_id)
                    if prev_entity_ts is None or event_dt > prev_entity_ts:
                        self._entity_last_seen_ts[entity_id] = event_dt

        src_entity, dst_entity = self._flow_direction(event)
        if event_dt is not None:
            self._entity_last_seen_ts[src_entity] = event_dt
            self._entity_last_seen_ts[dst_entity] = event_dt
        if event.subject:
            self.current_version[event.subject] = subject_node
        if event.object:
            self.current_version[event.object] = object_node
        if dst_entity:
            self.current_version[dst_entity] = str(flow_dst)

        edges_linked_this_event = 0
        created_edges = result.get("created_edges")
        if isinstance(created_edges, list):
            for item in created_edges:
                if not isinstance(item, (list, tuple)) or len(item) < 4:
                    continue
                src_node = str(item[0])
                dst_node = str(item[1])
                edge_type_raw = str(item[2])
                relation = str(item[3])
                edge_type = EdgeType.VERSION_TRANSITION if edge_type_raw == "version_transition" else EdgeType.DATA_FLOW
                if edge_type == EdgeType.VERSION_TRANSITION and not self._native_graph_query_primary_enabled:
                    self._inherit_zero_cost_ancestor_state(src_node, dst_node)
                self._mirror_native_graph_edge_fast(src_node, dst_node, event, edge_type, relation)
                edges_linked_this_event += 1
        elif self._native_graph_skip_python_edge_indexes_enabled and not self._store_runtime_edges and not self._edge_hooks:
            try:
                compact_edge_count = int(result.get("created_edge_count", 0))
            except (TypeError, ValueError):
                compact_edge_count = 0
            if compact_edge_count > 0:
                self._runtime_edge_count += compact_edge_count
                self._ancestor_index_dirty = True
                edges_linked_this_event += compact_edge_count
        self._edges_linked_total += edges_linked_this_event
        self._max_edges_linked_in_event = max(self._max_edges_linked_in_event, edges_linked_this_event)
        if self._path_factor_cache:
            self._path_factor_cache.clear()

        if event.event_type_lower in {"proc_to_proc", "fork"} and self._is_process_node(event.subject) and self._is_process_node(event.object):
            self.process_parents[event.object].add(event.subject)
            self._process_ancestor_cache.clear()
        if semantic_relations:
            for relation, semantic_src, semantic_dst in semantic_relations:
                self._register_semantic_edge(relation, semantic_src, semantic_dst)
        self.maybe_switch_to_on_demand_ancestor_mode()
        return {
            "flow_src_version": str(flow_src),
            "flow_dst_version": str(flow_dst),
            "subject_node_id": str(subject_node),
            "object_node_id": str(object_node),
        }

    def nodes_on_shortest_version_path(self, src: str, dst: str) -> set[str]:
        version_path = self._shortest_version_path(src, dst)
        if version_path is None:
            return set()
        return set(version_path)

    def exact_mac_nodes(self, src: str, dst: str) -> set[str]:
        return set(self.ac_min(src, dst))

    def prune_stale_orphaned(
        self,
        *,
        watermark_ts: str | None,
        retention_seconds: int,
        protected_entities: set[str] | None = None,
        protected_version_nodes: set[str] | None = None,
        max_version_nodes: int = 0,
        max_edges: int = 0,
        cap_low_watermark_ratio: float = 1.0,
    ) -> dict[str, int]:
        protected_entity_set = set(protected_entities or set())
        protected_version_set = set(protected_version_nodes or set())
        native_preview = None
        if self._native_graph_shadow_check_enabled:
            self.flush_pending_native_graph_shadow()
            self._native_graph_prune_preview_check_total += 1
            native_preview = self._native_backend.graph_prune_preview(
                watermark_ts=watermark_ts,
                retention_seconds=retention_seconds,
                protected_entities=protected_entity_set,
                protected_version_nodes=protected_version_set,
                max_version_nodes=max_version_nodes,
                max_edges=max_edges,
                cap_low_watermark_ratio=cap_low_watermark_ratio,
            )

        watermark = self._parse_ts(watermark_ts)
        if watermark is None or retention_seconds < 0:
            result = {"entities_removed": 0, "version_nodes_removed": 0, "edges_removed": 0}
            if native_preview is not None and any(int(native_preview.get(key, 0)) != int(result.get(key, 0)) for key in result):
                self._native_graph_prune_preview_mismatch_total += 1
            return result
        if self._native_graph_shadow_enabled:
            self.flush_pending_native_graph_shadow()
            native_apply = self._native_backend.graph_prune_apply(
                watermark_ts=watermark_ts,
                retention_seconds=retention_seconds,
                protected_entities=protected_entity_set,
                protected_version_nodes=protected_version_set,
                max_version_nodes=max_version_nodes,
                max_edges=max_edges,
                cap_low_watermark_ratio=cap_low_watermark_ratio,
            )
            result = self._apply_prune_removals(set(native_apply.get("removed_version_nodes", [])))
            if native_preview is not None and any(
                int(native_preview.get(key, 0)) != int(result.get(key, 0))
                for key in ("entities_removed", "version_nodes_removed", "edges_removed")
            ):
                self._native_graph_prune_preview_mismatch_total += 1
            return result

        cutoff = watermark - timedelta(seconds=int(retention_seconds))

        incident_edge_counts_by_version = self._incident_edge_counts_by_version()

        removable_version_nodes: set[str] = set()
        eligible_versions: list[tuple[datetime, str]] = []
        current_nodes_by_entity = dict(self.current_version)
        for entity_id in list(self.nodes):
            version_ids = list(self.entity_versions.get(entity_id, []))
            if not version_ids:
                continue
            current_node_id = current_nodes_by_entity.get(entity_id)
            for node_id in version_ids:
                if node_id in protected_version_set:
                    continue
                if node_id == current_node_id and entity_id in protected_entity_set:
                    continue
                version_ts = self._version_last_seen_ts.get(node_id)
                if version_ts is None:
                    version_ts = self._entity_last_seen_ts.get(entity_id)
                if version_ts is None:
                    continue
                eligible_versions.append((version_ts, node_id))
                if version_ts <= cutoff:
                    removable_version_nodes.add(node_id)

        current_version_nodes = len(self.version_nodes)
        current_edges = self.edge_count
        removable_version_estimate = len(removable_version_nodes)
        removable_edge_estimate = sum(incident_edge_counts_by_version.get(node_id, 0) for node_id in removable_version_nodes)
        low_watermark_ratio = min(1.0, max(0.0, float(cap_low_watermark_ratio)))
        target_version_nodes = max_version_nodes
        target_edges = max_edges
        if max_version_nodes > 0 and current_version_nodes > max_version_nodes:
            target_version_nodes = max(1, math.ceil(max_version_nodes * low_watermark_ratio))
        if max_edges > 0 and current_edges > max_edges:
            target_edges = max(1, math.ceil(max_edges * low_watermark_ratio))

        if max_version_nodes > 0 or max_edges > 0:
            eligible_versions.sort(key=lambda item: (item[0], item[1]))
            for _version_ts, node_id in eligible_versions:
                projected_version_nodes = current_version_nodes - removable_version_estimate
                projected_edges = current_edges - removable_edge_estimate
                version_ok = target_version_nodes <= 0 or projected_version_nodes <= target_version_nodes
                edge_ok = target_edges <= 0 or projected_edges <= target_edges
                if version_ok and edge_ok:
                    break
                if node_id in removable_version_nodes:
                    continue
                removable_version_nodes.add(node_id)
                removable_version_estimate += 1
                removable_edge_estimate += incident_edge_counts_by_version.get(node_id, 0)

        if not removable_version_nodes:
            result = {"entities_removed": 0, "version_nodes_removed": 0, "edges_removed": 0}
            if native_preview is not None and any(int(native_preview.get(key, 0)) != int(result.get(key, 0)) for key in result):
                self._native_graph_prune_preview_mismatch_total += 1
            return result

        result = self._apply_prune_removals(removable_version_nodes)
        if native_preview is not None and any(int(native_preview.get(key, 0)) != int(result.get(key, 0)) for key in ("entities_removed", "version_nodes_removed", "edges_removed")):
            self._native_graph_prune_preview_mismatch_total += 1
        return result

    def _apply_prune_removals(self, removable_version_nodes: set[str]) -> dict[str, int]:
        if not removable_version_nodes:
            return {"entities_removed": 0, "version_nodes_removed": 0, "edges_removed": 0}

        old_edge_count = self.edge_count
        old_semantic_count = len(self.semantic_relations)
        if self._store_runtime_edges:
            kept_runtime_edges: list[RuntimeEdge] = []
            for edge in self.runtime_edges:
                if edge.src in removable_version_nodes or edge.dst in removable_version_nodes:
                    continue
                kept_runtime_edges.append(edge)
            self.runtime_edges = kept_runtime_edges
            self._runtime_edge_count = len(self.runtime_edges)
        else:
            self._remove_pruned_nodes_from_typed_adjacency(removable_version_nodes)
        for node_id in removable_version_nodes:
            self.version_nodes.pop(node_id, None)
            self._ancestors_by_node.pop(node_id, None)
            self._min_dist_from_ancestor.pop(node_id, None)
            self._version_last_seen_ts.pop(node_id, None)

        removable_entities: set[str] = set()
        for entity_id in list(self.nodes):
            old_versions = list(self.entity_versions.get(entity_id, []))
            if not old_versions:
                removable_entities.add(entity_id)
                continue
            remaining_versions = [node_id for node_id in old_versions if node_id not in removable_version_nodes]
            if not remaining_versions:
                removable_entities.add(entity_id)
                self.entity_versions.pop(entity_id, None)
                self.current_version.pop(entity_id, None)
                self._version_counter.pop(entity_id, None)
                self._entity_last_seen_ts.pop(entity_id, None)
                self.process_parents.pop(entity_id, None)
                self._memory_vma_current_entity.pop(self._memory_base_key(entity_id) or "", None)
                continue
            self.entity_versions[entity_id] = remaining_versions
            current_node_id = self.current_version.get(entity_id)
            if current_node_id not in self.version_nodes:
                self.current_version[entity_id] = remaining_versions[-1]
            latest_seen = None
            for node_id in reversed(remaining_versions):
                latest_seen = self._version_last_seen_ts.get(node_id)
                if latest_seen is not None:
                    break
            if latest_seen is not None:
                self._entity_last_seen_ts[entity_id] = latest_seen

        for entity_id in removable_entities:
            self.nodes.discard(entity_id)

        self.semantic_relations = [
            (relation, src_entity, dst_entity)
            for relation, src_entity, dst_entity in self.semantic_relations
            if src_entity in self.nodes and dst_entity in self.nodes
        ]

        self._process_ancestor_cache.clear()
        self._path_factor_cache.clear()
        if self._store_runtime_edges:
            self._rebuild_adjacency_only_from_current_state()
        else:
            self._rebuild_union_adjacency_from_typed()
            self._rebuild_semantic_adjacency()
        self._remove_pruned_nodes_from_indexes(removable_version_nodes)
        removed_entities_payload = set(removable_entities)
        removed_versions_payload = set(removable_version_nodes)
        for hook in self._prune_hooks:
            hook(removed_entities_payload, removed_versions_payload)
        result = {
            "entities_removed": len(removable_entities),
            "version_nodes_removed": len(removable_version_nodes),
            "edges_removed": old_edge_count - self.edge_count,
            "semantic_edges_removed": old_semantic_count - len(self.semantic_relations),
        }
        return result

    def _incident_edge_counts_by_version(self) -> dict[str, int]:
        incident_edge_counts_by_version: dict[str, int] = defaultdict(int)
        if self._store_runtime_edges:
            for edge in self.runtime_edges:
                incident_edge_counts_by_version[edge.src] += 1
                if edge.dst != edge.src:
                    incident_edge_counts_by_version[edge.dst] += 1
            return incident_edge_counts_by_version
        for adjacency in (self.adj_data_flow, self.adj_version_transition):
            for src, nbrs in adjacency.items():
                incident_edge_counts_by_version[src] += len(nbrs)
                for dst in nbrs:
                    if dst != src:
                        incident_edge_counts_by_version[dst] += 1
        return incident_edge_counts_by_version

    @staticmethod
    def _filter_forward_adjacency(
        adjacency: dict[str, set[str]],
        removed: set[str],
    ) -> tuple[dict[str, set[str]], int]:
        kept_adjacency: dict[str, set[str]] = defaultdict(set)
        removed_edges = 0
        for src, nbrs in adjacency.items():
            if src in removed:
                removed_edges += len(nbrs)
                continue
            kept = {dst for dst in nbrs if dst not in removed}
            removed_edges += len(nbrs) - len(kept)
            if kept:
                kept_adjacency[src] = kept
        return kept_adjacency, removed_edges

    @staticmethod
    def _reverse_adjacency(adjacency: dict[str, set[str]]) -> dict[str, set[str]]:
        reverse: dict[str, set[str]] = defaultdict(set)
        for src, nbrs in adjacency.items():
            for dst in nbrs:
                reverse[dst].add(src)
        return reverse

    def _remove_pruned_nodes_from_typed_adjacency(self, removed: set[str]) -> None:
        self.adj_data_flow, data_removed = self._filter_forward_adjacency(self.adj_data_flow, removed)
        self.adj_version_transition, version_removed = self._filter_forward_adjacency(
            self.adj_version_transition,
            removed,
        )
        self.rev_adj_data_flow = self._reverse_adjacency(self.adj_data_flow)
        self.rev_adj_version_transition = self._reverse_adjacency(self.adj_version_transition)
        self._runtime_edge_count = max(0, self._runtime_edge_count - data_removed - version_removed)

    def _rebuild_union_adjacency_from_typed(self) -> None:
        self.adj = defaultdict(set)
        self.rev_adj = defaultdict(set)
        for adjacency in (self.adj_data_flow, self.adj_version_transition):
            for src, nbrs in adjacency.items():
                for dst in nbrs:
                    if src not in self.version_nodes or dst not in self.version_nodes:
                        continue
                    self.adj[src].add(dst)
                    self.rev_adj[dst].add(src)
        self._union_adj_dirty = False

    def _rebuild_semantic_adjacency(self) -> None:
        self.semantic_adj = defaultdict(lambda: defaultdict(set))
        self.semantic_rev_adj = defaultdict(lambda: defaultdict(set))
        for relation, src_entity, dst_entity in self.semantic_relations:
            src_node = self.current_version_node(src_entity)
            dst_node = self.current_version_node(dst_entity)
            if not src_node or not dst_node:
                continue
            self.semantic_adj[relation][src_node].add(dst_node)
            self.semantic_rev_adj[relation][dst_node].add(src_node)

    def _rebuild_adjacency_only_from_current_state(self) -> None:
        if not self._store_runtime_edges:
            self._rebuild_union_adjacency_from_typed()
            self._rebuild_semantic_adjacency()
            return
        self.adj = defaultdict(set)
        self.rev_adj = defaultdict(set)
        self.adj_data_flow = defaultdict(set)
        self.rev_adj_data_flow = defaultdict(set)
        self.adj_version_transition = defaultdict(set)
        self.rev_adj_version_transition = defaultdict(set)
        self.semantic_adj = defaultdict(lambda: defaultdict(set))
        self.semantic_rev_adj = defaultdict(lambda: defaultdict(set))
        for edge in self.runtime_edges:
            if edge.src not in self.version_nodes or edge.dst not in self.version_nodes:
                continue
            if edge.edge_type == EdgeType.DATA_FLOW:
                self.adj_data_flow[edge.src].add(edge.dst)
                self.rev_adj_data_flow[edge.dst].add(edge.src)
            else:
                self.adj_version_transition[edge.src].add(edge.dst)
                self.rev_adj_version_transition[edge.dst].add(edge.src)
            self.adj[edge.src].add(edge.dst)
            self.rev_adj[edge.dst].add(edge.src)
        for relation, src_entity, dst_entity in self.semantic_relations:
            src_node = self.current_version_node(src_entity)
            dst_node = self.current_version_node(dst_entity)
            if not src_node or not dst_node:
                continue
            self.semantic_adj[relation][src_node].add(dst_node)
            self.semantic_rev_adj[relation][dst_node].add(src_node)
        self._union_adj_dirty = False

    def _remove_pruned_nodes_from_indexes(self, removed_version_nodes: set[str]) -> None:
        if not removed_version_nodes:
            return
        removed = set(removed_version_nodes)
        for node_id in removed:
            self._ancestors_by_node.pop(node_id, None)
            self._min_dist_from_ancestor.pop(node_id, None)

        for node_id, anc_set in list(self._ancestors_by_node.items()):
            if anc_set.isdisjoint(removed):
                continue
            anc_set.difference_update(removed)
            anc_set.add(node_id)
            self._ancestors_by_node[node_id] = anc_set

        for node_id, dist in list(self._min_dist_from_ancestor.items()):
            removed_keys = removed.intersection(dist)
            if removed_keys:
                for rid in removed_keys:
                    dist.pop(rid, None)
                dist[node_id] = min(dist.get(node_id, 0), 0)
                self._min_dist_from_ancestor[node_id] = dist
                self._apply_ancestor_entry_cap(node_id)

        # Keep indexes usable without immediate full rebuild.
        self._ancestor_index_dirty = False

    def _rebuild_indexes_from_current_state(self) -> None:
        data_flow_edges: list[tuple[str, str]] | None = None
        version_transition_edges: list[tuple[str, str]] | None = None
        if not self._store_runtime_edges:
            data_flow_edges = [
                (src, dst)
                for src, nbrs in self.adj_data_flow.items()
                for dst in nbrs
                if src in self.version_nodes and dst in self.version_nodes
            ]
            version_transition_edges = [
                (src, dst)
                for src, nbrs in self.adj_version_transition.items()
                for dst in nbrs
                if src in self.version_nodes and dst in self.version_nodes
            ]
        self.adj = defaultdict(set)
        self.rev_adj = defaultdict(set)
        self.adj_data_flow = defaultdict(set)
        self.rev_adj_data_flow = defaultdict(set)
        self.adj_version_transition = defaultdict(set)
        self.rev_adj_version_transition = defaultdict(set)
        self.semantic_adj = defaultdict(lambda: defaultdict(set))
        self.semantic_rev_adj = defaultdict(lambda: defaultdict(set))
        self._ancestors_by_node = {}
        self._min_dist_from_ancestor = {}
        if not self._use_on_demand_ancestor:
            for node_id in self.version_nodes:
                self._ancestors_by_node[node_id] = {node_id}
                self._min_dist_from_ancestor[node_id] = {node_id: 0}
        if self._store_runtime_edges:
            for edge in self.runtime_edges:
                if edge.src not in self.version_nodes or edge.dst not in self.version_nodes:
                    continue
                if edge.edge_type == EdgeType.DATA_FLOW:
                    self.adj_data_flow[edge.src].add(edge.dst)
                    self.rev_adj_data_flow[edge.dst].add(edge.src)
                else:
                    self.adj_version_transition[edge.src].add(edge.dst)
                    self.rev_adj_version_transition[edge.dst].add(edge.src)
                self.adj[edge.src].add(edge.dst)
                self.rev_adj[edge.dst].add(edge.src)
        else:
            for src, dst in data_flow_edges or []:
                self.adj_data_flow[src].add(dst)
                self.rev_adj_data_flow[dst].add(src)
                self.adj[src].add(dst)
                self.rev_adj[dst].add(src)
            for src, dst in version_transition_edges or []:
                self.adj_version_transition[src].add(dst)
                self.rev_adj_version_transition[dst].add(src)
                self.adj[src].add(dst)
                self.rev_adj[dst].add(src)
            self._runtime_edge_count = len(data_flow_edges or []) + len(version_transition_edges or [])
        if not self._use_on_demand_ancestor:
            if self._store_runtime_edges:
                for edge in self.runtime_edges:
                    if edge.src not in self.version_nodes or edge.dst not in self.version_nodes:
                        continue
                    self._propagate_ancestor_distance_delta(edge.src, edge.dst, edge.edge_type)
            else:
                for src, dst in data_flow_edges or []:
                    self._propagate_ancestor_distance_delta(src, dst, EdgeType.DATA_FLOW)
                for src, dst in version_transition_edges or []:
                    self._propagate_ancestor_distance_delta(src, dst, EdgeType.VERSION_TRANSITION)
        for relation, src_entity, dst_entity in self.semantic_relations:
            src_node = self.current_version_node(src_entity)
            dst_node = self.current_version_node(dst_entity)
            if not src_node or not dst_node:
                continue
            self.semantic_adj[relation][src_node].add(dst_node)
            self.semantic_rev_adj[relation][dst_node].add(src_node)
        self._ancestor_index_dirty = False
        self._union_adj_dirty = False

    def add_events(self, events: Iterable[Event]) -> None:
        for event in events:
            self.add_event(event)

    def has_path(self, src: str, dst: str) -> bool:
        if self._native_graph_query_primary_enabled:
            value = self._native_backend.graph_has_path(src, dst)
            if value is not None:
                return bool(value)
        return self.path(src, dst) is not None

    def has_path_fast(self, src: str, dst: str) -> bool:
        """
        Fast reachability check using cached ancestor index.

        This avoids shortest-path BFS when only connectivity is needed.
        """
        if self._native_graph_query_primary_enabled:
            value = self._native_backend.graph_has_path(src, dst)
            if value is not None:
                return bool(value)
        if src == dst:
            return True
        src_nodes = set(self._resolve_query_nodes(src))
        dst_nodes = set(self._resolve_query_nodes(dst))
        if not src_nodes or not dst_nodes:
            return False
        if self._use_on_demand_ancestor:
            return self._has_path_between_version_nodes(src_nodes, dst_nodes)
        self._ensure_ancestor_index()
        for d in dst_nodes:
            d_ancs = self._ancestors_by_node.get(d, set())
            if not d_ancs.isdisjoint(src_nodes):
                return True
        return False

    def has_any_path_fast(self, src_entities: Iterable[str], dst_entities: Iterable[str]) -> bool:
        """
        Batched fast reachability check.

        Returns True when any src -> any dst path exists.
        """
        src_nodes: set[str] = set()
        for src in src_entities:
            if not src:
                continue
            src_nodes.update(self._resolve_query_nodes(src))
        if not src_nodes:
            return False
        dst_nodes: set[str] = set()
        for dst in dst_entities:
            if not dst:
                continue
            dst_nodes.update(self._resolve_query_nodes(dst))
        if not dst_nodes:
            return False
        if self._use_on_demand_ancestor:
            return self._has_path_between_version_nodes(src_nodes, dst_nodes)
        self._ensure_ancestor_index()
        for d in dst_nodes:
            d_ancs = self._ancestors_by_node.get(d, set())
            if not d_ancs.isdisjoint(src_nodes):
                return True
        return False

    def _has_path_between_version_nodes(self, src_nodes: set[str], dst_nodes: set[str]) -> bool:
        if not src_nodes or not dst_nodes:
            return False
        q: deque[str] = deque(src_nodes)
        seen: set[str] = set(src_nodes)
        while q:
            cur = q.popleft()
            if cur in dst_nodes:
                return True
            for nxt, _edge_type in self._iter_neighbors(cur):
                if nxt in seen:
                    continue
                seen.add(nxt)
                q.append(nxt)
        return False

    def _all_ancestors_for_nodes(self, nodes: list[str]) -> set[str]:
        if not nodes:
            return set()
        return self._bfs_anc_version(nodes)

    def descendants(self, node: str) -> set[str]:
        """Entity-level reachability projection from all versions of entity `node`."""
        if node not in self.nodes:
            return set()
        version_seen = self._bfs_desc_version(self._all_versions(node))
        return {self._node_entity(v) for v in version_seen}

    def ancestors(self, node: str) -> set[str]:
        """Entity-level reverse reachability projection to all versions of entity `node`."""
        if node not in self.nodes:
            return set()
        version_seen = self._bfs_anc_version(self._all_versions(node))
        return {self._node_entity(v) for v in version_seen}

    def shortest_path_len(self, src: str, dst: str) -> int | None:
        """
        Return shortest directed path length between entity ids over versioned DAG.

        - If no src -> dst path exists, returns None.
        - If src == dst and the node exists, returns 0.
        """
        if self._native_graph_query_primary_enabled:
            return self._native_backend.graph_shortest_path_len(src, dst)
        if src == dst:
            return 0 if src in self.nodes or src in self.version_nodes else None
        if self._use_on_demand_ancestor:
            return self._shortest_version_distance_ondemand(src, dst)
        self._ensure_ancestor_index()
        return self._shortest_version_distance(src, dst)

    def _shortest_version_distance_ondemand(self, src: str, dst: str) -> int | None:
        starts = self._resolve_query_nodes(src)
        targets = set(self._resolve_query_nodes(dst))
        if not starts or not targets:
            return None
        dist: dict[str, int] = {}
        dq: deque[str] = deque()
        for s in starts:
            dist[s] = 0
            dq.appendleft(s)
        while dq:
            cur = dq.popleft()
            cur_d = dist[cur]
            if cur in targets:
                return cur_d
            for nxt, edge_type in self._iter_neighbors(cur):
                w = self._edge_cost(edge_type)
                cand = cur_d + w
                prev = dist.get(nxt)
                if prev is None or cand < prev:
                    dist[nxt] = cand
                    if w == 0:
                        dq.appendleft(nxt)
                    else:
                        dq.append(nxt)
        return None

    def attenuation(self, distance: int) -> float:
        """Paper-style distance attenuation over weighted DAG distance."""
        d = max(0, int(distance))
        return 1.0 / (1.0 + float(d))

    def ac(self, x: str, y: str) -> set[str]:
        """AC(x,y): set of common ancestors over resolved version nodes."""
        x_nodes = self._resolve_query_nodes(x)
        y_nodes = self._resolve_query_nodes(y)
        if not x_nodes or not y_nodes:
            return set()
        if self._use_on_demand_ancestor:
            anc_x = self._all_ancestors_for_nodes(x_nodes)
            anc_y = self._all_ancestors_for_nodes(y_nodes)
            return anc_x & anc_y
        self._ensure_ancestor_index()
        anc_x: set[str] = set()
        anc_y: set[str] = set()
        for xn in x_nodes:
            anc_x |= self._ancestors_by_node.get(xn, set())
        for yn in y_nodes:
            anc_y |= self._ancestors_by_node.get(yn, set())
        return anc_x & anc_y

    def ac_min(self, x: str, y: str) -> set[str]:
        """
        AC_min(x,y): common ancestors that are not ancestors of another common ancestor.
        """
        common = self.ac(x, y)
        if not common:
            return set()

        if self._use_on_demand_ancestor:
            result = set(common)
            for b in common:
                strict_ancestors = self._bfs_anc_version([b]) - {b}
                result.difference_update(strict_ancestors)
            return result

        if self.ac_min_method == "pairwise":
            result: set[str] = set()
            for a in common:
                is_min = True
                for b in common:
                    if a == b:
                        continue
                    if a in self._ancestors_by_node.get(b, set()):
                        is_min = False
                        break
                if is_min:
                    result.add(a)
            return result

        if self._use_native_acmin:
            try:
                return _acmin_native.ac_min_setdiff(common, self._ancestors_by_node)
            except Exception:
                # Fallback to Python path on any native error.
                pass

        result = set(common)
        for b in common:
            strict_ancestors = self._ancestors_by_node.get(b, set()) - {b}
            result.difference_update(strict_ancestors)
        return result

    def minimum_ancestral_cover_size(self, src: str, dst: str) -> int | None:
        return self.exact_mac_size(src, dst)

    def exact_mac_size(self, src: str, dst: str) -> int | None:
        if self._native_graph_query_primary_enabled:
            return self._native_backend.graph_ac_min_size(src, dst)
        if not self._use_on_demand_ancestor:
            self._ensure_ancestor_index()
        if src in self.version_nodes or dst in self.version_nodes:
            cover = self.ac_min(src, dst)
            if not cover:
                return None
            return len(cover)
        if not self.has_path_fast(src, dst):
            return None
        cover = self.ac_min(src, dst)
        if not cover:
            return None
        return len(cover)

    def dependency_strength(self, src: str, dst: str) -> float:
        """
        Backward-compatible alias derived from exact MAC size.
        """
        if self._native_graph_query_primary_enabled:
            value = self._native_backend.graph_dependency_strength(src, dst)
            if value is not None:
                return float(value)
        self._ensure_ancestor_index()
        mac_size = self.exact_mac_size(src, dst)
        if mac_size is None or mac_size <= 0:
            return 0.0
        return 1.0 / float(mac_size)

    @staticmethod
    def _is_process_node(node: str | None) -> bool:
        if not node:
            return False
        return node.split(":", 1)[0].lower() in {"proc", "proc_guid", "proc_pid"}

    @staticmethod
    def _memory_base_key(entity_id: str | None) -> str | None:
        if not entity_id or not entity_id.startswith("mem:"):
            return None
        parts = entity_id.split(":")
        if len(parts) < 4:
            return None
        return ":".join(parts[:3])

    @staticmethod
    def _memory_entity_with_version(base_key: str, version: int) -> str:
        return f"{base_key}:{version}"

    def _synchronize_memory_vma(
        self,
        event: Event,
        *,
        semantic_relations: list[tuple[str, str, str]] | None = None,
    ) -> tuple[str | None, tuple[str, str] | None]:
        if not event.object or not event.object.startswith("mem:"):
            return event.object, None
        base_key = self._memory_base_key(event.object)
        if base_key is None:
            return event.object, None
        relations = {relation for relation, _src, _dst in (semantic_relations or [])}
        current_entity = self._memory_vma_current_entity.get(base_key)
        if {"make_mem_exec", "protect_memory_exec"} & relations:
            next_version = 1
            if current_entity is not None:
                try:
                    next_version = int(current_entity.rsplit(":", 1)[1]) + 1
                except ValueError:
                    next_version = 1
            next_entity = self._memory_entity_with_version(base_key, next_version)
            self._memory_vma_current_entity[base_key] = next_entity
            if current_entity is None:
                return next_entity, None
            return next_entity, (current_entity, next_entity)
        if current_entity is None:
            current_entity = self._memory_entity_with_version(base_key, 1)
            self._memory_vma_current_entity[base_key] = current_entity
        return current_entity, None

    def _process_ancestors(self, process_node: str) -> set[str]:
        if process_node in self._process_ancestor_cache:
            return self._process_ancestor_cache[process_node]

        ancestors: set[str] = {process_node}
        q: deque[str] = deque([process_node])
        while q:
            cur = q.popleft()
            for parent in self.process_parents.get(cur, set()):
                if parent in ancestors:
                    continue
                ancestors.add(parent)
                q.append(parent)
        self._process_ancestor_cache[process_node] = ancestors
        return ancestors

    def _has_common_ancestor(self, process_a: str, process_b: str) -> bool:
        return bool(self._process_ancestors(process_a) & self._process_ancestors(process_b))

    def _paper_path_factor_map(self, src: str) -> dict[str, float]:
        """
        Paper-faithful incremental propagation (MVP):
        - pf(src, src) = 1
        - transition u -> v:
            * if v is non-process: no increment
            * if v is process and src/v share common ancestor: no increment
            * else increment by 1
        - multi-path case uses min accumulated value.
        """
        if src not in self.nodes:
            return {}

        # Dijkstra on non-negative edge costs (0/1) to realize min over multiple flows.
        import heapq

        starts = self._all_versions(src)
        best: dict[str, float] = {}
        heap: list[tuple[float, str]] = []
        for s in starts:
            best[s] = 1.0
            heap.append((1.0, s))
        heapq.heapify(heap)

        while heap:
            cur_pf, cur = heapq.heappop(heap)
            if cur_pf > best.get(cur, float("inf")):
                continue

            for nxt, edge_type in self._iter_neighbors(cur):
                inc = 0.0
                nxt_entity = self._node_entity(nxt)
                if edge_type == EdgeType.DATA_FLOW and self._is_process_node(nxt_entity):
                    if not (self._is_process_node(src) and self._has_common_ancestor(src, nxt_entity)):
                        inc = 1.0
                cand = cur_pf + inc
                if cand < best.get(nxt, float("inf")):
                    best[nxt] = cand
                    heapq.heappush(heap, (cand, nxt))
        out: dict[str, float] = {}
        for node_id, pf in best.items():
            entity = self._node_entity(node_id)
            prev = out.get(entity)
            if prev is None or pf < prev:
                out[entity] = pf
        return out

    def path_factor_legacy_mac(self, src: str, dst: str) -> float:
        """
        Legacy B5/B6 approximation retained for compatibility experiments.
        """
        cut_size = self.min_vertex_cut_size(src, dst)
        if cut_size is None:
            return 0.0
        return 1.0 / (1.0 + max(cut_size, 1))

    def min_vertex_cut_size(self, src: str, dst: str) -> int | None:
        """
        Return minimum number of intermediate vertices needed to disconnect src -> dst.

        - Directed cut, src/dst are excluded from removable vertices.
        - If no src -> dst path exists, returns None.
        """
        if not self.has_path(src, dst):
            return None
        if src == dst:
            return 0

        sub_nodes = self.descendants(src) & self.ancestors(dst)
        if src not in sub_nodes or dst not in sub_nodes:
            return None
        nodes = list(sub_nodes)
        inf = float("inf")
        entity_adj = self._entity_adjacency()

        capacity: dict[str, dict[str, float]] = defaultdict(dict)

        def add_edge(u: str, v: str, cap: float) -> None:
            capacity[u][v] = capacity[u].get(v, 0.0) + cap
            capacity[v].setdefault(u, 0.0)

        # Node splitting: vin -> vout with vertex capacity (1 for intermediates, inf for src/dst).
        for v in nodes:
            vin = f"{v}#in"
            vout = f"{v}#out"
            node_cap = inf if v in {src, dst} else 1.0
            add_edge(vin, vout, node_cap)

        # Original directed edge u -> v becomes u_out -> v_in with infinite capacity.
        for u in nodes:
            nbrs = entity_adj.get(u, set())
            for v in nbrs:
                if v not in sub_nodes:
                    continue
                add_edge(f"{u}#out", f"{v}#in", inf)

        source = f"{src}#out"
        sink = f"{dst}#in"

        # Edmonds-Karp max-flow for unit/infinite capacities on small/medium graphs.
        flow = 0.0
        while True:
            parent: dict[str, str | None] = {source: None}
            q: deque[str] = deque([source])
            while q and sink not in parent:
                cur = q.popleft()
                for nxt, cap in capacity[cur].items():
                    if cap > 0 and nxt not in parent:
                        parent[nxt] = cur
                        q.append(nxt)

            if sink not in parent:
                break

            path_cap = inf
            v = sink
            while parent[v] is not None:
                u = parent[v]
                path_cap = min(path_cap, capacity[u][v])
                v = u

            v = sink
            while parent[v] is not None:
                u = parent[v]
                capacity[u][v] -= path_cap
                capacity[v][u] += path_cap
                v = u

            flow += path_cap

        if flow == inf:
            # If only src/dst (non-removable) can cut, treat as strongest controllability.
            return 0
        return int(flow)

    def path_factor(self, src: str, dst: str) -> float | None:
        """
        Unified path-factor definition: exact |MAC|.
        """
        if self._native_graph_query_primary_enabled:
            return self._native_backend.graph_path_factor(src, dst)
        self._ensure_ancestor_index()
        mac_size = self.exact_mac_size(src, dst)
        if mac_size is None:
            return None
        return float(mac_size)

    def path_factor_for_edge(self, src: str, dst: str) -> float | None:
        """
        Return path_factor normalized for graph_path edge serialization.

        - Unreachable is normalized to None.
        """
        return self.path_factor(src, dst)

    def path_factors_for_edges(self, pairs: list[tuple[str, str]]) -> list[float | None]:
        if self._native_graph_query_primary_enabled:
            return self._native_backend.graph_path_factors(pairs)
        return [self.path_factor(src, dst) for src, dst in pairs]

    def path(self, src: str, dst: str) -> list[str] | None:
        """Return one shortest path from src to dst if it exists."""
        if src not in self.nodes or dst not in self.nodes:
            return None
        if src == dst:
            return [src]

        version_path = self._shortest_version_path(src, dst)
        if version_path is None:
            return None

        projected: list[str] = []
        for node_id in version_path:
            entity = self._node_entity(node_id)
            if not projected or projected[-1] != entity:
                projected.append(entity)
        return projected

    def _entity_adjacency(self) -> dict[str, set[str]]:
        adj: dict[str, set[str]] = defaultdict(set)
        for u, nbrs in self.adj_data_flow.items():
            src_entity = self._node_entity(u)
            for v in nbrs:
                dst_entity = self._node_entity(v)
                if src_entity == dst_entity:
                    continue
                adj[src_entity].add(dst_entity)
        return adj

    def has_semantic_path(self, src: str, dst: str, relations: set[str] | None = None) -> bool:
        starts = self._resolve_query_nodes(src)
        targets = set(self._resolve_query_nodes(dst))
        if not starts or not targets:
            return False
        relation_set = {canonical_relation(r) for r in (relations or set())}
        q: deque[str] = deque(starts)
        seen: set[str] = set(starts)
        while q:
            cur = q.popleft()
            if cur in targets:
                return True
            for nxt in self.adj_version_transition.get(cur, set()):
                if nxt not in seen:
                    seen.add(nxt)
                    q.append(nxt)
            for relation, rel_adj in self.semantic_adj.items():
                if relation_set and canonical_relation(relation) not in relation_set:
                    continue
                for nxt in rel_adj.get(cur, set()):
                    if nxt in seen:
                        continue
                    seen.add(nxt)
                    q.append(nxt)
        return False

    def is_dag(self) -> bool:
        """Check acyclicity of the internal versioned graph."""
        try:
            self.topological_sort_version_nodes()
            return True
        except ValueError:
            return False

    def topological_sort_version_nodes(self) -> list[str]:
        self._ensure_union_adjacency()
        indeg: dict[str, int] = {nid: 0 for nid in self.version_nodes}
        for src, nbrs in self.adj.items():
            _ = src
            for dst in nbrs:
                indeg[dst] = indeg.get(dst, 0) + 1
        q: deque[str] = deque([nid for nid, d in indeg.items() if d == 0])
        out: list[str] = []
        while q:
            cur = q.popleft()
            out.append(cur)
            for nxt in self.adj.get(cur, set()):
                indeg[nxt] -= 1
                if indeg[nxt] == 0:
                    q.append(nxt)
        if len(out) != len(indeg):
            raise ValueError("Versioned provenance graph contains a cycle")
        return out
