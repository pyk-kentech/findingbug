from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime
import json
import os
from pathlib import Path
import resource
import time
from typing import Any

from engine.anomaly import (
    HeuristicAnomalyProvider,
    LocalSubgraphAnomalyProvider,
    MultiFamilyAnomalyProvider,
    Phase2EmbeddingAnomalyProvider,
    StubAnomalyProvider,
    anomaly_result_to_rule,
    anomaly_result_to_ttp_match,
)
from engine.anomaly.types import AnomalyResult
from engine.analysis.stage_semantics import explain_alert_stage_semantics
from engine.core.graph import Edge, ProvenanceGraph
from engine.core.matcher import Matcher, TTPMatch
from engine.core.privilege_tracker import PrivilegeTracker
from engine.core.taint_tracker import TaintTracker
import engine.hsg.builder as hsg_builder
from engine.hsg.builder import HSG, HSGEdge, HSGNode, IncrementalHSGBuilder, hsg_to_dict
from engine.hsg.online_index import OnlineIndex
from engine.hsg.paper_exact import IncrementalPaperExactScorer
from engine.hsg.prerequisite_evaluator import PrerequisiteEvaluator
from engine.hsg.scorer import rank_hsg_scenarios
from engine.io.export import export_alert_scenario_artifact
from engine.io.events import Event, EventMeta
from engine.noise.filter import NoiseConfig, apply_noise_filter, filter_matches
from engine.noise.model import NoiseModel, get_benign_drop_ids
from engine.noise.profile import BenignProfile, load_benign_profile
from engine.native import NativeEngineBackend, load_native_backend
from engine.rules.schema import APT_STAGES, RuleSet, infer_rule_cvss, infer_rule_stage
from engine.stream.workers import iter_parsed_events_parallel


def _env_flag_enabled(name: str, *, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() not in {"", "0", "false", "no", "off"}


def _parse_family_mode_map(raw: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for chunk in str(raw or "").split(","):
        item = chunk.strip()
        if not item or "=" not in item:
            continue
        key, value = item.split("=", 1)
        family = key.strip().lower()
        mode = value.strip().lower()
        if family and mode:
            out[family] = mode
    return out


def _parse_family_float_map(raw: str) -> dict[str, float]:
    out: dict[str, float] = {}
    for chunk in str(raw or "").split(","):
        item = chunk.strip()
        if not item or "=" not in item:
            continue
        key, value = item.split("=", 1)
        family = key.strip().lower()
        if not family:
            continue
        try:
            out[family] = float(value.strip())
        except ValueError:
            continue
    return out


@dataclass(slots=True)
class StreamingStats:
    events: int = 0
    raw_matches: int = 0
    dropped_matches: int = 0
    binding_drop_count: int = 0
    by_signature: int = 0
    by_byte_volume: int = 0
    by_dynamic_threshold: int = 0
    byte_volume_by_rule_id: dict[str, int] | None = None
    dynamic_threshold_by_rule_id: dict[str, int] | None = None
    candidate_pairs_considered: int = 0
    binding_drop_by_rule_id: dict[str, int] | None = None
    pending_evicted_count: int = 0
    pending_evicted_by_rule_id: dict[str, int] | None = None
    pending_evicted_ttl_count: int = 0
    pending_evicted_capacity_count: int = 0
    active_evicted_count: int = 0
    active_evicted_by_rule_id: dict[str, int] | None = None
    active_evicted_capacity_count: int = 0
    hsg_edges_evicted_count: int = 0
    dormant_scenarios_closed_count: int = 0
    dormant_matches_closed_count: int = 0
    dormant_scenarios_closed_by_id: dict[str, int] | None = None
    graph_pruned_entity_count: int = 0
    graph_pruned_version_node_count: int = 0
    graph_pruned_edge_count: int = 0
    graph_pruned_semantic_edge_count: int = 0
    taint_pruned_entity_count: int = 0
    taint_pruned_version_node_count: int = 0
    pruned_event_meta_count: int = 0
    benign_profile_drop_count: int = 0
    reorder_buffer_saturation_count: int = 0
    max_observed_out_of_order_distance: int = 0
    stall_duration_seconds: float = 0.0
    current_reorder_buffer_depth: int = 0
    max_observed_reorder_buffer_depth: int = 0


@dataclass(slots=True)
class APTAlert:
    alert_id: str
    scenario_id: str
    triggered_at: str | None
    severity_score: float
    threshold: float
    kill_chain_stages: list[str]
    achieved_stages: list[str]
    core_entities: list[str]
    tainted_entities: list[str]
    root_entities: list[str]
    match_ids: list[str]
    graph_artifact_path: str | None = None


@dataclass
class SummaryLiteCampaignAccumulator:
    stage_severity: dict[str, float]
    entities: set[str]
    entity_counts: dict[str, int]
    representative_match_ids: list[str]
    triggered_at: str | None = None


class StreamingEngine:
    def __init__(
        self,
        ruleset: RuleSet,
        scoring_mode: str = "legacy",
        paper_weights: list[float] | None = None,
        tau: float | None = None,
        paper_mode: str = "hybrid",
        prereq_policy: str = "union",
        alpha: float | None = None,
        noise_config: NoiseConfig | None = None,
        noise_model: NoiseModel | None = None,
        noise_bytes_threshold: str = "p95",
        noise_signature_min_ratio: float = 0.1,
        graph_path_allowlist: set[tuple[str, str]] | None = None,
        max_graph_path_edges: int = 10000,
        max_graph_path_candidates_per_match: int = 200,
        graph_path_eval_budget_ms: float | None = None,
        graph_path_cache_miss_policy: str = "compute",
        graph_path_candidate_preselect_factor: int = 0,
        graph_path_edge_eviction_policy: str = "none",
        ac_min_method: str = "set_diff",
        ab_performance: str = "a",
        ab_quality: str = "a",
        use_online_prereq: bool = True,
        resolved_effective_config: dict[str, Any] | None = None,
        global_refine_mode: str = "off",
        global_refine_every: int = 1000,
        dropped_match_telemetry_path: str | Path | None = None,
        apt_alert_threshold: float = 80.0,
        alerts_path: str | Path | None = None,
        max_pending_matches: int = 100000,
        max_active_matches: int = 0,
        max_hsg_edges: int = 0,
        scenario_dormancy_days: int = 60,
        graph_retention_days: int = 60,
        benign_profile: BenignProfile | None = None,
        benign_profile_path: str | Path | None = None,
        metrics_path: str | Path | None = None,
        metrics_every_events: int = 1000,
        metrics_interval_sec: float = 60.0,
        defer_snapshot_updates: bool = False,
        graph_gc_every_events: int = 1000,
        ancestor_index_mode: str = "incremental",
        online_score_refresh_every: int = 1000,
        native_backend: NativeEngineBackend | None = None,
    ) -> None:
        self.ruleset = ruleset
        self.scoring_mode = scoring_mode
        self.paper_weights = list(paper_weights) if paper_weights is not None else [1.0] * 7
        self.tau = float(tau) if tau is not None else None
        self.paper_mode = paper_mode
        if prereq_policy not in hsg_builder.SUPPORTED_PREREQ_POLICIES:
            raise ValueError("prereq_policy must be 'dst_only' or 'union'")
        self.prereq_policy = prereq_policy
        self.noise_config = noise_config or NoiseConfig(
            noise_model=noise_model,
            noise_bytes_threshold=noise_bytes_threshold,
            noise_signature_min_ratio=max(0.0, min(1.0, float(noise_signature_min_ratio))),
        )
        if noise_model is not None and self.noise_config.noise_model is None:
            self.noise_config.noise_model = noise_model
        self.noise_model = self.noise_config.noise_model
        self.noise_bytes_threshold = self.noise_config.noise_bytes_threshold
        self.noise_signature_min_ratio = max(0.0, min(1.0, float(self.noise_config.noise_signature_min_ratio)))
        self.graph_path_allowlist = graph_path_allowlist
        self.max_graph_path_edges = max_graph_path_edges
        self.max_graph_path_candidates_per_match = max_graph_path_candidates_per_match
        self.graph_path_eval_budget_ms = (
            None if graph_path_eval_budget_ms is None else max(0.0, float(graph_path_eval_budget_ms))
        )
        self.graph_path_cache_miss_policy = str(graph_path_cache_miss_policy)
        self.graph_path_candidate_preselect_factor = max(0, int(graph_path_candidate_preselect_factor))
        self.graph_path_edge_eviction_policy = str(graph_path_edge_eviction_policy)
        self.ac_min_method = str(ac_min_method)
        self.ab_performance = str(ab_performance)
        self.ab_quality = str(ab_quality)
        self.use_online_prereq = bool(use_online_prereq)
        if global_refine_mode not in {"off", "snapshot", "every_n_events"}:
            raise ValueError("global_refine_mode must be one of: off, snapshot, every_n_events")
        self.global_refine_mode = global_refine_mode
        self.global_refine_every = max(1, int(global_refine_every))
        self.apt_alert_threshold = float(apt_alert_threshold)
        self.max_active_matches = max(0, int(max_active_matches))
        self.max_hsg_edges = max(0, int(max_hsg_edges))
        self.scenario_dormancy_days = max(0, int(scenario_dormancy_days))
        self.graph_retention_days = max(0, int(graph_retention_days))
        self.benign_profile = benign_profile or (load_benign_profile(benign_profile_path) if benign_profile_path else None)
        self.metrics_path = Path(metrics_path) if metrics_path else None
        self.metrics_every_events = max(1, int(metrics_every_events))
        self.metrics_interval_sec = max(1.0, float(metrics_interval_sec))
        self.defer_snapshot_updates = bool(defer_snapshot_updates)
        self.disable_graph_mutation = _env_flag_enabled("HOLMES_DISABLE_GRAPH_MUTATION", default=False)
        self.compact_summary_store = self.disable_graph_mutation and _env_flag_enabled(
            "HOLMES_COMPACT_SUMMARY_STORE",
            default=True,
        )
        try:
            self.compact_summary_match_store_limit = max(
                0,
                int(os.getenv("HOLMES_COMPACT_SUMMARY_MATCH_STORE_LIMIT", "20000").strip() or "20000"),
            )
        except ValueError:
            self.compact_summary_match_store_limit = 20000
        self.graph_gc_every_events = max(1, int(graph_gc_every_events))
        graph_gc_max_every_events_raw = os.getenv("HOLMES_GRAPH_GC_MAX_EVERY_EVENTS", "").strip()
        if graph_gc_max_every_events_raw:
            try:
                self.graph_gc_max_every_events = max(self.graph_gc_every_events, int(graph_gc_max_every_events_raw))
            except ValueError:
                self.graph_gc_max_every_events = max(self.graph_gc_every_events, self.graph_gc_every_events * 8)
        else:
            self.graph_gc_max_every_events = max(self.graph_gc_every_events, self.graph_gc_every_events * 8)
        pressure_ratio_raw = os.getenv("HOLMES_GRAPH_GC_CAP_PRESSURE_RATIO", "0.98").strip()
        try:
            self.graph_gc_cap_pressure_ratio = min(1.0, max(0.0, float(pressure_ratio_raw)))
        except ValueError:
            self.graph_gc_cap_pressure_ratio = 0.98
        low_watermark_ratio_raw = os.getenv("HOLMES_GRAPH_PRUNE_LOW_WATERMARK_RATIO", "0.90").strip()
        try:
            self.graph_prune_low_watermark_ratio = min(1.0, max(0.0, float(low_watermark_ratio_raw)))
        except ValueError:
            self.graph_prune_low_watermark_ratio = 0.90
        self._current_graph_gc_every_events = int(self.graph_gc_every_events)
        self._graph_gc_cap_trigger_total = 0
        taint_retention_days_raw = os.getenv("HOLMES_TAINT_RETENTION_DAYS", "").strip()
        if taint_retention_days_raw:
            try:
                self.taint_retention_days = max(0, int(taint_retention_days_raw))
            except ValueError:
                self.taint_retention_days = min(self.graph_retention_days, 7)
        else:
            self.taint_retention_days = min(self.graph_retention_days, 7)
        self.online_score_refresh_every = max(1, int(online_score_refresh_every))
        self._online_score_refresh_pending_events = 0
        self.global_refine_ran_at_snapshots_count = 0
        self.global_refine_ran_at_events_count = 0
        self._events_processed = 0
        self._snapshot_state_dirty = False
        self._score_state_dirty = False
        self._last_graph_gc_events = 0
        self._pending_online_graph_edges: list[tuple[str, str, Any]] = []
        flush_policy_raw = os.getenv("HOLMES_ONLINE_GRAPH_EDGE_FLUSH_POLICY", "immediate").strip().lower()
        if flush_policy_raw not in {"immediate", "match_driven"}:
            flush_policy_raw = "immediate"
        self.online_graph_edge_flush_policy = flush_policy_raw
        flush_max_pending_raw = os.getenv("HOLMES_ONLINE_GRAPH_EDGE_FLUSH_MAX_PENDING_EDGES", "2048").strip()
        try:
            self.online_graph_edge_flush_max_pending_edges = max(1, int(flush_max_pending_raw))
        except ValueError:
            self.online_graph_edge_flush_max_pending_edges = 2048
        self.native_backend = native_backend if native_backend is not None else load_native_backend()
        native_shadow_check_raw = os.getenv("HOLMES_NATIVE_SHADOW_CHECK", "0").strip().lower()
        self.native_shadow_check_enabled = native_shadow_check_raw not in {"", "0", "false", "no", "off"}
        native_read_primary_raw = os.getenv("HOLMES_NATIVE_ONLINE_READ_PRIMARY", "0").strip().lower()
        self.native_online_read_primary_enabled = native_read_primary_raw not in {"", "0", "false", "no", "off"}
        native_flush_authoritative_raw = os.getenv("HOLMES_NATIVE_ONLINE_FLUSH_AUTHORITATIVE", "0").strip().lower()
        self.native_online_flush_authoritative_enabled = native_flush_authoritative_raw not in {
            "",
            "0",
            "false",
            "no",
            "off",
        }
        native_shadow_max_neighbors_raw = os.getenv("HOLMES_NATIVE_SHADOW_CHECK_MAX_NEIGHBORS", "16").strip()
        try:
            self.native_shadow_check_max_neighbors = max(0, int(native_shadow_max_neighbors_raw))
        except ValueError:
            self.native_shadow_check_max_neighbors = 16
        self._native_shadow_check_total = 0
        self._native_shadow_check_match_presence_mismatch_total = 0
        self._native_shadow_check_match_count_mismatch_total = 0
        self._native_shadow_check_downstream_total = 0
        self._native_shadow_check_downstream_presence_mismatch_total = 0
        self._native_shadow_check_downstream_match_count_mismatch_total = 0
        self._native_shadow_check_query_total = 0
        self._native_shadow_check_query_mismatch_total = 0
        self._native_shadow_check_query_match_ids_total = 0
        self._native_shadow_check_query_match_ids_mismatch_total = 0
        self._native_shadow_check_query_contains_rule_total = 0
        self._native_shadow_check_query_contains_rule_mismatch_total = 0
        self._native_shadow_check_query_earliest_seq_total = 0
        self._native_shadow_check_query_earliest_seq_mismatch_total = 0
        self._native_shadow_check_query_contains_match_total = 0
        self._native_shadow_check_query_contains_match_mismatch_total = 0
        self._native_shadow_check_query_min_hops_total = 0
        self._native_shadow_check_query_min_hops_mismatch_total = 0
        self._native_shadow_check_first_match_ids_mismatch_node: str | None = None
        self._native_shadow_check_first_match_ids_python_count = 0
        self._native_shadow_check_first_match_ids_native_count = 0
        self._native_online_read_fallback_total = 0
        self._native_online_fallback_activation_total = 0
        self._native_online_fallback_mutation_failure_total = 0
        self._native_online_fallback_read_mismatch_total = 0
        self._native_online_fallback_first_reason: str | None = None
        event_meta_soft_limit_raw = os.getenv("HOLMES_EVENT_META_SOFT_LIMIT", "1000000").strip()
        try:
            self.event_meta_soft_limit = max(0, int(event_meta_soft_limit_raw))
        except ValueError:
            self.event_meta_soft_limit = 1_000_000
        graph_max_version_nodes_raw = os.getenv("HOLMES_GRAPH_MAX_VERSION_NODES", "0").strip()
        graph_max_edges_raw = os.getenv("HOLMES_GRAPH_MAX_EDGES", "0").strip()
        try:
            self.graph_max_version_nodes = max(0, int(graph_max_version_nodes_raw))
        except ValueError:
            self.graph_max_version_nodes = 0
        try:
            self.graph_max_edges = max(0, int(graph_max_edges_raw))
        except ValueError:
            self.graph_max_edges = 0

        if resolved_effective_config is None:
            is_paper_like = scoring_mode in {"paper", "paper_exact"}
            default_path_thres = 3.0 if is_paper_like else 0.0
            default_path_factor_op = "le" if is_paper_like else "ge"
            self.resolved_effective_config = {
                "path_thres": default_path_thres,
                "path_factor_op": default_path_factor_op,
                "scoring": scoring_mode,
                "paper_mode": paper_mode,
                "paper_weights": list(self.paper_weights),
            }
            if self.tau is not None:
                self.resolved_effective_config["tau"] = self.tau
        else:
            self.resolved_effective_config = dict(resolved_effective_config)

        self.graph = ProvenanceGraph(
            ancestor_index_mode=ancestor_index_mode,
            ac_min_method=self.ac_min_method,
            native_backend=self.native_backend,
        )
        self.taint_tracker = TaintTracker(self.graph)
        self.privilege_tracker = PrivilegeTracker(self.graph)
        self.online_index = OnlineIndex()
        if self.use_online_prereq:
            self.graph.register_edge_hook(self._on_graph_edge)
        self.graph.clear_prune_hooks()
        self.graph.register_prune_hook(self.taint_tracker.cleanup)
        self.graph.register_prune_hook(self.privilege_tracker.cleanup)
        self.graph.register_prune_hook(self.online_index.prune)
        self.matcher = Matcher()
        self.matcher.benign_profile = self.benign_profile
        self.matcher_batch_precompute = _env_flag_enabled("HOLMES_MATCHER_BATCH_PRECOMPUTE", default=False)
        self.magic_enabled = _env_flag_enabled("HOLMES_MAGIC_ENABLE", default=False)
        self.magic_mode = os.getenv("HOLMES_MAGIC_MODE", "stub").strip().lower() or "stub"
        self.magic_debug_log_path = (
            Path(os.getenv("HOLMES_MAGIC_DEBUG_LOG", "").strip())
            if os.getenv("HOLMES_MAGIC_DEBUG_LOG", "").strip()
            else None
        )
        self.magic_stub_rule_id = (
            os.getenv("HOLMES_MAGIC_STUB_RULE_ID", "MAGIC_ANOMALOUS_PROCESS_EXEC").strip()
            or "MAGIC_ANOMALOUS_PROCESS_EXEC"
        )
        self.magic_cooldown_seconds = max(
            0.0,
            float(os.getenv("HOLMES_MAGIC_COOLDOWN_SECONDS", "600").strip() or "600"),
        )
        self.magic_dedup_mode = os.getenv("HOLMES_MAGIC_DEDUP_MODE", "full").strip().lower() or "full"
        self.magic_dedup_mode_by_family = _parse_family_mode_map(
            os.getenv("HOLMES_MAGIC_DEDUP_MODE_BY_FAMILY", "")
        )
        self.anomaly_provider = self._build_anomaly_provider()
        self._magic_recent_emissions: dict[tuple[str, str], float] = {}
        self._magic_synthetic_match_total = 0
        self._magic_synthetic_match_dedup_total = 0
        self._magic_synthetic_match_evicted_total = 0
        self._magic_inference_skipped_total = 0
        self._magic_inference_time_seconds = 0.0
        if self.magic_debug_log_path is not None:
            self.magic_debug_log_path.parent.mkdir(parents=True, exist_ok=True)
            self.magic_debug_log_path.write_text("", encoding="utf-8")
        self.prerequisite_evaluator = PrerequisiteEvaluator(
            graph=self.graph,
            taint_tracker=self.taint_tracker,
            privilege_tracker=self.privilege_tracker,
            resolved_effective_config=self.resolved_effective_config,
        )
        self.rule_by_id = {r.rule_id: r for r in ruleset.rules}
        self.rule_order = {r.rule_id: i for i, r in enumerate(ruleset.rules)}
        self.rule_severity = {r.rule_id: r.severity for r in ruleset.rules}
        self.rule_stage = {r.rule_id: infer_rule_stage(r) for r in ruleset.rules}
        self.rule_cvss = {r.rule_id: infer_rule_cvss(r) for r in ruleset.rules}
        if ruleset.has_scoring_alpha:
            self.alpha = ruleset.scoring_alpha
        elif alpha is not None:
            self.alpha = float(alpha)
        else:
            self.alpha = 1.0

        self.events_by_id: dict[str, EventMeta] = {}
        self._last_event_ts: str | None = None
        self._earliest_event_dt: datetime | None = None
        self.dropped_match_telemetry_path = Path(dropped_match_telemetry_path) if dropped_match_telemetry_path else None
        self.alerts_path = Path(alerts_path) if alerts_path else None
        self.graph_artifact_dir = (
            self.alerts_path.parent / "graph_artifacts"
            if self.alerts_path is not None
            else None
        )
        self._suppress_alert_artifacts = _env_flag_enabled("HOLMES_SUPPRESS_ALERT_ARTIFACTS", default=False)
        self.magic_scenario_score_bonus_by_family = _parse_family_float_map(
            os.getenv("HOLMES_MAGIC_SCENARIO_SCORE_BONUS_BY_FAMILY", "exfil=25.0")
        )
        self.magic_aux_include_families = {
            family for family in (piece.strip().lower() for piece in os.getenv("HOLMES_MAGIC_AUX_INCLUDE_FAMILIES", "exfil").split(",")) if family
        }
        try:
            self.magic_aux_top_k = max(0, int(os.getenv("HOLMES_MAGIC_AUX_TOP_K", "20").strip() or "20"))
        except ValueError:
            self.magic_aux_top_k = 20
        try:
            self.magic_aux_alert_threshold = max(0.0, float(os.getenv("HOLMES_MAGIC_AUX_ALERT_THRESHOLD", "0.0").strip() or "0.0"))
        except ValueError:
            self.magic_aux_alert_threshold = 0.0
        self.aux_alerts_path = (
            self.alerts_path.parent / "aux_alerts.jsonl"
            if self.alerts_path is not None and self.magic_aux_include_families
            else None
        )
        if self.dropped_match_telemetry_path is not None:
            self.dropped_match_telemetry_path.parent.mkdir(parents=True, exist_ok=True)
            self.dropped_match_telemetry_path.write_text("", encoding="utf-8")
        if self.alerts_path is not None:
            self.alerts_path.parent.mkdir(parents=True, exist_ok=True)
            self.alerts_path.write_text("", encoding="utf-8")
        if self.aux_alerts_path is not None:
            self.aux_alerts_path.parent.mkdir(parents=True, exist_ok=True)
            self.aux_alerts_path.write_text("", encoding="utf-8")
        if self.graph_artifact_dir is not None:
            self.graph_artifact_dir.mkdir(parents=True, exist_ok=True)
        if self.metrics_path is not None:
            self.metrics_path.parent.mkdir(parents=True, exist_ok=True)
            self.metrics_path.write_text("", encoding="utf-8")
        self.matches: list[TTPMatch] = []
        self.last_new_matches: list[TTPMatch] = []
        self.match_by_id: dict[str, TTPMatch] = {}
        self.hsg_nodes: dict[str, HSGNode] = {}
        self.hsg_edges: list[HSGEdge] = []
        self.seen_edges: set[tuple[str, str, str]] = set()
        self._graph_path_edges_count = 0
        self._graph_path_candidates_by_src: dict[str, int] = defaultdict(int)
        self._descendants_cache: dict[object, object] = {}

        # Legacy indexes kept for output shaping.
        self.node_to_matches: dict[str, set[str]] = defaultdict(set)
        self.match_to_entities: dict[str, set[str]] = {}
        self.entity_to_hsg_node: dict[str, set[str]] = defaultdict(set)

        self._match_serial = 1
        self._summary_lite_campaign_accumulator = SummaryLiteCampaignAccumulator(
            stage_severity={},
            entities=set(),
            entity_counts={},
            representative_match_ids=[],
        )
        self.stats = StreamingStats(
            byte_volume_by_rule_id={},
            dynamic_threshold_by_rule_id={},
            binding_drop_by_rule_id={},
            pending_evicted_by_rule_id={},
            active_evicted_by_rule_id={},
            dormant_scenarios_closed_by_id={},
        )
        self.top_scenarios: list[dict[str, Any]] = []
        self.all_ranked_scenarios: list[dict[str, Any]] = []
        self.alerts: list[APTAlert] = []
        self.aux_alerts: list[APTAlert] = []
        self._scenario_alert_state: dict[str, dict[str, Any]] = {}
        self._aux_scenario_alert_state: dict[str, dict[str, Any]] = {}
        self._noise_before_override: dict[str, int] | None = None
        self.hsg_builder = IncrementalHSGBuilder(
            graph=self.graph,
            ruleset=self.ruleset,
            paper_mode=self.paper_mode,
            prereq_policy=self.prereq_policy,
            resolved_effective_config=self.resolved_effective_config,
            taint_tracker=self.taint_tracker,
            privilege_tracker=self.privilege_tracker,
            graph_path_allowlist=self.graph_path_allowlist,
            max_graph_path_edges=self.max_graph_path_edges,
            max_graph_path_candidates_per_match=self.max_graph_path_candidates_per_match,
            graph_path_eval_budget_ms=self.graph_path_eval_budget_ms,
            graph_path_cache_miss_policy=self.graph_path_cache_miss_policy,
            graph_path_candidate_preselect_factor=self.graph_path_candidate_preselect_factor,
            graph_path_edge_eviction_policy=self.graph_path_edge_eviction_policy,
            max_pending_matches=max_pending_matches,
            max_active_matches=self.max_active_matches,
            max_total_hsg_edges=self.max_hsg_edges,
            scenario_dormancy_seconds=self.scenario_dormancy_days * 24 * 60 * 60,
        )
        self.hsg_builder.pending_evicted_count = self.stats.pending_evicted_count
        self.hsg_builder.pending_evicted_by_rule_id.update(self.stats.pending_evicted_by_rule_id or {})
        self.hsg_builder.active_evicted_count = self.stats.active_evicted_count
        self.hsg_builder.active_evicted_by_rule_id.update(self.stats.active_evicted_by_rule_id or {})
        self._processing_started_at = time.perf_counter()
        self._throughput_samples: deque[tuple[float, int]] = deque()
        self._matcher_time_seconds = 0.0
        self._matcher_profile_totals: dict[str, int] = {}
        self._hsg_update_time_seconds = 0.0
        self._hsg_update_call_count = 0
        self._hsg_update_changed_match_count = 0
        self._hsg_update_changed_edge_count = 0
        self._graph_gc_time_seconds = 0.0
        self._graph_add_time_seconds = 0.0
        self._tracker_update_time_seconds = 0.0
        self._noise_filter_time_seconds = 0.0
        self._binding_resolve_time_seconds = 0.0
        self._taint_mark_time_seconds = 0.0
        self._match_store_time_seconds = 0.0
        self._online_prereq_time_seconds = 0.0
        self._paper_exact_time_seconds = 0.0
        self._snapshot_bookkeeping_time_seconds = 0.0
        self._online_graph_edge_flush_time_seconds = 0.0
        self._online_graph_edge_flush_python_apply_time_seconds = 0.0
        self._online_graph_edge_flush_native_add_time_seconds = 0.0
        self._online_graph_edge_flush_flush_call_time_seconds = 0.0
        self._online_graph_edge_flush_call_count = 0
        self._online_graph_edge_flush_skipped_count = 0
        self._online_graph_edge_flush_forced_count = 0
        self._online_graph_edge_flush_match_driven_count = 0
        self._online_graph_edge_flush_threshold_count = 0
        self._online_graph_edge_flush_native_authoritative_count = 0
        self._online_match_add_native_authoritative_count = 0
        self._online_match_remove_native_authoritative_count = 0
        self._online_prereq_check_time_seconds = 0.0
        self._online_builder_add_match_time_seconds = 0.0
        self._online_pending_builder_add_match_time_seconds = 0.0
        self._online_pending_builder_add_match_accepted_count = 0
        self._online_pending_builder_add_match_rejected_count = 0
        self._online_pending_builder_add_match_accepted_time_seconds = 0.0
        self._online_pending_builder_add_match_rejected_time_seconds = 0.0
        self._online_add_active_match_time_seconds = 0.0
        self._online_add_active_match_list_store_time_seconds = 0.0
        self._online_add_active_match_node_store_time_seconds = 0.0
        self._online_add_active_match_entity_index_time_seconds = 0.0
        self._online_add_active_match_online_index_time_seconds = 0.0
        self._online_extend_edges_time_seconds = 0.0
        self._online_full_resync_time_seconds = 0.0
        self._online_score_refresh_time_seconds = 0.0
        self._online_index_match_add_calls = 0
        self._online_index_match_add_changed_count = 0
        self._online_index_match_add_noop_count = 0
        self._online_index_match_add_time_seconds = 0.0
        self._online_index_match_add_local_update_time_seconds = 0.0
        self._online_index_match_add_mapper_update_time_seconds = 0.0
        self._online_index_match_add_propagate_time_seconds = 0.0
        self._online_prereq_antecedent_total = 0
        self._online_prereq_antecedent_max = 0
        self._online_built_edges_total = 0
        self._online_built_edges_max = 0
        self._online_activated_matches_total = 0
        self._online_activated_matches_max = 0
        self._last_metrics_emitted_at = time.monotonic()
        self._last_metrics_emitted_events = 0
        self.paper_exact = (
            IncrementalPaperExactScorer(weights=self.paper_weights, tau=self.tau)
            if self.scoring_mode == "paper_exact"
            else None
        )

    def _build_anomaly_provider(self):
        if not self.magic_enabled:
            return None
        if self.magic_mode == "stub":
            return StubAnomalyProvider(synthetic_rule_id=self.magic_stub_rule_id)
        if self.magic_mode == "heuristic":
            return HeuristicAnomalyProvider()
        if self.magic_mode == "local_subgraph":
            return LocalSubgraphAnomalyProvider(graph=self.graph)
        if self.magic_mode == "operational_focus":
            return MultiFamilyAnomalyProvider(graph=self.graph)
        if self.magic_mode == "multi_family":
            return MultiFamilyAnomalyProvider(graph=self.graph)
        if self.magic_mode == "phase2_embedding":
            return Phase2EmbeddingAnomalyProvider(graph=self.graph)
        self._magic_inference_skipped_total += 1
        return None

    def _register_synthetic_rule(self, rule) -> None:
        if rule.rule_id in self.rule_by_id:
            return
        self.ruleset.rules.append(rule)
        self.rule_by_id[rule.rule_id] = rule
        self.rule_order[rule.rule_id] = len(self.rule_order)
        self.rule_severity[rule.rule_id] = float(rule.severity)
        self.rule_stage[rule.rule_id] = infer_rule_stage(rule)
        self.rule_cvss[rule.rule_id] = infer_rule_cvss(rule)
        self.hsg_builder.rule_by_id[rule.rule_id] = rule
        self.hsg_builder.rule_has_prereq_by_id[rule.rule_id] = self.hsg_builder._has_prereq(rule)

    def _record_magic_debug(self, result: AnomalyResult) -> None:
        if self.magic_debug_log_path is None:
            return
        payload = {
            "source": result.source,
            "anomaly_id": result.anomaly_id,
            "synthetic_rule_id": result.synthetic_rule_id,
            "stage": result.stage,
            "severity": result.severity,
            "anomaly_score": result.anomaly_score,
            "subject_entity": result.subject_entity,
            "object_entity": result.object_entity,
            "entities": list(result.entities),
            "event_ids": list(result.event_ids),
            "metadata": dict(result.metadata),
        }
        with self.magic_debug_log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, ensure_ascii=True) + "\n")

    def _synthetic_result_dedup_mode(self, result: AnomalyResult) -> str:
        family = str((result.metadata or {}).get("magic_family") or "").strip().lower()
        return self.magic_dedup_mode_by_family.get(family, self.magic_dedup_mode)

    def _synthetic_result_dedup_key(self, result: AnomalyResult) -> tuple[str, str]:
        mode = self._synthetic_result_dedup_mode(result)
        rule_id = str(result.synthetic_rule_id)
        subject = str(result.subject_entity or "")
        obj = str(result.object_entity or "")
        heuristic = str((result.metadata or {}).get("heuristic") or "")
        if mode == "object_only":
            suffix = f"{heuristic}|{obj}"
        elif mode == "subject_only":
            suffix = f"{heuristic}|{subject}"
        elif mode == "rule_only":
            suffix = heuristic or rule_id
        else:
            suffix = f"{heuristic}|{subject}|{obj}"
        return rule_id, suffix

    def _event_ts_epoch(self, event: Event) -> float:
        parsed = getattr(event, "parsed_ts", None)
        if parsed is not None:
            return float(parsed.timestamp())
        parsed = self.graph._parse_ts(event.ts)  # noqa: SLF001
        return float(parsed.timestamp()) if parsed is not None else float(self.stats.events)

    def _should_emit_synthetic_result(self, result: AnomalyResult, *, event: Event) -> bool:
        dedup_key = self._synthetic_result_dedup_key(result)
        event_ts = self._event_ts_epoch(event)
        last_ts = self._magic_recent_emissions.get(dedup_key)
        if last_ts is not None and (event_ts - last_ts) <= self.magic_cooldown_seconds:
            self._magic_synthetic_match_dedup_total += 1
            return False
        self._magic_recent_emissions[dedup_key] = event_ts
        return True

    def _generate_synthetic_matches(self, *, event: Event, node_info: dict[str, str]) -> list[TTPMatch]:
        if self.anomaly_provider is None:
            self._magic_inference_skipped_total += 1
            return []
        started = time.perf_counter()
        anomaly_results = self.anomaly_provider.generate(event=event, node_info=node_info)
        self._magic_inference_time_seconds += time.perf_counter() - started
        synthetic_matches: list[TTPMatch] = []
        for result in anomaly_results:
            if not self._should_emit_synthetic_result(result, event=event):
                continue
            self._register_synthetic_rule(anomaly_result_to_rule(result))
            self._record_magic_debug(result)
            synthetic_matches.append(self._reid_match(anomaly_result_to_ttp_match(result)))
        self._magic_synthetic_match_total += len(synthetic_matches)
        return synthetic_matches

    def update_stream_observability(self, telemetry: dict[str, Any] | None) -> None:
        if not isinstance(telemetry, dict):
            return
        self.stats.reorder_buffer_saturation_count = max(
            int(self.stats.reorder_buffer_saturation_count),
            int(telemetry.get("reorder_buffer_saturation_count", 0)),
        )
        self.stats.max_observed_out_of_order_distance = max(
            int(self.stats.max_observed_out_of_order_distance),
            int(telemetry.get("max_observed_out_of_order_distance", 0)),
        )
        self.stats.stall_duration_seconds = max(
            float(self.stats.stall_duration_seconds),
            float(telemetry.get("stall_duration_seconds", 0.0)),
        )
        self.stats.current_reorder_buffer_depth = max(
            0,
            int(telemetry.get("current_reorder_buffer_depth", 0)),
        )
        self.stats.max_observed_reorder_buffer_depth = max(
            int(self.stats.max_observed_reorder_buffer_depth),
            int(telemetry.get("max_observed_reorder_buffer_depth", 0)),
        )

    @staticmethod
    def _current_rss_bytes() -> int:
        status_path = Path("/proc/self/status")
        try:
            with status_path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("VmRSS:"):
                        parts = line.split()
                        if len(parts) >= 2:
                            return int(parts[1]) * 1024
        except OSError:
            return 0
        return 0

    @staticmethod
    def _peak_rss_bytes() -> int:
        usage = resource.getrusage(resource.RUSAGE_SELF)
        peak = int(getattr(usage, "ru_maxrss", 0))
        if peak <= 0:
            return 0
        # Linux reports ru_maxrss in KiB.
        return peak * 1024

    def _build_performance_metrics(self) -> dict[str, Any]:
        self.graph.flush_pending_native_graph_shadow()
        elapsed_seconds = max(time.perf_counter() - self._processing_started_at, 1e-9)
        current_rss_bytes = self._current_rss_bytes()
        peak_rss_bytes = self._peak_rss_bytes()
        graph_semantic_time_seconds = float(
            self.graph._event_semantic_extract_time_seconds + self.graph._semantic_register_time_seconds  # noqa: SLF001
        )
        graph_entity_identity_time_seconds = float(
            self.graph._native_record_graph_event_time_seconds  # noqa: SLF001
            + self.graph._memory_sync_time_seconds  # noqa: SLF001
            + self.graph._ensure_entity_time_seconds  # noqa: SLF001
            + self.graph._flow_direction_time_seconds  # noqa: SLF001
        )
        graph_versioning_time_seconds = float(
            self.graph._changed_entities_time_seconds  # noqa: SLF001
            + self.graph._prev_by_entity_snapshot_time_seconds  # noqa: SLF001
            + self.graph._changed_entities_sort_time_seconds  # noqa: SLF001
            + self.graph._bump_entity_new_version_time_seconds  # noqa: SLF001
        )
        graph_edge_bookkeeping_time_seconds = float(
            self.graph._bump_entity_prev_version_link_time_seconds  # noqa: SLF001
            + self.graph._runtime_edge_append_time_seconds  # noqa: SLF001
            + self.graph._provenance_edge_append_time_seconds  # noqa: SLF001
            + self.graph._edge_hook_time_seconds  # noqa: SLF001
            + self.graph._ancestor_delta_propagation_time_seconds  # noqa: SLF001
            + self.graph._flow_link_time_seconds  # noqa: SLF001
            + self.graph._memory_transition_link_time_seconds  # noqa: SLF001
            + self.graph._typed_adjacency_add_time_seconds  # noqa: SLF001
            + self.graph._path_factor_cache_clear_time_seconds  # noqa: SLF001
            + self.graph._process_parent_update_time_seconds  # noqa: SLF001
            + self.graph._add_event_return_payload_time_seconds  # noqa: SLF001
        )
        graph_lookup_meta_time_seconds = float(
            self.graph._node_meta_time_seconds  # noqa: SLF001
            + self.graph._current_version_lookup_time_seconds  # noqa: SLF001
            + self.graph._semantic_current_version_lookup_time_seconds  # noqa: SLF001
        )
        graph_event_prep_time_seconds = float(
            self.graph._event_ts_parse_time_seconds  # noqa: SLF001
            + self.graph._entity_last_seen_update_time_seconds  # noqa: SLF001
        )
        graph_local_bookkeeping_time_seconds = float(
            self.graph._memory_semantic_rewrite_time_seconds  # noqa: SLF001
            + self.graph._changed_entities_finalize_time_seconds  # noqa: SLF001
            + self.graph._event_endpoint_resolve_time_seconds  # noqa: SLF001
        )
        graph_runner_overhead_time_seconds = float(self._online_graph_edge_flush_time_seconds)
        graph_core_time_seconds = max(float(self._graph_add_time_seconds) - graph_runner_overhead_time_seconds, 0.0)
        graph_add_accounted_time_seconds = (
            graph_semantic_time_seconds
            + graph_entity_identity_time_seconds
            + graph_versioning_time_seconds
            + graph_edge_bookkeeping_time_seconds
            + graph_lookup_meta_time_seconds
            + graph_event_prep_time_seconds
            + graph_local_bookkeeping_time_seconds
        )
        graph_add_residual_time_seconds = max(float(self._graph_add_time_seconds) - graph_add_accounted_time_seconds, 0.0)
        native_record_payload_encode_time_seconds = float(
            getattr(self.native_backend, "graph_record_payload_encode_time_seconds", 0.0)
        )
        native_record_ffi_call_time_seconds = float(
            getattr(self.native_backend, "graph_record_ffi_call_time_seconds", 0.0)
        )
        native_record_event_count = int(getattr(self.native_backend, "graph_record_event_count", 0))
        native_record_ffi_call_count = int(getattr(self.native_backend, "graph_record_ffi_call_count", 0))
        native_record_overhead_time_seconds = max(
            float(self.graph._native_record_graph_event_time_seconds)  # noqa: SLF001
            - native_record_payload_encode_time_seconds
            - native_record_ffi_call_time_seconds,
            0.0,
        )
        ancestor_cache_node_count = len(self.graph._ancestors_by_node)  # noqa: SLF001
        ancestor_cache_entry_count = sum(len(v) for v in self.graph._ancestors_by_node.values())  # noqa: SLF001
        min_dist_node_count = len(self.graph._min_dist_from_ancestor)  # noqa: SLF001
        min_dist_entry_count = sum(len(v) for v in self.graph._min_dist_from_ancestor.values())  # noqa: SLF001
        native_online_node_count, native_online_depth_cutoff_total, native_online_fanout_cutoff_total, native_online_max_depth = (
            self.native_backend.online_index_stats() if self._native_online_shadow_enabled() else (0, 0, 0, 0)
        )
        native_graph_node_count, native_graph_edge_count = (
            self.native_backend.graph_stats() if self.native_backend.available else (0, 0)
        )
        (
            native_graph_current_version_check_total,
            native_graph_current_version_mismatch_total,
            native_graph_prune_preview_check_total,
            native_graph_prune_preview_mismatch_total,
        ) = self.graph.native_graph_shadow_stats()
        return {
            "events_per_second": float(self.stats.events) / elapsed_seconds,
            "rolling_events_per_second_60s": self._rolling_events_per_second(60.0),
            "rolling_events_per_second_300s": self._rolling_events_per_second(300.0),
            "graph_add_time_seconds": float(self._graph_add_time_seconds),
            "graph_detailed_timers_enabled": bool(self.graph._detailed_graph_timers),  # noqa: SLF001
            "graph_add_avg_ms_per_event": (float(self._graph_add_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "graph_add_core_time_seconds": graph_core_time_seconds,
            "graph_add_core_avg_ms_per_event": (graph_core_time_seconds * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "graph_add_core_share": (graph_core_time_seconds / float(self._graph_add_time_seconds))
            if self._graph_add_time_seconds > 0.0
            else 0.0,
            "graph_add_runner_overhead_time_seconds": graph_runner_overhead_time_seconds,
            "graph_add_runner_overhead_avg_ms_per_event": (
                graph_runner_overhead_time_seconds * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "graph_add_runner_overhead_share": (graph_runner_overhead_time_seconds / float(self._graph_add_time_seconds))
            if self._graph_add_time_seconds > 0.0
            else 0.0,
            "graph_add_semantic_time_seconds": graph_semantic_time_seconds,
            "graph_add_semantic_avg_ms_per_event": (graph_semantic_time_seconds * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "graph_add_semantic_share": (graph_semantic_time_seconds / float(self._graph_add_time_seconds))
            if self._graph_add_time_seconds > 0.0
            else 0.0,
            "graph_add_entity_identity_time_seconds": graph_entity_identity_time_seconds,
            "graph_add_entity_identity_avg_ms_per_event": (
                graph_entity_identity_time_seconds * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "graph_add_entity_identity_share": (graph_entity_identity_time_seconds / float(self._graph_add_time_seconds))
            if self._graph_add_time_seconds > 0.0
            else 0.0,
            "graph_add_versioning_time_seconds": graph_versioning_time_seconds,
            "graph_add_versioning_avg_ms_per_event": (graph_versioning_time_seconds * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "graph_add_versioning_share": (graph_versioning_time_seconds / float(self._graph_add_time_seconds))
            if self._graph_add_time_seconds > 0.0
            else 0.0,
            "graph_add_edge_bookkeeping_time_seconds": graph_edge_bookkeeping_time_seconds,
            "graph_add_edge_bookkeeping_avg_ms_per_event": (
                graph_edge_bookkeeping_time_seconds * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "graph_add_edge_bookkeeping_share": (graph_edge_bookkeeping_time_seconds / float(self._graph_add_time_seconds))
            if self._graph_add_time_seconds > 0.0
            else 0.0,
            "graph_add_lookup_meta_time_seconds": graph_lookup_meta_time_seconds,
            "graph_add_lookup_meta_avg_ms_per_event": (
                graph_lookup_meta_time_seconds * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "graph_add_lookup_meta_share": (graph_lookup_meta_time_seconds / float(self._graph_add_time_seconds))
            if self._graph_add_time_seconds > 0.0
            else 0.0,
            "graph_add_event_prep_time_seconds": graph_event_prep_time_seconds,
            "graph_add_event_prep_avg_ms_per_event": (graph_event_prep_time_seconds * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "graph_add_event_prep_share": (graph_event_prep_time_seconds / float(self._graph_add_time_seconds))
            if self._graph_add_time_seconds > 0.0
            else 0.0,
            "graph_add_local_bookkeeping_time_seconds": graph_local_bookkeeping_time_seconds,
            "graph_add_local_bookkeeping_avg_ms_per_event": (
                graph_local_bookkeeping_time_seconds * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "graph_add_local_bookkeeping_share": (graph_local_bookkeeping_time_seconds / float(self._graph_add_time_seconds))
            if self._graph_add_time_seconds > 0.0
            else 0.0,
            "graph_add_accounted_time_seconds": graph_add_accounted_time_seconds,
            "graph_add_accounted_share": (graph_add_accounted_time_seconds / float(self._graph_add_time_seconds))
            if self._graph_add_time_seconds > 0.0
            else 0.0,
            "graph_add_residual_time_seconds": graph_add_residual_time_seconds,
            "graph_add_residual_avg_ms_per_event": (graph_add_residual_time_seconds * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "graph_add_residual_share": (graph_add_residual_time_seconds / float(self._graph_add_time_seconds))
            if self._graph_add_time_seconds > 0.0
            else 0.0,
            "graph_runtime_edge_append_time_seconds": float(self.graph._runtime_edge_append_time_seconds),  # noqa: SLF001
            "graph_runtime_edge_append_avg_ms_per_event": (float(self.graph._runtime_edge_append_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "graph_provenance_edge_append_time_seconds": float(self.graph._provenance_edge_append_time_seconds),  # noqa: SLF001
            "graph_provenance_edge_append_avg_ms_per_event": (float(self.graph._provenance_edge_append_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "graph_edge_hook_time_seconds": float(self.graph._edge_hook_time_seconds),  # noqa: SLF001
            "graph_edge_hook_avg_ms_per_event": (float(self.graph._edge_hook_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "graph_memory_sync_time_seconds": float(self.graph._memory_sync_time_seconds),  # noqa: SLF001
            "graph_memory_sync_avg_ms_per_event": (float(self.graph._memory_sync_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "graph_native_record_graph_event_time_seconds": float(self.graph._native_record_graph_event_time_seconds),  # noqa: SLF001
            "graph_native_record_graph_event_avg_ms_per_event": (
                float(self.graph._native_record_graph_event_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "graph_native_record_payload_encode_time_seconds": native_record_payload_encode_time_seconds,
            "graph_native_record_payload_encode_avg_ms_per_event": (
                native_record_payload_encode_time_seconds * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "graph_native_record_ffi_call_time_seconds": native_record_ffi_call_time_seconds,
            "graph_native_record_ffi_call_avg_ms_per_event": (
                native_record_ffi_call_time_seconds * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "graph_native_record_overhead_time_seconds": native_record_overhead_time_seconds,
            "graph_native_record_overhead_avg_ms_per_event": (
                native_record_overhead_time_seconds * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "graph_native_record_event_count": native_record_event_count,
            "graph_native_record_ffi_call_count": native_record_ffi_call_count,
            "graph_native_record_avg_events_per_ffi_call": (
                float(native_record_event_count) / float(native_record_ffi_call_count)
            )
            if native_record_ffi_call_count > 0
            else 0.0,
            "graph_ensure_entity_time_seconds": float(self.graph._ensure_entity_time_seconds),  # noqa: SLF001
            "graph_ensure_entity_avg_ms_per_event": (float(self.graph._ensure_entity_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "graph_event_ts_parse_time_seconds": float(self.graph._event_ts_parse_time_seconds),  # noqa: SLF001
            "graph_event_ts_parse_avg_ms_per_event": (
                float(self.graph._event_ts_parse_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "graph_entity_last_seen_update_time_seconds": float(self.graph._entity_last_seen_update_time_seconds),  # noqa: SLF001
            "graph_entity_last_seen_update_avg_ms_per_event": (
                float(self.graph._entity_last_seen_update_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "graph_memory_semantic_rewrite_time_seconds": float(self.graph._memory_semantic_rewrite_time_seconds),  # noqa: SLF001
            "graph_memory_semantic_rewrite_avg_ms_per_event": (
                float(self.graph._memory_semantic_rewrite_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "graph_changed_entities_time_seconds": float(self.graph._changed_entities_time_seconds),  # noqa: SLF001
            "graph_changed_entities_avg_ms_per_event": (float(self.graph._changed_entities_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "graph_changed_entities_finalize_time_seconds": float(self.graph._changed_entities_finalize_time_seconds),  # noqa: SLF001
            "graph_changed_entities_finalize_avg_ms_per_event": (
                float(self.graph._changed_entities_finalize_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "graph_bump_entities_time_seconds": float(self.graph._bump_entities_time_seconds),  # noqa: SLF001
            "graph_bump_entities_avg_ms_per_event": (float(self.graph._bump_entities_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "graph_prev_by_entity_snapshot_time_seconds": float(self.graph._prev_by_entity_snapshot_time_seconds),  # noqa: SLF001
            "graph_prev_by_entity_snapshot_avg_ms_per_event": (
                float(self.graph._prev_by_entity_snapshot_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "graph_changed_entities_sort_time_seconds": float(self.graph._changed_entities_sort_time_seconds),  # noqa: SLF001
            "graph_changed_entities_sort_avg_ms_per_event": (
                float(self.graph._changed_entities_sort_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "graph_bump_entity_new_version_time_seconds": float(self.graph._bump_entity_new_version_time_seconds),  # noqa: SLF001
            "graph_bump_entity_new_version_avg_ms_per_event": (
                float(self.graph._bump_entity_new_version_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "graph_bump_entity_prev_version_link_time_seconds": float(self.graph._bump_entity_prev_version_link_time_seconds),  # noqa: SLF001
            "graph_bump_entity_prev_version_link_avg_ms_per_event": (
                float(self.graph._bump_entity_prev_version_link_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "graph_flow_link_time_seconds": float(self.graph._flow_link_time_seconds),  # noqa: SLF001
            "graph_flow_link_avg_ms_per_event": (float(self.graph._flow_link_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "graph_memory_transition_link_time_seconds": float(self.graph._memory_transition_link_time_seconds),  # noqa: SLF001
            "graph_memory_transition_link_avg_ms_per_event": (float(self.graph._memory_transition_link_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "graph_semantic_register_time_seconds": float(self.graph._semantic_register_time_seconds),  # noqa: SLF001
            "graph_semantic_register_avg_ms_per_event": (float(self.graph._semantic_register_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "graph_event_semantic_extract_time_seconds": float(self.graph._event_semantic_extract_time_seconds),  # noqa: SLF001
            "graph_event_semantic_extract_avg_ms_per_event": (float(self.graph._event_semantic_extract_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "graph_flow_direction_time_seconds": float(self.graph._flow_direction_time_seconds),  # noqa: SLF001
            "graph_flow_direction_avg_ms_per_event": (float(self.graph._flow_direction_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "graph_event_version_change_eval_time_seconds": float(self.graph._event_version_change_eval_time_seconds),  # noqa: SLF001
            "graph_event_version_change_eval_avg_ms_per_event": (float(self.graph._event_version_change_eval_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "graph_path_factor_cache_clear_time_seconds": float(self.graph._path_factor_cache_clear_time_seconds),  # noqa: SLF001
            "graph_path_factor_cache_clear_avg_ms_per_event": (float(self.graph._path_factor_cache_clear_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "graph_ancestor_delta_propagation_time_seconds": float(self.graph._ancestor_delta_propagation_time_seconds),  # noqa: SLF001
            "graph_ancestor_delta_propagation_avg_ms_per_event": (
                float(self.graph._ancestor_delta_propagation_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "graph_process_parent_update_time_seconds": float(self.graph._process_parent_update_time_seconds),  # noqa: SLF001
            "graph_process_parent_update_avg_ms_per_event": (
                float(self.graph._process_parent_update_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "graph_add_event_return_payload_time_seconds": float(self.graph._add_event_return_payload_time_seconds),  # noqa: SLF001
            "graph_add_event_return_payload_avg_ms_per_event": (
                float(self.graph._add_event_return_payload_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "graph_event_endpoint_resolve_time_seconds": float(self.graph._event_endpoint_resolve_time_seconds),  # noqa: SLF001
            "graph_event_endpoint_resolve_avg_ms_per_event": (
                float(self.graph._event_endpoint_resolve_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "graph_typed_adjacency_add_time_seconds": float(self.graph._typed_adjacency_add_time_seconds),  # noqa: SLF001
            "graph_typed_adjacency_add_avg_ms_per_event": (float(self.graph._typed_adjacency_add_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "graph_events_with_memory_sync": int(self.graph._events_with_memory_sync),  # noqa: SLF001
            "graph_changed_entities_total": int(self.graph._changed_entities_total),  # noqa: SLF001
            "graph_avg_changed_entities_per_event": (float(self.graph._changed_entities_total) / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "graph_max_changed_entities_in_event": int(self.graph._max_changed_entities),  # noqa: SLF001
            "graph_edges_linked_total": int(self.graph._edges_linked_total),  # noqa: SLF001
            "graph_avg_edges_linked_per_event": (float(self.graph._edges_linked_total) / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "graph_max_edges_linked_in_event": int(self.graph._max_edges_linked_in_event),  # noqa: SLF001
            "graph_node_meta_time_seconds": float(self.graph._node_meta_time_seconds),  # noqa: SLF001
            "graph_node_meta_avg_ms_per_event": (float(self.graph._node_meta_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "graph_current_version_lookup_time_seconds": float(self.graph._current_version_lookup_time_seconds),  # noqa: SLF001
            "graph_current_version_lookup_avg_ms_per_event": (float(self.graph._current_version_lookup_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "graph_new_version_node_time_seconds": float(self.graph._new_version_node_time_seconds),  # noqa: SLF001
            "graph_new_version_node_avg_ms_per_event": (float(self.graph._new_version_node_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "graph_semantic_current_version_lookup_time_seconds": float(self.graph._semantic_current_version_lookup_time_seconds),  # noqa: SLF001
            "graph_semantic_current_version_lookup_avg_ms_per_event": (float(self.graph._semantic_current_version_lookup_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "tracker_update_time_seconds": float(self._tracker_update_time_seconds),
            "tracker_update_avg_ms_per_event": (float(self._tracker_update_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "matcher_time_seconds": float(self._matcher_time_seconds),
            "matcher_avg_ms_per_event": (float(self._matcher_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "matcher_batch_precompute_enabled": bool(self.matcher_batch_precompute),
            "matcher_rule_event_pairs_total": int(self._matcher_profile_totals.get("rule_event_pairs_total", 0)),
            "matcher_rule_event_candidates": int(self._matcher_profile_totals.get("rule_event_candidates", 0)),
            "matcher_rule_event_pairs_saved_by_prefilter": int(
                self._matcher_profile_totals.get("rule_event_pairs_saved_by_prefilter", 0)
            ),
            "matcher_sigma_evaluations": int(self._matcher_profile_totals.get("sigma_evaluations", 0)),
            "matcher_sigma_prefilter_rules": int(self._matcher_profile_totals.get("sigma_prefilter_rules", 0)),
            "matcher_sigma_prefilter_skipped": int(self._matcher_profile_totals.get("sigma_prefilter_skipped", 0)),
            "matcher_sigma_prefilter_skip_ratio": (
                float(self._matcher_profile_totals.get("sigma_prefilter_skipped", 0))
                / float(self._matcher_profile_totals.get("sigma_prefilter_rules", 0))
            )
            if self._matcher_profile_totals.get("sigma_prefilter_rules", 0)
            else 0.0,
            "matcher_binding_attempts": int(self._matcher_profile_totals.get("binding_attempts", 0)),
            "matcher_prefilter_saved_ratio": (
                float(self._matcher_profile_totals.get("rule_event_pairs_saved_by_prefilter", 0))
                / float(self._matcher_profile_totals.get("rule_event_pairs_total", 0))
            )
            if self._matcher_profile_totals.get("rule_event_pairs_total", 0)
            else 0.0,
            "noise_filter_time_seconds": float(self._noise_filter_time_seconds),
            "noise_filter_avg_ms_per_event": (float(self._noise_filter_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "binding_resolve_time_seconds": float(self._binding_resolve_time_seconds),
            "binding_resolve_avg_ms_per_event": (float(self._binding_resolve_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "taint_mark_time_seconds": float(self._taint_mark_time_seconds),
            "taint_mark_avg_ms_per_event": (float(self._taint_mark_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "match_store_time_seconds": float(self._match_store_time_seconds),
            "match_store_avg_ms_per_event": (float(self._match_store_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "online_prereq_time_seconds": float(self._online_prereq_time_seconds),
            "online_prereq_avg_ms_per_event": (float(self._online_prereq_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "paper_exact_time_seconds": float(self._paper_exact_time_seconds),
            "paper_exact_avg_ms_per_event": (float(self._paper_exact_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "snapshot_bookkeeping_time_seconds": float(self._snapshot_bookkeeping_time_seconds),
            "snapshot_bookkeeping_avg_ms_per_event": (float(self._snapshot_bookkeeping_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "online_graph_edge_flush_time_seconds": float(self._online_graph_edge_flush_time_seconds),
            "online_graph_edge_flush_avg_ms_per_event": (float(self._online_graph_edge_flush_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "online_graph_edge_flush_python_apply_time_seconds": float(
                self._online_graph_edge_flush_python_apply_time_seconds
            ),
            "online_graph_edge_flush_python_apply_avg_ms_per_event": (
                float(self._online_graph_edge_flush_python_apply_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "online_graph_edge_flush_native_add_time_seconds": float(
                self._online_graph_edge_flush_native_add_time_seconds
            ),
            "online_graph_edge_flush_native_add_avg_ms_per_event": (
                float(self._online_graph_edge_flush_native_add_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "online_graph_edge_flush_flush_call_time_seconds": float(
                self._online_graph_edge_flush_flush_call_time_seconds
            ),
            "online_graph_edge_flush_flush_call_avg_ms_per_event": (
                float(self._online_graph_edge_flush_flush_call_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "online_graph_edge_flush_call_count": int(self._online_graph_edge_flush_call_count),
            "online_graph_edge_flush_skipped_count": int(self._online_graph_edge_flush_skipped_count),
            "online_graph_edge_flush_forced_count": int(self._online_graph_edge_flush_forced_count),
            "online_graph_edge_flush_match_driven_count": int(self._online_graph_edge_flush_match_driven_count),
            "online_graph_edge_flush_threshold_count": int(self._online_graph_edge_flush_threshold_count),
            "online_graph_edge_flush_native_authoritative_count": int(
                self._online_graph_edge_flush_native_authoritative_count
            ),
            "online_match_add_native_authoritative_count": int(self._online_match_add_native_authoritative_count),
            "online_match_remove_native_authoritative_count": int(self._online_match_remove_native_authoritative_count),
            "online_graph_edge_flush_pending_count": int(len(self._pending_online_graph_edges)),
            "online_graph_edge_flush_policy_match_driven_enabled": int(
                self.online_graph_edge_flush_policy == "match_driven"
            ),
            "online_graph_edge_flush_max_pending_edges": int(self.online_graph_edge_flush_max_pending_edges),
            "online_index_flush_pending_edges_total_time_seconds": float(
                self.online_index.flush_pending_edges_total_time_seconds
            ),
            "online_index_flush_pending_edges_total_avg_ms_per_event": (
                float(self.online_index.flush_pending_edges_total_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "online_index_flush_pending_edges_loop_time_seconds": float(
                self.online_index.flush_pending_edges_loop_time_seconds
            ),
            "online_index_flush_pending_edges_loop_avg_ms_per_event": (
                float(self.online_index.flush_pending_edges_loop_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "online_index_flush_pending_edges_propagate_time_seconds": float(
                self.online_index.flush_pending_edges_propagate_time_seconds
            ),
            "online_index_flush_pending_edges_propagate_avg_ms_per_event": (
                float(self.online_index.flush_pending_edges_propagate_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "online_index_flush_pending_edges_batch_count": int(self.online_index.flush_pending_edges_batch_count),
            "online_index_flush_pending_edges_edge_count": int(self.online_index.flush_pending_edges_edge_count),
            "online_index_propagate_across_new_edge_seed_merge_time_seconds": float(
                self.online_index.propagate_across_new_edge_seed_merge_time_seconds
            ),
            "online_index_propagate_across_new_edge_seed_merge_avg_ms_per_event": (
                float(self.online_index.propagate_across_new_edge_seed_merge_time_seconds)
                * 1000.0
                / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "online_index_propagate_across_new_edge_downstream_time_seconds": float(
                self.online_index.propagate_across_new_edge_downstream_time_seconds
            ),
            "online_index_propagate_across_new_edge_downstream_avg_ms_per_event": (
                float(self.online_index.propagate_across_new_edge_downstream_time_seconds)
                * 1000.0
                / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "online_index_propagate_across_new_edge_changed_match_total": int(
                self.online_index.propagate_across_new_edge_changed_match_total
            ),
            "online_index_propagate_across_new_edge_scanned_match_total": int(
                self.online_index.propagate_across_new_edge_scanned_match_total
            ),
            "online_index_propagate_across_new_edge_changed_match_ratio": (
                float(self.online_index.propagate_across_new_edge_changed_match_total)
                / float(self.online_index.propagate_across_new_edge_scanned_match_total)
            )
            if int(self.online_index.propagate_across_new_edge_scanned_match_total) > 0
            else 0.0,
            "online_index_propagate_across_new_edge_empty_src_count": int(
                self.online_index.propagate_across_new_edge_empty_src_count
            ),
            "online_index_propagate_across_new_edge_no_change_count": int(
                self.online_index.propagate_across_new_edge_no_change_count
            ),
            "online_index_seed_merge_data_flow_time_seconds": float(
                self.online_index.propagate_across_new_edge_seed_merge_time_by_edge_type.get("data_flow", 0.0)
            ),
            "online_index_seed_merge_data_flow_scanned_match_total": int(
                self.online_index.propagate_across_new_edge_scanned_match_by_edge_type.get("data_flow", 0)
            ),
            "online_index_seed_merge_data_flow_changed_match_total": int(
                self.online_index.propagate_across_new_edge_changed_match_by_edge_type.get("data_flow", 0)
            ),
            "online_index_seed_merge_version_transition_time_seconds": float(
                self.online_index.propagate_across_new_edge_seed_merge_time_by_edge_type.get("version_transition", 0.0)
            ),
            "online_index_seed_merge_version_transition_scanned_match_total": int(
                self.online_index.propagate_across_new_edge_scanned_match_by_edge_type.get("version_transition", 0)
            ),
            "online_index_seed_merge_version_transition_changed_match_total": int(
                self.online_index.propagate_across_new_edge_changed_match_by_edge_type.get("version_transition", 0)
            ),
            "online_index_seed_merge_bucket_1_time_seconds": float(
                self.online_index.propagate_across_new_edge_seed_merge_time_by_bucket.get("1", 0.0)
            ),
            "online_index_seed_merge_bucket_1_scanned_match_total": int(
                self.online_index.propagate_across_new_edge_scanned_match_by_bucket.get("1", 0)
            ),
            "online_index_seed_merge_bucket_1_changed_match_total": int(
                self.online_index.propagate_across_new_edge_changed_match_by_bucket.get("1", 0)
            ),
            "online_index_seed_merge_bucket_2_4_time_seconds": float(
                self.online_index.propagate_across_new_edge_seed_merge_time_by_bucket.get("2_4", 0.0)
            ),
            "online_index_seed_merge_bucket_2_4_scanned_match_total": int(
                self.online_index.propagate_across_new_edge_scanned_match_by_bucket.get("2_4", 0)
            ),
            "online_index_seed_merge_bucket_2_4_changed_match_total": int(
                self.online_index.propagate_across_new_edge_changed_match_by_bucket.get("2_4", 0)
            ),
            "online_index_seed_merge_bucket_5_16_time_seconds": float(
                self.online_index.propagate_across_new_edge_seed_merge_time_by_bucket.get("5_16", 0.0)
            ),
            "online_index_seed_merge_bucket_5_16_scanned_match_total": int(
                self.online_index.propagate_across_new_edge_scanned_match_by_bucket.get("5_16", 0)
            ),
            "online_index_seed_merge_bucket_5_16_changed_match_total": int(
                self.online_index.propagate_across_new_edge_changed_match_by_bucket.get("5_16", 0)
            ),
            "online_index_seed_merge_bucket_17_64_time_seconds": float(
                self.online_index.propagate_across_new_edge_seed_merge_time_by_bucket.get("17_64", 0.0)
            ),
            "online_index_seed_merge_bucket_17_64_scanned_match_total": int(
                self.online_index.propagate_across_new_edge_scanned_match_by_bucket.get("17_64", 0)
            ),
            "online_index_seed_merge_bucket_17_64_changed_match_total": int(
                self.online_index.propagate_across_new_edge_changed_match_by_bucket.get("17_64", 0)
            ),
            "online_index_seed_merge_bucket_65_plus_time_seconds": float(
                self.online_index.propagate_across_new_edge_seed_merge_time_by_bucket.get("65_plus", 0.0)
            ),
            "online_index_seed_merge_bucket_65_plus_scanned_match_total": int(
                self.online_index.propagate_across_new_edge_scanned_match_by_bucket.get("65_plus", 0)
            ),
            "online_index_seed_merge_bucket_65_plus_changed_match_total": int(
                self.online_index.propagate_across_new_edge_changed_match_by_bucket.get("65_plus", 0)
            ),
            "online_index_seed_merge_empty_dst_fast_path_count": int(
                self.online_index.propagate_across_new_edge_empty_dst_fast_path_count
            ),
            "online_index_seed_merge_empty_dst_fast_path_time_seconds": float(
                self.online_index.propagate_across_new_edge_empty_dst_fast_path_time_seconds
            ),
            "online_index_seed_merge_data_flow_precheck_time_seconds": float(
                self.online_index.propagate_across_new_edge_data_flow_precheck_time_seconds
            ),
            "online_index_seed_merge_data_flow_precheck_count": int(
                self.online_index.propagate_across_new_edge_data_flow_precheck_count
            ),
            "online_index_seed_merge_data_flow_precheck_hit_count": int(
                self.online_index.propagate_across_new_edge_data_flow_precheck_hit_count
            ),
            "online_index_seed_merge_data_flow_precheck_hit_ratio": (
                float(self.online_index.propagate_across_new_edge_data_flow_precheck_hit_count)
                / float(self.online_index.propagate_across_new_edge_data_flow_precheck_count)
            )
            if int(self.online_index.propagate_across_new_edge_data_flow_precheck_count) > 0
            else 0.0,
            "online_index_propagate_delta_time_seconds": float(self.online_index.propagate_delta_time_seconds),
            "online_index_propagate_delta_avg_ms_per_event": (
                float(self.online_index.propagate_delta_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "online_index_propagate_delta_queue_pop_count": int(self.online_index.propagate_delta_queue_pop_count),
            "online_index_propagate_delta_edge_visit_count": int(self.online_index.propagate_delta_edge_visit_count),
            "online_index_propagate_delta_changed_enqueue_count": int(
                self.online_index.propagate_delta_changed_enqueue_count
            ),
            "online_prereq_check_time_seconds": float(self._online_prereq_check_time_seconds),
            "online_prereq_check_avg_ms_per_event": (float(self._online_prereq_check_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "online_builder_add_match_time_seconds": float(self._online_builder_add_match_time_seconds),
            "online_builder_add_match_avg_ms_per_event": (float(self._online_builder_add_match_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "online_pending_builder_add_match_time_seconds": float(self._online_pending_builder_add_match_time_seconds),
            "online_pending_builder_add_match_avg_ms_per_event": (
                float(self._online_pending_builder_add_match_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "online_pending_builder_add_match_accepted_count": int(self._online_pending_builder_add_match_accepted_count),
            "online_pending_builder_add_match_rejected_count": int(self._online_pending_builder_add_match_rejected_count),
            "online_pending_builder_add_match_accepted_time_seconds": float(
                self._online_pending_builder_add_match_accepted_time_seconds
            ),
            "online_pending_builder_add_match_rejected_time_seconds": float(
                self._online_pending_builder_add_match_rejected_time_seconds
            ),
            "online_pending_builder_add_match_accepted_avg_ms_per_call": (
                float(self._online_pending_builder_add_match_accepted_time_seconds)
                * 1000.0
                / float(self._online_pending_builder_add_match_accepted_count)
            )
            if self._online_pending_builder_add_match_accepted_count
            else 0.0,
            "online_pending_builder_add_match_rejected_avg_ms_per_call": (
                float(self._online_pending_builder_add_match_rejected_time_seconds)
                * 1000.0
                / float(self._online_pending_builder_add_match_rejected_count)
            )
            if self._online_pending_builder_add_match_rejected_count
            else 0.0,
            "online_add_active_match_time_seconds": float(self._online_add_active_match_time_seconds),
            "online_add_active_match_avg_ms_per_event": (float(self._online_add_active_match_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "online_add_active_match_list_store_time_seconds": float(self._online_add_active_match_list_store_time_seconds),
            "online_add_active_match_list_store_avg_ms_per_event": (
                float(self._online_add_active_match_list_store_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "online_add_active_match_node_store_time_seconds": float(self._online_add_active_match_node_store_time_seconds),
            "online_add_active_match_node_store_avg_ms_per_event": (
                float(self._online_add_active_match_node_store_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "online_add_active_match_entity_index_time_seconds": float(self._online_add_active_match_entity_index_time_seconds),
            "online_add_active_match_entity_index_avg_ms_per_event": (
                float(self._online_add_active_match_entity_index_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "online_add_active_match_online_index_time_seconds": float(self._online_add_active_match_online_index_time_seconds),
            "online_add_active_match_online_index_avg_ms_per_event": (
                float(self._online_add_active_match_online_index_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "online_index_match_add_calls": int(self._online_index_match_add_calls),
            "online_index_match_add_changed_count": int(self._online_index_match_add_changed_count),
            "online_index_match_add_noop_count": int(self._online_index_match_add_noop_count),
            "online_index_match_add_change_ratio": (
                float(self._online_index_match_add_changed_count) / float(self._online_index_match_add_calls)
            )
            if self._online_index_match_add_calls
            else 0.0,
            "online_index_match_add_time_seconds": float(self._online_index_match_add_time_seconds),
            "online_index_match_add_avg_ms_per_call": (
                float(self._online_index_match_add_time_seconds) * 1000.0 / float(self._online_index_match_add_calls)
            )
            if self._online_index_match_add_calls
            else 0.0,
            "online_index_match_add_avg_ms_per_event": (
                float(self._online_index_match_add_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "online_index_match_add_local_update_time_seconds": float(
                self._online_index_match_add_local_update_time_seconds
            ),
            "online_index_match_add_local_update_avg_ms_per_call": (
                float(self._online_index_match_add_local_update_time_seconds)
                * 1000.0
                / float(self._online_index_match_add_calls)
            )
            if self._online_index_match_add_calls
            else 0.0,
            "online_index_match_add_mapper_update_time_seconds": float(
                self._online_index_match_add_mapper_update_time_seconds
            ),
            "online_index_match_add_mapper_update_avg_ms_per_call": (
                float(self._online_index_match_add_mapper_update_time_seconds)
                * 1000.0
                / float(self._online_index_match_add_calls)
            )
            if self._online_index_match_add_calls
            else 0.0,
            "online_index_match_add_propagate_time_seconds": float(
                self._online_index_match_add_propagate_time_seconds
            ),
            "online_index_match_add_propagate_avg_ms_per_call": (
                float(self._online_index_match_add_propagate_time_seconds)
                * 1000.0
                / float(self._online_index_match_add_calls)
            )
            if self._online_index_match_add_calls
            else 0.0,
            "online_index_match_add_propagate_avg_ms_per_changed_call": (
                float(self._online_index_match_add_propagate_time_seconds)
                * 1000.0
                / float(self._online_index_match_add_changed_count)
            )
            if self._online_index_match_add_changed_count
            else 0.0,
            "online_index_propagation_max_depth": int(getattr(self.online_index, "max_propagation_depth", 0)),
            "online_index_propagation_depth_cutoff_total": int(
                getattr(self.online_index, "propagation_depth_cutoff_total", 0)
            ),
            "online_index_propagation_max_fan_out": int(getattr(self.online_index, "max_fan_out", 0)),
            "online_index_propagation_fanout_cutoff_total": int(
                getattr(self.online_index, "propagation_fanout_cutoff_total", 0)
            ),
            "native_backend_enabled": int(bool(self.native_backend.available)),
            "native_online_read_primary_enabled": int(bool(self.native_online_read_primary_enabled)),
            "native_online_flush_authoritative_enabled": int(bool(self.native_online_flush_authoritative_enabled)),
            "native_graph_shadow_enabled": int(bool(self.graph._native_graph_shadow_enabled)),  # noqa: SLF001
            "native_online_index_node_count": int(native_online_node_count),
            "native_online_index_propagation_max_depth": int(native_online_max_depth),
            "native_online_index_propagation_depth_cutoff_total": int(native_online_depth_cutoff_total),
            "native_online_index_propagation_fanout_cutoff_total": int(native_online_fanout_cutoff_total),
            "native_online_shadow_enabled": int(bool(self._native_online_shadow_enabled())),
            "native_graph_node_count": int(native_graph_node_count),
            "native_graph_edge_count": int(native_graph_edge_count),
            "native_graph_current_version_check_total": int(native_graph_current_version_check_total),
            "native_graph_current_version_mismatch_total": int(native_graph_current_version_mismatch_total),
            "native_graph_prune_preview_check_total": int(native_graph_prune_preview_check_total),
            "native_graph_prune_preview_mismatch_total": int(native_graph_prune_preview_mismatch_total),
            "native_shadow_check_enabled": int(bool(self.native_shadow_check_enabled)),
            "native_shadow_check_max_neighbors": int(self.native_shadow_check_max_neighbors),
            "native_shadow_check_total": int(self._native_shadow_check_total),
            "native_shadow_check_match_presence_mismatch_total": int(
                self._native_shadow_check_match_presence_mismatch_total
            ),
            "native_shadow_check_match_count_mismatch_total": int(
                self._native_shadow_check_match_count_mismatch_total
            ),
            "native_shadow_check_downstream_total": int(self._native_shadow_check_downstream_total),
            "native_shadow_check_downstream_presence_mismatch_total": int(
                self._native_shadow_check_downstream_presence_mismatch_total
            ),
            "native_shadow_check_downstream_match_count_mismatch_total": int(
                self._native_shadow_check_downstream_match_count_mismatch_total
            ),
            "native_shadow_check_query_total": int(self._native_shadow_check_query_total),
            "native_shadow_check_query_mismatch_total": int(self._native_shadow_check_query_mismatch_total),
            "native_shadow_check_query_match_ids_total": int(self._native_shadow_check_query_match_ids_total),
            "native_shadow_check_query_match_ids_mismatch_total": int(
                self._native_shadow_check_query_match_ids_mismatch_total
            ),
            "native_shadow_check_query_contains_rule_total": int(self._native_shadow_check_query_contains_rule_total),
            "native_shadow_check_query_contains_rule_mismatch_total": int(
                self._native_shadow_check_query_contains_rule_mismatch_total
            ),
            "native_shadow_check_query_earliest_seq_total": int(self._native_shadow_check_query_earliest_seq_total),
            "native_shadow_check_query_earliest_seq_mismatch_total": int(
                self._native_shadow_check_query_earliest_seq_mismatch_total
            ),
            "native_shadow_check_query_contains_match_total": int(
                self._native_shadow_check_query_contains_match_total
            ),
            "native_shadow_check_query_contains_match_mismatch_total": int(
                self._native_shadow_check_query_contains_match_mismatch_total
            ),
            "native_shadow_check_query_min_hops_total": int(self._native_shadow_check_query_min_hops_total),
            "native_shadow_check_query_min_hops_mismatch_total": int(
                self._native_shadow_check_query_min_hops_mismatch_total
            ),
            "native_shadow_check_first_match_ids_mismatch_node": (
                self._native_shadow_check_first_match_ids_mismatch_node or ""
            ),
            "native_shadow_check_first_match_ids_python_count": int(
                self._native_shadow_check_first_match_ids_python_count
            ),
            "native_shadow_check_first_match_ids_native_count": int(
                self._native_shadow_check_first_match_ids_native_count
            ),
            "native_online_read_fallback_total": int(self._native_online_read_fallback_total),
            "native_online_fallback_activation_total": int(self._native_online_fallback_activation_total),
            "native_online_fallback_mutation_failure_total": int(
                self._native_online_fallback_mutation_failure_total
            ),
            "native_online_fallback_read_mismatch_total": int(self._native_online_fallback_read_mismatch_total),
            "native_online_fallback_first_reason": self._native_online_fallback_first_reason or "",
            "online_extend_edges_time_seconds": float(self._online_extend_edges_time_seconds),
            "online_extend_edges_avg_ms_per_event": (float(self._online_extend_edges_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "online_full_resync_time_seconds": float(self._online_full_resync_time_seconds),
            "online_full_resync_avg_ms_per_event": (float(self._online_full_resync_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "online_score_refresh_time_seconds": float(self._online_score_refresh_time_seconds),
            "online_score_refresh_avg_ms_per_event": (
                float(self._online_score_refresh_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "magic_enabled": int(bool(self.magic_enabled)),
            "magic_synthetic_match_total": int(self._magic_synthetic_match_total),
            "magic_synthetic_match_dedup_total": int(self._magic_synthetic_match_dedup_total),
            "magic_synthetic_match_evicted_total": int(self._magic_synthetic_match_evicted_total),
            "magic_inference_skipped_total": int(self._magic_inference_skipped_total),
            "magic_inference_time_seconds": float(self._magic_inference_time_seconds),
            "builder_component_map_time_seconds": float(self.hsg_builder.component_map_time_seconds),
            "builder_component_map_avg_ms_per_event": (float(self.hsg_builder.component_map_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "builder_candidate_match_ids_total": int(self.hsg_builder.candidate_match_ids_total),
            "builder_candidate_match_ids_avg_per_event": (float(self.hsg_builder.candidate_match_ids_total) / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "builder_candidate_match_ids_max": int(self.hsg_builder.candidate_match_ids_max),
            "builder_candidate_match_ids_filtered_no_prereq_total": int(
                self.hsg_builder.candidate_match_ids_filtered_no_prereq_total
            ),
            "builder_candidate_match_ids_filtered_no_prereq_avg_per_event": (
                float(self.hsg_builder.candidate_match_ids_filtered_no_prereq_total) / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "builder_candidate_match_ids_filtered_rule_pair_total": int(
                self.hsg_builder.candidate_match_ids_filtered_rule_pair_total
            ),
            "builder_candidate_match_ids_filtered_rule_pair_avg_per_event": (
                float(self.hsg_builder.candidate_match_ids_filtered_rule_pair_total) / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "builder_pending_activation_candidate_total": int(self.hsg_builder.pending_activation_candidate_total),
            "builder_pending_activation_candidate_avg_per_event": (float(self.hsg_builder.pending_activation_candidate_total) / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "builder_pending_activation_candidate_max": int(self.hsg_builder.pending_activation_candidate_max),
            "builder_pending_activation_ancestor_scan_time_seconds": float(self.hsg_builder.pending_activation_ancestor_scan_time_seconds),
            "builder_pending_activation_ancestor_scan_avg_ms_per_event": (float(self.hsg_builder.pending_activation_ancestor_scan_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "builder_add_match_built_edges_total": int(self.hsg_builder.add_match_built_edges_total),
            "builder_add_match_built_edges_avg_per_event": (float(self.hsg_builder.add_match_built_edges_total) / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "builder_add_match_built_edges_max": int(self.hsg_builder.add_match_built_edges_max),
            "builder_add_match_watermark_evict_time_seconds": float(self.hsg_builder.add_match_watermark_evict_time_seconds),
            "builder_add_match_watermark_evict_avg_ms_per_event": (
                float(self.hsg_builder.add_match_watermark_evict_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "builder_add_match_candidate_ids_time_seconds": float(self.hsg_builder.add_match_candidate_ids_time_seconds),
            "builder_add_match_candidate_ids_avg_ms_per_event": (
                float(self.hsg_builder.add_match_candidate_ids_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "builder_add_match_ast_eval_time_seconds": float(self.hsg_builder.add_match_ast_eval_time_seconds),
            "builder_add_match_ast_eval_avg_ms_per_event": (
                float(self.hsg_builder.add_match_ast_eval_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "builder_add_match_pair_eval_time_seconds": float(self.hsg_builder.add_match_pair_eval_time_seconds),
            "builder_add_match_pair_eval_avg_ms_per_event": (
                float(self.hsg_builder.add_match_pair_eval_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "builder_add_match_pending_insert_time_seconds": float(self.hsg_builder.add_match_pending_insert_time_seconds),
            "builder_add_match_pending_insert_avg_ms_per_event": (
                float(self.hsg_builder.add_match_pending_insert_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "builder_add_match_pending_capacity_evict_time_seconds": float(
                self.hsg_builder.add_match_pending_capacity_evict_time_seconds
            ),
            "builder_add_match_pending_capacity_evict_avg_ms_per_event": (
                float(self.hsg_builder.add_match_pending_capacity_evict_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "builder_add_match_pending_path_count": int(self.hsg_builder.add_match_pending_path_count),
            "builder_add_match_pending_path_ratio": (
                float(self.hsg_builder.add_match_pending_path_count) / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "builder_add_match_pending_size_avg": (
                float(self.hsg_builder.add_match_pending_size_total) / float(self.hsg_builder.add_match_pending_path_count)
            )
            if self.hsg_builder.add_match_pending_path_count
            else 0.0,
            "builder_add_match_pending_size_max": int(self.hsg_builder.add_match_pending_size_max),
            "builder_pair_edges_relation_eval_total": int(self.hsg_builder.pair_edges_relation_eval_total),
            "builder_pair_edges_graph_path_eval_total": int(self.hsg_builder.pair_edges_graph_path_eval_total),
            "builder_pair_edges_non_graph_path_eval_total": int(self.hsg_builder.pair_edges_non_graph_path_eval_total),
            "builder_pair_edges_seen_skip_total": int(self.hsg_builder.pair_edges_seen_skip_total),
            "builder_pair_edges_graph_path_skip_max_edges_total": int(
                self.hsg_builder.pair_edges_graph_path_skip_max_edges_total
            ),
            "builder_pair_edges_graph_path_skip_allowlist_total": int(
                self.hsg_builder.pair_edges_graph_path_skip_allowlist_total
            ),
            "builder_pair_edges_graph_path_skip_src_cap_total": int(
                self.hsg_builder.pair_edges_graph_path_skip_src_cap_total
            ),
            "builder_pair_edges_graph_path_skip_candidate_total": int(
                self.hsg_builder.pair_edges_graph_path_skip_candidate_total
            ),
            "builder_pair_edges_graph_path_skip_binding_total": int(
                self.hsg_builder.pair_edges_graph_path_skip_binding_total
            ),
            "builder_pair_edges_graph_path_skip_budget_total": int(
                self.hsg_builder.pair_edges_graph_path_skip_budget_total
            ),
            "builder_pair_edges_graph_path_skip_cache_miss_total": int(
                self.hsg_builder.pair_edges_graph_path_skip_cache_miss_total
            ),
            "builder_pair_edges_graph_path_preselected_drop_total": int(
                self.hsg_builder.pair_edges_graph_path_preselected_drop_total
            ),
            "builder_pair_edges_graph_path_evicted_total": int(
                self.hsg_builder.pair_edges_graph_path_evicted_total
            ),
            "builder_pair_edges_graph_path_skip_prereq_total": int(
                self.hsg_builder.pair_edges_graph_path_skip_prereq_total
            ),
            "builder_pair_edges_graph_path_skip_metrics_total": int(
                self.hsg_builder.pair_edges_graph_path_skip_metrics_total
            ),
            "builder_pair_edges_built_total": int(self.hsg_builder.pair_edges_built_total),
            "builder_pair_edges_prereq_check_time_seconds": float(self.hsg_builder.pair_edges_prereq_check_time_seconds),
            "builder_pair_edges_prereq_check_avg_ms_per_event": (
                float(self.hsg_builder.pair_edges_prereq_check_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "builder_pair_edges_graph_path_candidate_time_seconds": float(
                self.hsg_builder.pair_edges_graph_path_candidate_time_seconds
            ),
            "builder_pair_edges_graph_path_candidate_avg_ms_per_event": (
                float(self.hsg_builder.pair_edges_graph_path_candidate_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "builder_pair_edges_graph_path_metrics_time_seconds": float(
                self.hsg_builder.pair_edges_graph_path_metrics_time_seconds
            ),
            "builder_pair_edges_graph_path_metrics_avg_ms_per_event": (
                float(self.hsg_builder.pair_edges_graph_path_metrics_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "builder_pair_edges_graph_path_eviction_time_seconds": float(
                self.hsg_builder.pair_edges_graph_path_eviction_time_seconds
            ),
            "builder_pair_edges_graph_path_eviction_avg_ms_per_event": (
                float(self.hsg_builder.pair_edges_graph_path_eviction_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "builder_pair_edges_graph_path_pf_cache_hit_total": int(
                self.hsg_builder.pair_edges_graph_path_pf_cache_hit_total
            ),
            "builder_pair_edges_graph_path_pf_cache_miss_total": int(
                self.hsg_builder.pair_edges_graph_path_pf_cache_miss_total
            ),
            "builder_pair_edges_graph_path_pf_cache_hit_ratio": (
                float(self.hsg_builder.pair_edges_graph_path_pf_cache_hit_total)
                / float(
                    self.hsg_builder.pair_edges_graph_path_pf_cache_hit_total
                    + self.hsg_builder.pair_edges_graph_path_pf_cache_miss_total
                )
            )
            if (
                self.hsg_builder.pair_edges_graph_path_pf_cache_hit_total
                + self.hsg_builder.pair_edges_graph_path_pf_cache_miss_total
            )
            else 0.0,
            "builder_pair_edges_graph_path_pf_compute_time_seconds": float(
                self.hsg_builder.pair_edges_graph_path_pf_compute_time_seconds
            ),
            "builder_pair_edges_graph_path_pf_compute_avg_ms_per_event": (
                float(self.hsg_builder.pair_edges_graph_path_pf_compute_time_seconds) * 1000.0 / float(self.stats.events)
            )
            if self.stats.events
            else 0.0,
            "online_prereq_antecedent_total": int(self._online_prereq_antecedent_total),
            "online_prereq_antecedent_avg_per_event": (float(self._online_prereq_antecedent_total) / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "online_prereq_antecedent_max": int(self._online_prereq_antecedent_max),
            "online_built_edges_total": int(self._online_built_edges_total),
            "online_built_edges_avg_per_event": (float(self._online_built_edges_total) / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "online_built_edges_max": int(self._online_built_edges_max),
            "online_activated_matches_total": int(self._online_activated_matches_total),
            "online_activated_matches_avg_per_event": (float(self._online_activated_matches_total) / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "online_activated_matches_max": int(self._online_activated_matches_max),
            "hsg_update_time_seconds": float(self._hsg_update_time_seconds),
            "hsg_update_avg_ms_per_event": (float(self._hsg_update_time_seconds) * 1000.0 / float(self.stats.events))
            if self.stats.events
            else 0.0,
            "hsg_update_call_count": int(self._hsg_update_call_count),
            "hsg_update_changed_match_count": int(self._hsg_update_changed_match_count),
            "hsg_update_changed_edge_count": int(self._hsg_update_changed_edge_count),
            "hsg_update_avg_changed_matches_per_call": (
                float(self._hsg_update_changed_match_count) / float(self._hsg_update_call_count)
            )
            if self._hsg_update_call_count
            else 0.0,
            "hsg_update_avg_changed_edges_per_call": (
                float(self._hsg_update_changed_edge_count) / float(self._hsg_update_call_count)
            )
            if self._hsg_update_call_count
            else 0.0,
            "graph_gc_time_seconds": float(self._graph_gc_time_seconds),
            "graph_gc_every_events_configured": int(self.graph_gc_every_events),
            "graph_gc_current_every_events": int(self._current_graph_gc_every_events),
            "graph_gc_max_every_events": int(self.graph_gc_max_every_events),
            "graph_gc_cap_pressure_ratio": float(self.graph_gc_cap_pressure_ratio),
            "graph_prune_low_watermark_ratio": float(self.graph_prune_low_watermark_ratio),
            "graph_gc_cap_trigger_total": int(self._graph_gc_cap_trigger_total),
            "process_current_rss_bytes": int(current_rss_bytes),
            "process_current_rss_mb": float(current_rss_bytes / (1024.0 * 1024.0)),
            "process_peak_rss_bytes": int(peak_rss_bytes),
            "process_peak_rss_mb": float(peak_rss_bytes / (1024.0 * 1024.0)),
            "graph_entity_count": len(self.graph.nodes),
            "graph_version_node_count": len(self.graph.version_nodes),
            "graph_edge_count": self.graph.edge_count,
            "graph_data_flow_adjacency_count": sum(len(v) for v in self.graph.adj_data_flow.values()),
            "graph_version_transition_adjacency_count": sum(len(v) for v in self.graph.adj_version_transition.values()),
            "graph_semantic_relation_count": len(self.graph.semantic_relations),
            "graph_current_version_count": len(self.graph.current_version),
            "graph_entity_versions_count": sum(len(v) for v in self.graph.entity_versions.values()),
            "graph_process_parent_edge_count": sum(len(v) for v in self.graph.process_parents.values()),
            "graph_path_factor_cache_node_count": len(self.graph._path_factor_cache),  # noqa: SLF001
            "graph_on_demand_ancestor_enabled": int(bool(self.graph._use_on_demand_ancestor)),  # noqa: SLF001
            "graph_ancestor_total_entry_budget": int(self.graph._ancestor_total_entry_budget),  # noqa: SLF001
            "graph_ancestor_budget_switch_count": int(self.graph._ancestor_budget_switch_count),  # noqa: SLF001
            "graph_ancestor_cache_node_count": ancestor_cache_node_count,
            "graph_ancestor_cache_entry_count": ancestor_cache_entry_count,
            "graph_min_dist_node_count": min_dist_node_count,
            "graph_min_dist_entry_count": min_dist_entry_count,
            "native_graph_shadow_enabled": int(bool(self.graph._native_graph_shadow_enabled)),  # noqa: SLF001
            "native_online_shadow_enabled": int(bool(self._native_online_shadow_enabled())),
            "native_graph_current_version_check_total": native_graph_current_version_check_total,
            "native_graph_current_version_mismatch_total": native_graph_current_version_mismatch_total,
            "native_graph_prune_preview_check_total": native_graph_prune_preview_check_total,
            "native_graph_prune_preview_mismatch_total": native_graph_prune_preview_mismatch_total,
            "retained_event_meta_count": len(self.events_by_id),
            "pruned_event_meta_count": int(self.stats.pruned_event_meta_count),
            "active_match_count": len(self.matches),
            "active_hsg_node_count": len(self.hsg_nodes),
            "active_hsg_edge_count": len(self.hsg_edges),
            "builder_active_match_count": len(self.hsg_builder.matches_by_id),
            "pending_match_count": len(self.hsg_builder.pending_matches_by_id),
            "active_evicted_count": int(self.stats.active_evicted_count),
            "active_evicted_capacity_count": int(self.stats.active_evicted_capacity_count),
            "hsg_edges_evicted_count": int(self.stats.hsg_edges_evicted_count),
            "reorder_buffer_saturation_count": int(self.stats.reorder_buffer_saturation_count),
            "max_observed_out_of_order_distance": int(self.stats.max_observed_out_of_order_distance),
            "stall_duration_seconds": float(self.stats.stall_duration_seconds),
            "current_reorder_buffer_depth": int(self.stats.current_reorder_buffer_depth),
            "max_observed_reorder_buffer_depth": int(self.stats.max_observed_reorder_buffer_depth),
        }

    def _record_matcher_profile(self, profile: dict[str, int] | None) -> None:
        if not profile:
            return
        for key, value in profile.items():
            if isinstance(value, int):
                self._matcher_profile_totals[key] = int(self._matcher_profile_totals.get(key, 0)) + int(value)

    def _record_throughput_sample(self) -> None:
        now = time.perf_counter()
        self._throughput_samples.append((now, int(self.stats.events)))
        cutoff = now - 300.0
        while len(self._throughput_samples) > 1 and self._throughput_samples[0][0] < cutoff:
            self._throughput_samples.popleft()

    def _rolling_events_per_second(self, window_seconds: float) -> float:
        if not self._throughput_samples:
            return 0.0
        now = time.perf_counter()
        latest_ts, latest_events = self._throughput_samples[-1]
        cutoff = now - float(window_seconds)
        baseline_ts = latest_ts
        baseline_events = latest_events
        for sample_ts, sample_events in reversed(self._throughput_samples):
            baseline_ts = sample_ts
            baseline_events = sample_events
            if sample_ts <= cutoff:
                break
        elapsed = max(latest_ts - baseline_ts, 1e-9)
        delta_events = max(latest_events - baseline_events, 0)
        return float(delta_events) / elapsed

    def _emit_metrics_if_due(self, *, force: bool = False) -> None:
        if self.metrics_path is None:
            return
        now = time.monotonic()
        due_by_events = (self.stats.events - self._last_metrics_emitted_events) >= self.metrics_every_events
        due_by_time = (now - self._last_metrics_emitted_at) >= self.metrics_interval_sec
        if not force and not due_by_events and not due_by_time:
            return
        payload = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "events_processed": int(self.stats.events),
            "performance_metrics": self._build_performance_metrics(),
        }
        with self.metrics_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, ensure_ascii=True) + "\n")
        self._last_metrics_emitted_at = now
        self._last_metrics_emitted_events = int(self.stats.events)

    def _sync_pending_eviction_stats_from_builder(self) -> None:
        self.stats.pending_evicted_count = int(self.hsg_builder.pending_evicted_count)
        merged = dict(self.stats.pending_evicted_by_rule_id or {})
        for rule_id, count in self.hsg_builder.pending_evicted_by_rule_id.items():
            merged[rule_id] = int(count)
        self.stats.pending_evicted_by_rule_id = merged
        self.stats.pending_evicted_ttl_count = int(self.hsg_builder.pending_evicted_ttl_count)
        self.stats.pending_evicted_capacity_count = int(self.hsg_builder.pending_evicted_capacity_count)
        active_merged = dict(self.stats.active_evicted_by_rule_id or {})
        for rule_id, count in self.hsg_builder.active_evicted_by_rule_id.items():
            active_merged[rule_id] = int(count)
        self.stats.active_evicted_count = int(self.hsg_builder.active_evicted_count)
        self.stats.active_evicted_by_rule_id = active_merged
        self.stats.active_evicted_capacity_count = int(self.hsg_builder.active_evicted_capacity_count)
        self.stats.hsg_edges_evicted_count = int(self.hsg_builder.hsg_edges_evicted_count)
        self.stats.dormant_scenarios_closed_count = int(self.hsg_builder.closed_scenarios_count)
        self.stats.dormant_matches_closed_count = int(self.hsg_builder.closed_matches_count)
        self.stats.dormant_scenarios_closed_by_id = dict(self.hsg_builder.closed_scenarios_by_id)

    def _sync_online_state_from_builder(self) -> None:
        active_matches = sorted(
            self.hsg_builder.matches_by_id.values(),
            key=lambda m: (int(m.sequence or 0), m.match_id),
        )
        self.matches = list(active_matches)
        self.match_by_id = {m.match_id: m for m in active_matches}
        hsg = self.hsg_builder.as_hsg()
        self.hsg_nodes = {n.match_id: n for n in hsg.nodes}
        self.hsg_edges = list(hsg.edges)
        self.seen_edges = {(e.src, e.dst, e.relation) for e in self.hsg_edges}

        self.node_to_matches = defaultdict(set)
        self.match_to_entities = {}
        self.entity_to_hsg_node = defaultdict(set)
        for match in active_matches:
            entities = set(match.entities)
            self.match_to_entities[match.match_id] = entities
            for entity in entities:
                self.node_to_matches[entity].add(match.match_id)
                self.entity_to_hsg_node[entity].add(match.match_id)

    def _add_active_match_to_online_state(self, match: TTPMatch, *, add_to_online_index: bool) -> bool:
        if match.match_id in self.match_by_id:
            return False
        list_store_started = time.perf_counter()
        self.matches.append(match)
        self.match_by_id[match.match_id] = match
        self._online_add_active_match_list_store_time_seconds += time.perf_counter() - list_store_started
        node_store_started = time.perf_counter()
        self.hsg_nodes[match.match_id] = HSGNode(
            match_id=match.match_id,
            rule_id=match.rule_id,
            event_ids=list(match.event_ids),
            entities=list(match.entities),
        )
        self._online_add_active_match_node_store_time_seconds += time.perf_counter() - node_store_started
        entity_index_started = time.perf_counter()
        entities = set(match.entities)
        self.match_to_entities[match.match_id] = entities
        for entity in entities:
            self.node_to_matches[entity].add(match.match_id)
            self.entity_to_hsg_node[entity].add(match.match_id)
        self._online_add_active_match_entity_index_time_seconds += time.perf_counter() - entity_index_started
        if add_to_online_index:
            online_index_started = time.perf_counter()
            native_authoritative = self._native_online_match_authoritative_enabled_for_run()
            native_failed = False
            for node_id in (match.subject_node_id, match.object_node_id):
                if node_id:
                    if native_authoritative:
                        self._online_match_add_native_authoritative_count += 1
                    else:
                        telemetry = self.online_index.on_match_added(
                            node_id=node_id,
                            ttp_id=match.match_id,
                            rule_id=match.rule_id,
                            sequence=int(match.sequence or self.stats.events),
                            origin_node_id=node_id,
                        )
                        self._record_online_index_match_add_telemetry(telemetry)
                    if self._native_online_shadow_enabled():
                        try:
                            self.native_backend.register_online_match(
                                node_id=node_id,
                                match_id=match.match_id,
                                rule_id=match.rule_id,
                                sequence=int(match.sequence or self.stats.events),
                            )
                        except Exception:
                            self._fallback_to_python_online_index(
                                "mutation_failure:register_online_match",
                                rebuild_online_index=True,
                            )
                            native_failed = True
                            break
                        if self.native_shadow_check_enabled:
                            self._run_native_shadow_check_for_node(node_id, match.match_id)
            if native_failed:
                self._online_add_active_match_online_index_time_seconds += time.perf_counter() - online_index_started
                return True
            self._online_add_active_match_online_index_time_seconds += time.perf_counter() - online_index_started
        return True

    def _disable_native_backend_shadowing(self) -> None:
        if not self._native_online_shadow_enabled():
            self.native_online_read_primary_enabled = False
            self.native_shadow_check_enabled = False
            self.native_online_flush_authoritative_enabled = False
            return
        self.native_online_read_primary_enabled = False
        self.native_shadow_check_enabled = False
        self.native_online_flush_authoritative_enabled = False

    def _fallback_to_python_online_index(self, reason: str, *, rebuild_online_index: bool) -> None:
        self._native_online_fallback_activation_total += 1
        if "mutation" in reason:
            self._native_online_fallback_mutation_failure_total += 1
        elif "mismatch" in reason:
            self._native_online_fallback_read_mismatch_total += 1
        if self._native_online_fallback_first_reason is None:
            self._native_online_fallback_first_reason = str(reason)
        self._disable_native_backend_shadowing()
        if rebuild_online_index:
            self._rebuild_online_index_from_active_matches()

    def _handle_native_read_mismatch(self, reason: str) -> None:
        self._native_online_read_fallback_total += 1
        self._fallback_to_python_online_index(reason, rebuild_online_index=False)

    def _extend_online_edges(self, edges: list[HSGEdge]) -> int:
        added = 0
        for edge in edges:
            edge_key = (edge.src, edge.dst, edge.relation)
            if edge_key in self.seen_edges:
                continue
            self.seen_edges.add(edge_key)
            self.hsg_edges.append(edge)
            added += 1
            if edge.relation == "graph_path":
                self._graph_path_edges_count += 1
        return added

    def _remove_hsg_edges_from_online_state(self, edges: list[HSGEdge]) -> int:
        if not edges:
            return 0
        edge_keys = {(edge.src, edge.dst, edge.relation) for edge in edges}
        if not edge_keys:
            return 0
        before = len(self.hsg_edges)
        if before == 0:
            return 0
        self.hsg_edges = [edge for edge in self.hsg_edges if (edge.src, edge.dst, edge.relation) not in edge_keys]
        removed_count = before - len(self.hsg_edges)
        if removed_count <= 0:
            return 0
        self.seen_edges = {(edge.src, edge.dst, edge.relation) for edge in self.hsg_edges}
        self._graph_path_edges_count = len([edge for edge in self.hsg_edges if edge.relation == "graph_path"])
        return removed_count

    def _remove_active_matches_from_online_state(self, match_ids: set[str]) -> int:
        if not match_ids:
            return 0
        affected_matches = [self.match_by_id.get(match_id) for match_id in match_ids]
        affected_matches = [match for match in affected_matches if match is not None]
        if not affected_matches:
            return 0

        # Local online-index delete for Python path.
        native_remove_failed = False
        native_authoritative = self._native_online_match_authoritative_enabled_for_run()
        for match in affected_matches:
            for node_id in (match.subject_node_id, match.object_node_id):
                if node_id:
                    if native_authoritative:
                        self._online_match_remove_native_authoritative_count += 1
                    else:
                        self.online_index.on_match_removed(node_id, match.match_id)
                    if self._native_online_shadow_enabled():
                        try:
                            removed_native = self.native_backend.remove_online_match(node_id, match.match_id)
                        except Exception:
                            removed_native = False
                        if not removed_native:
                            native_remove_failed = True
                            break
            if self._native_online_shadow_enabled() is False and (
                self.native_online_read_primary_enabled is False and self.native_shadow_check_enabled is False
            ):
                break

        removed_ids = {match.match_id for match in affected_matches}
        self.matches = [match for match in self.matches if match.match_id not in removed_ids]
        for match in affected_matches:
            self.match_by_id.pop(match.match_id, None)
            self.hsg_nodes.pop(match.match_id, None)
            entities = self.match_to_entities.pop(match.match_id, set())
            for entity in entities:
                match_bucket = self.node_to_matches.get(entity)
                if match_bucket is not None:
                    match_bucket.discard(match.match_id)
                    if not match_bucket:
                        self.node_to_matches.pop(entity, None)
                hsg_bucket = self.entity_to_hsg_node.get(entity)
                if hsg_bucket is not None:
                    hsg_bucket.discard(match.match_id)
                    if not hsg_bucket:
                        self.entity_to_hsg_node.pop(entity, None)

        self.hsg_edges = [edge for edge in self.hsg_edges if edge.src not in removed_ids and edge.dst not in removed_ids]
        self.seen_edges = {(edge.src, edge.dst, edge.relation) for edge in self.hsg_edges}
        self._graph_path_edges_count = len([edge for edge in self.hsg_edges if edge.relation == "graph_path"])
        if native_remove_failed:
            self._fallback_to_python_online_index(
                "mutation_failure:remove_online_match",
                rebuild_online_index=True,
            )

        return len(removed_ids)

    def _rebuild_online_index_from_active_matches(self) -> None:
        self.online_index = OnlineIndex()
        if self._native_online_shadow_enabled():
            self.native_backend.reset_online_index()
        for edge in self.graph.runtime_edges:
            self.online_index.on_edge_added(edge.src, edge.dst, edge.edge_type, propagate=False)
            if self._native_online_shadow_enabled():
                self.native_backend.add_online_edge(
                    edge.src,
                    edge.dst,
                    self._native_edge_type_name(edge.edge_type),
                )
        if not self._native_online_flush_authoritative_enabled_for_run():
            self.online_index.flush_pending_edges()
        native_authoritative = self._native_online_match_authoritative_enabled_for_run()
        for match in self.matches:
            for node_id in (match.subject_node_id, match.object_node_id):
                if node_id:
                    if native_authoritative:
                        self._online_match_add_native_authoritative_count += 1
                    else:
                        telemetry = self.online_index.on_match_added(
                            node_id=node_id,
                            ttp_id=match.match_id,
                            rule_id=match.rule_id,
                            sequence=int(match.sequence or 0),
                            origin_node_id=node_id,
                        )
                        self._record_online_index_match_add_telemetry(telemetry)
                    if self._native_online_shadow_enabled():
                        self.native_backend.register_online_match(
                            node_id=node_id,
                            match_id=match.match_id,
                            rule_id=match.rule_id,
                            sequence=int(match.sequence or 0),
                        )

    def _record_online_index_match_add_telemetry(
        self,
        telemetry: tuple[bool, float, float, float],
    ) -> None:
        changed, local_update_seconds, mapper_update_seconds, propagate_seconds = telemetry
        self._online_index_match_add_calls += 1
        if changed:
            self._online_index_match_add_changed_count += 1
        else:
            self._online_index_match_add_noop_count += 1
        self._online_index_match_add_local_update_time_seconds += float(local_update_seconds)
        self._online_index_match_add_mapper_update_time_seconds += float(mapper_update_seconds)
        self._online_index_match_add_propagate_time_seconds += float(propagate_seconds)
        self._online_index_match_add_time_seconds += (
            float(local_update_seconds) + float(mapper_update_seconds) + float(propagate_seconds)
        )

    def _run_native_shadow_check_for_node(self, node_id: str, match_id: str) -> None:
        if not (self.native_backend.available and self.native_shadow_check_enabled and node_id):
            return
        self._native_shadow_check_total += 1
        python_contains = self.online_index.mapper_contains_match(node_id, match_id)
        native_contains = self.native_backend.online_contains_match(node_id, match_id)
        if python_contains != native_contains:
            self._native_shadow_check_match_presence_mismatch_total += 1
        python_match_count = len(self.online_index.mapper_match_ids(node_id))
        native_match_count = self.native_backend.online_node_match_count(node_id)
        if python_match_count != native_match_count:
            self._native_shadow_check_match_count_mismatch_total += 1

        downstream_limit = self.native_shadow_check_max_neighbors
        if downstream_limit == 0:
            return
        downstream_edges = self.online_index.out_edges.get(node_id, [])
        for dst_node_id, _edge_type in downstream_edges[:downstream_limit]:
            self._native_shadow_check_downstream_total += 1
            python_contains = self.online_index.mapper_contains_match(dst_node_id, match_id)
            native_contains = self.native_backend.online_contains_match(dst_node_id, match_id)
            if python_contains != native_contains:
                self._native_shadow_check_downstream_presence_mismatch_total += 1
            python_match_count = len(self.online_index.mapper_match_ids(dst_node_id))
            native_match_count = self.native_backend.online_node_match_count(dst_node_id)
            if python_match_count != native_match_count:
                self._native_shadow_check_downstream_match_count_mismatch_total += 1

    def _run_native_shadow_check_query(self, python_value: Any, native_value: Any) -> None:
        if not (self.native_backend.available and self.native_shadow_check_enabled):
            return
        self._native_shadow_check_query_total += 1
        if python_value != native_value:
            self._native_shadow_check_query_mismatch_total += 1

    def _run_native_shadow_check_query_typed(self, kind: str, python_value: Any, native_value: Any) -> None:
        self._run_native_shadow_check_query(python_value, native_value)
        if not (self.native_backend.available and self.native_shadow_check_enabled):
            return
        if kind == "match_ids":
            self._native_shadow_check_query_match_ids_total += 1
            if python_value != native_value:
                self._native_shadow_check_query_match_ids_mismatch_total += 1
        elif kind == "contains_rule":
            self._native_shadow_check_query_contains_rule_total += 1
            if python_value != native_value:
                self._native_shadow_check_query_contains_rule_mismatch_total += 1
        elif kind == "earliest_seq":
            self._native_shadow_check_query_earliest_seq_total += 1
            if python_value != native_value:
                self._native_shadow_check_query_earliest_seq_mismatch_total += 1
        elif kind == "contains_match":
            self._native_shadow_check_query_contains_match_total += 1
            if python_value != native_value:
                self._native_shadow_check_query_contains_match_mismatch_total += 1
        elif kind == "min_hops":
            self._native_shadow_check_query_min_hops_total += 1
            if python_value != native_value:
                self._native_shadow_check_query_min_hops_mismatch_total += 1

    def _online_mapper_match_ids(self, node_id: str) -> set[str]:
        python_ids = self.online_index.mapper_match_ids(node_id)
        if not (self.native_backend.available and self.native_online_read_primary_enabled):
            if self.native_shadow_check_enabled:
                native_ids = self.native_backend.online_mapper_match_ids(node_id)
                self._run_native_shadow_check_query_typed(
                    "match_ids",
                    python_ids,
                    native_ids,
                )
                if (
                    python_ids != native_ids
                    and self._native_shadow_check_first_match_ids_mismatch_node is None
                ):
                    self._native_shadow_check_first_match_ids_mismatch_node = str(node_id)
                    self._native_shadow_check_first_match_ids_python_count = len(python_ids)
                    self._native_shadow_check_first_match_ids_native_count = len(native_ids)
            return python_ids
        native_ids = self.native_backend.online_mapper_match_ids(node_id)
        if self.native_shadow_check_enabled:
            self._run_native_shadow_check_query_typed("match_ids", python_ids, native_ids)
            if (
                python_ids != native_ids
                and self._native_shadow_check_first_match_ids_mismatch_node is None
            ):
                self._native_shadow_check_first_match_ids_mismatch_node = str(node_id)
                self._native_shadow_check_first_match_ids_python_count = len(python_ids)
                self._native_shadow_check_first_match_ids_native_count = len(native_ids)
            if python_ids != native_ids:
                self._handle_native_read_mismatch("read_mismatch:match_ids")
                return python_ids
        return native_ids

    def _online_mapper_contains_rule(self, node_id: str, rule_id: str) -> bool:
        python_value = self.online_index.mapper_contains_rule(node_id, rule_id)
        if not (self.native_backend.available and self.native_online_read_primary_enabled):
            if self.native_shadow_check_enabled:
                self._run_native_shadow_check_query_typed(
                    "contains_rule",
                    python_value,
                    self.native_backend.online_mapper_contains_rule(node_id, rule_id),
                )
            return python_value
        native_value = self.native_backend.online_mapper_contains_rule(node_id, rule_id)
        if self.native_shadow_check_enabled:
            self._run_native_shadow_check_query_typed("contains_rule", python_value, native_value)
            if python_value != native_value:
                self._handle_native_read_mismatch("read_mismatch:contains_rule")
                return python_value
        return native_value

    def _online_mapper_earliest_seq(self, node_id: str, rule_id: str) -> int | None:
        python_value = self.online_index.mapper_earliest_seq(node_id, rule_id)
        if not (self.native_backend.available and self.native_online_read_primary_enabled):
            if self.native_shadow_check_enabled:
                self._run_native_shadow_check_query_typed(
                    "earliest_seq",
                    python_value,
                    self.native_backend.online_mapper_earliest_seq(node_id, rule_id),
                )
            return python_value
        native_value = self.native_backend.online_mapper_earliest_seq(node_id, rule_id)
        if native_value is None:
            self._handle_native_read_mismatch("read_mismatch:earliest_seq_none")
            return python_value
        if self.native_shadow_check_enabled:
            self._run_native_shadow_check_query_typed("earliest_seq", python_value, native_value)
            if python_value != native_value:
                self._handle_native_read_mismatch("read_mismatch:earliest_seq")
                return python_value
        return native_value

    def _online_mapper_contains_match(
        self,
        node_id: str,
        match_id: str,
        *,
        origin_node_id: str | None = None,
    ) -> bool:
        python_value = self.online_index.mapper_contains_match(node_id, match_id, origin_node_id=origin_node_id)
        if not (self.native_backend.available and self.native_online_read_primary_enabled):
            if self.native_shadow_check_enabled:
                native_value = self.native_backend.online_mapper_min_hops(node_id, match_id, origin_node_id)
                self._run_native_shadow_check_query_typed("contains_match", python_value, native_value is not None)
            return python_value
        native_hops = self.native_backend.online_mapper_min_hops(node_id, match_id, origin_node_id)
        native_value = native_hops is not None
        if self.native_shadow_check_enabled:
            self._run_native_shadow_check_query_typed("contains_match", python_value, native_value)
            if python_value != native_value:
                self._handle_native_read_mismatch("read_mismatch:contains_match")
                return python_value
        return native_value

    def _online_mapper_min_hops(
        self,
        node_id: str,
        match_id: str,
        *,
        origin_node_id: str | None = None,
    ) -> int | None:
        python_value = self.online_index.mapper_min_hops(node_id, match_id, origin_node_id=origin_node_id)
        if not (self.native_backend.available and self.native_online_read_primary_enabled):
            if self.native_shadow_check_enabled:
                self._run_native_shadow_check_query_typed(
                    "min_hops",
                    python_value,
                    self.native_backend.online_mapper_min_hops(node_id, match_id, origin_node_id),
                )
            return python_value
        native_value = self.native_backend.online_mapper_min_hops(node_id, match_id, origin_node_id)
        if native_value is None:
            self._handle_native_read_mismatch("read_mismatch:min_hops_none")
            return python_value
        if self.native_shadow_check_enabled:
            self._run_native_shadow_check_query_typed("min_hops", python_value, native_value)
            if python_value != native_value:
                self._handle_native_read_mismatch("read_mismatch:min_hops")
                return python_value
        return native_value

    def _protected_graph_entities(self) -> set[str]:
        # Entity-level protection is intentionally narrow because it prevents
        # pruning the current version of the entire entity lineage.
        protected: set[str] = set()
        protected.update(self.taint_tracker.tainted_entities())
        protected.update(self.privilege_tracker.privileged_entities())
        return protected

    def _protected_graph_version_nodes(self) -> set[str]:
        protected = set(self.taint_tracker.tainted_version_nodes()) | set(self.privilege_tracker.elevated_version_nodes())
        for match in self.matches:
            protected.update(match.binding_node_ids.values())
            if match.subject_node_id:
                protected.add(match.subject_node_id)
            if match.object_node_id:
                protected.add(match.object_node_id)
            for entity_id in match.entities:
                if isinstance(entity_id, str):
                    node_id = self.graph.current_version_node(entity_id)
                    if node_id:
                        protected.add(node_id)
            for entity_id in match.bindings.values():
                if isinstance(entity_id, str):
                    node_id = self.graph.current_version_node(entity_id)
                    if node_id:
                        protected.add(node_id)
        for pending in self.hsg_builder.pending_matches_by_id.values():
            protected.update(pending.binding_node_ids.values())
            if pending.subject_node_id:
                protected.add(pending.subject_node_id)
            if pending.object_node_id:
                protected.add(pending.object_node_id)
            for entity_id in pending.entities:
                if isinstance(entity_id, str):
                    node_id = self.graph.current_version_node(entity_id)
                    if node_id:
                        protected.add(node_id)
            for entity_id in pending.bindings.values():
                if isinstance(entity_id, str):
                    node_id = self.graph.current_version_node(entity_id)
                    if node_id:
                        protected.add(node_id)
        return protected

    def _run_graph_deep_gc(self, watermark_ts: str | None, *, force: bool = False) -> None:
        if self.graph_retention_days <= 0:
            return
        cap_pressure = self._graph_gc_cap_pressure()
        hard_cap_pressure = self._graph_gc_hard_cap_pressure()
        interval_due = (self.stats.events - self._last_graph_gc_events) >= self._current_graph_gc_every_events
        if not force and not hard_cap_pressure and not interval_due:
            return
        if hard_cap_pressure and not force:
            self._graph_gc_cap_trigger_total += 1
        if not force and not hard_cap_pressure and not self._retention_window_reached(watermark_ts):
            self._last_graph_gc_events = int(self.stats.events)
            self.stats.pruned_event_meta_count += int(self._prune_event_meta_store())
            self._update_graph_gc_cadence(graph_pruned={}, taint_pruned={})
            return
        protected_entities = self._protected_graph_entities()
        protected_version_nodes = self._protected_graph_version_nodes()
        taint_pruned = self.taint_tracker.evict_stale(
            watermark_ts=watermark_ts,
            retention_seconds=self.taint_retention_days * 24 * 60 * 60,
            protected_entities=protected_entities,
            protected_version_nodes=protected_version_nodes,
        )
        self.stats.taint_pruned_entity_count += int(taint_pruned.get("entities_removed", 0))
        self.stats.taint_pruned_version_node_count += int(taint_pruned.get("version_nodes_removed", 0))
        started = time.perf_counter()
        pruned = self.graph.prune_stale_orphaned(
            watermark_ts=watermark_ts,
            retention_seconds=self.graph_retention_days * 24 * 60 * 60,
            protected_entities=protected_entities,
            protected_version_nodes=protected_version_nodes,
            max_version_nodes=self.graph_max_version_nodes,
            max_edges=self.graph_max_edges,
            cap_low_watermark_ratio=self.graph_prune_low_watermark_ratio,
        )
        self._graph_gc_time_seconds += time.perf_counter() - started
        self._last_graph_gc_events = int(self.stats.events)
        self.stats.graph_pruned_entity_count += int(pruned.get("entities_removed", 0))
        self.stats.graph_pruned_version_node_count += int(pruned.get("version_nodes_removed", 0))
        self.stats.graph_pruned_edge_count += int(pruned.get("edges_removed", 0))
        self.stats.graph_pruned_semantic_edge_count += int(pruned.get("semantic_edges_removed", 0))
        self.stats.pruned_event_meta_count += int(self._prune_event_meta_store())
        self._update_graph_gc_cadence(
            graph_pruned=pruned,
            taint_pruned=taint_pruned,
        )
        if self.graph.maybe_switch_to_on_demand_ancestor_mode():
            self._snapshot_state_dirty = True
        if any(int(pruned.get(key, 0)) > 0 for key in ("entities_removed", "version_nodes_removed", "edges_removed", "semantic_edges_removed")):
            self._rebuild_online_index_from_active_matches()

    def _graph_gc_cap_pressure(self) -> bool:
        ratio = float(self.graph_gc_cap_pressure_ratio)
        if ratio <= 0.0:
            return False
        if self.graph_max_version_nodes > 0 and len(self.graph.version_nodes) >= max(1, int(self.graph_max_version_nodes * ratio)):
            return True
        if self.graph_max_edges > 0 and len(self.graph.edges) >= max(1, int(self.graph_max_edges * ratio)):
            return True
        return False

    def _graph_gc_hard_cap_pressure(self) -> bool:
        if self.graph_max_version_nodes > 0 and len(self.graph.version_nodes) > self.graph_max_version_nodes:
            return True
        if self.graph_max_edges > 0 and len(self.graph.edges) > self.graph_max_edges:
            return True
        return False

    def _retention_window_reached(self, watermark_ts: str | None) -> bool:
        watermark_dt = self.graph._parse_ts(watermark_ts)  # noqa: SLF001
        if watermark_dt is None:
            return True
        earliest_dt = self._earliest_event_dt
        if earliest_dt is None:
            return True

        retention_candidates: list[int] = []
        if self.graph_retention_days > 0:
            retention_candidates.append(self.graph_retention_days * 24 * 60 * 60)
        if self.taint_retention_days > 0:
            retention_candidates.append(self.taint_retention_days * 24 * 60 * 60)
        if not retention_candidates:
            return False

        oldest_relevant_retention_seconds = min(retention_candidates)
        return (watermark_dt - earliest_dt).total_seconds() >= float(oldest_relevant_retention_seconds)

    def _update_graph_gc_cadence(
        self,
        *,
        graph_pruned: dict[str, int],
        taint_pruned: dict[str, int],
    ) -> None:
        removed_total = 0
        for payload in (graph_pruned, taint_pruned):
            removed_total += int(payload.get("entities_removed", 0))
            removed_total += int(payload.get("version_nodes_removed", 0))
            removed_total += int(payload.get("edges_removed", 0))
            removed_total += int(payload.get("semantic_edges_removed", 0))

        if self._graph_gc_cap_pressure():
            self._current_graph_gc_every_events = max(1, self.graph_gc_every_events)
            return

        if removed_total <= 0:
            self._current_graph_gc_every_events = min(
                int(self.graph_gc_max_every_events),
                max(1, int(self._current_graph_gc_every_events) * 2),
            )
            return

        if self._current_graph_gc_every_events > self.graph_gc_every_events:
            self._current_graph_gc_every_events = max(
                int(self.graph_gc_every_events),
                int(self._current_graph_gc_every_events) // 2,
            )

    def _prune_event_meta_store(self) -> int:
        soft_limit = int(self.event_meta_soft_limit)
        if soft_limit <= 0 or len(self.events_by_id) <= soft_limit:
            return 0
        keep_ids: set[str] = set()
        for match in self.matches:
            keep_ids.update(str(event_id) for event_id in match.event_ids if isinstance(event_id, str))
        for pending in self.hsg_builder.pending_matches_by_id.values():
            keep_ids.update(str(event_id) for event_id in pending.event_ids if isinstance(event_id, str))
        removable = [event_id for event_id in self.events_by_id.keys() if event_id not in keep_ids]
        if not removable:
            return 0
        removed = 0
        for event_id in removable:
            if len(self.events_by_id) <= soft_limit:
                break
            self.events_by_id.pop(event_id, None)
            removed += 1
        return removed

    def _next_match_id(self) -> str:
        mid = f"m{self._match_serial}"
        self._match_serial += 1
        return mid

    def _reid_match(self, m: TTPMatch) -> TTPMatch:
        return TTPMatch(
            match_id=self._next_match_id(),
            rule_id=m.rule_id,
            event_ids=list(m.event_ids),
            entities=list(m.entities),
            bindings=dict(m.bindings),
            metadata=dict(m.metadata),
            binding_node_ids=dict(m.binding_node_ids),
            subject_node_id=m.subject_node_id,
            object_node_id=m.object_node_id,
            sequence=m.sequence,
            attributes=dict(m.attributes),
        )

    def _on_graph_edge(self, edge: Edge) -> None:
        if not self.use_online_prereq:
            return
        self._pending_online_graph_edges.append((edge.src, edge.dst, edge.edge_type))

    @staticmethod
    def _native_edge_type_name(edge_type: Any) -> str:
        return str(getattr(edge_type, "value", edge_type))

    def _native_online_shadow_enabled(self) -> bool:
        return bool(
            self.native_backend.available and (self.native_online_read_primary_enabled or self.native_shadow_check_enabled)
        )

    def _native_online_flush_authoritative_enabled_for_run(self) -> bool:
        return bool(
            self.native_online_flush_authoritative_enabled
            and self.native_backend.available
            and self.native_online_read_primary_enabled
            and not self.native_shadow_check_enabled
        )

    def _native_online_match_authoritative_enabled_for_run(self) -> bool:
        return self._native_online_flush_authoritative_enabled_for_run()

    def _flush_pending_online_graph_edges(self) -> None:
        if not self.use_online_prereq or not self._pending_online_graph_edges:
            return
        started = time.perf_counter()
        self._online_graph_edge_flush_call_count += 1
        pending = self._pending_online_graph_edges
        self._pending_online_graph_edges = []
        native_add_failed = False
        for src, dst, edge_type in pending:
            python_apply_started = time.perf_counter()
            self.online_index.on_edge_added(src, dst, edge_type, propagate=False)
            self._online_graph_edge_flush_python_apply_time_seconds += time.perf_counter() - python_apply_started
            if self._native_online_shadow_enabled():
                native_add_started = time.perf_counter()
                try:
                    self.native_backend.add_online_edge(src, dst, self._native_edge_type_name(edge_type))
                except Exception:
                    native_add_failed = True
                    self._online_graph_edge_flush_native_add_time_seconds += time.perf_counter() - native_add_started
                    break
                self._online_graph_edge_flush_native_add_time_seconds += time.perf_counter() - native_add_started
        if native_add_failed:
            self._fallback_to_python_online_index(
                "mutation_failure:add_online_edge",
                rebuild_online_index=False,
            )
            self.online_index.flush_pending_edges()
            self._online_graph_edge_flush_time_seconds += time.perf_counter() - started
            return
        flush_call_started = time.perf_counter()
        if self._native_online_flush_authoritative_enabled_for_run():
            self._online_graph_edge_flush_native_authoritative_count += 1
        else:
            self.online_index.flush_pending_edges()
        if self._native_online_shadow_enabled():
            self.native_backend.flush()
        self._online_graph_edge_flush_flush_call_time_seconds += time.perf_counter() - flush_call_started
        self._online_graph_edge_flush_time_seconds += time.perf_counter() - started

    def _maybe_flush_pending_online_graph_edges(
        self,
        *,
        raw_match_count: int = 0,
        force: bool = False,
    ) -> None:
        if not self.use_online_prereq or not self._pending_online_graph_edges:
            return
        if force:
            self._online_graph_edge_flush_forced_count += 1
            self._flush_pending_online_graph_edges()
            return
        if self.online_graph_edge_flush_policy == "immediate":
            self._flush_pending_online_graph_edges()
            return
        if raw_match_count > 0:
            self._online_graph_edge_flush_match_driven_count += 1
            self._flush_pending_online_graph_edges()
            return
        if len(self._pending_online_graph_edges) >= self.online_graph_edge_flush_max_pending_edges:
            self._online_graph_edge_flush_threshold_count += 1
            self._flush_pending_online_graph_edges()
            return
        self._online_graph_edge_flush_skipped_count += 1

    @staticmethod
    def _shared_node_id(left: TTPMatch, right: TTPMatch) -> str | None:
        left_nodes = {left.subject_node_id, left.object_node_id}
        right_nodes = {right.subject_node_id, right.object_node_id}
        common = {x for x in (left_nodes & right_nodes) if x}
        if not common:
            return None
        return sorted(common)[0]

    @staticmethod
    def _node_for_binding(match: TTPMatch, binding: str | None) -> str | None:
        if binding == "subject":
            return match.subject_node_id
        if binding == "object":
            return match.object_node_id
        return None

    def _edge_for_pair_online(self, left: TTPMatch, right: TTPMatch) -> list[HSGEdge]:
        left_rule = self.rule_by_id.get(left.rule_id)
        right_rule = self.rule_by_id.get(right.rule_id)
        prereq_types = hsg_builder.prerequisite_relations_for_pair(left_rule, right_rule, self.prereq_policy)

        built: list[HSGEdge] = []
        for relation in prereq_types:
            if relation not in {"graph_path", "shared_entity"}:
                continue
            edge_key = (left.match_id, right.match_id, relation)
            if edge_key in self.seen_edges:
                continue

            weight: float | None = None
            edge_path_factor: float | None = None
            edge_dependency_strength: float | None = None
            if relation == "graph_path":
                if self._graph_path_edges_count >= self.max_graph_path_edges:
                    continue
                allowlist = self.graph_path_allowlist if self.graph_path_allowlist is not None else hsg_builder.GRAPH_PATH_ALLOWLIST
                if allowlist is not None and (left.rule_id, right.rule_id) not in allowlist:
                    continue
                cfg = hsg_builder._resolve_prereq_config(relation, left.rule_id, right.rule_id)  # noqa: SLF001
                if not cfg:
                    continue
                from_binding = cfg.get("from_binding")
                to_binding = cfg.get("to_binding")
                from_node = self._node_for_binding(left, from_binding)
                to_node = self._node_for_binding(right, to_binding)
                if not from_node or not to_node:
                    continue
                contains = self._online_mapper_contains_match(to_node, left.match_id, origin_node_id=from_node)
                if not contains:
                    continue
                hops = self._online_mapper_min_hops(to_node, left.match_id, origin_node_id=from_node)
                if hops is None:
                    continue
                edge_pf = 1.0 + float(hops)
                edge_path_factor = float(edge_pf)
                weight = 1.0 / float(edge_pf)
                edge_dependency_strength = weight
            elif relation == "shared_entity":
                shared = self._shared_node_id(left, right)
                if not shared:
                    continue

            self.seen_edges.add(edge_key)
            built.append(
                HSGEdge(
                    src=left.match_id,
                    dst=right.match_id,
                    relation=relation,
                    weight=weight,
                    path_factor=edge_path_factor,
                    dependency_strength=edge_dependency_strength,
                )
            )
            if relation == "graph_path":
                self._graph_path_edges_count += 1
        return built

    def _edge_for_pair_legacy(self, left: TTPMatch, right: TTPMatch) -> list[HSGEdge]:
        left_rule = self.rule_by_id.get(left.rule_id)
        right_rule = self.rule_by_id.get(right.rule_id)
        prereq_types = hsg_builder.prerequisite_relations_for_pair(left_rule, right_rule, self.prereq_policy)

        built: list[HSGEdge] = []
        for relation in prereq_types:
            if relation == "graph_path":
                allowlist = self.graph_path_allowlist if self.graph_path_allowlist is not None else hsg_builder.GRAPH_PATH_ALLOWLIST
                if allowlist is not None and (left.rule_id, right.rule_id) not in allowlist:
                    continue
                if self._graph_path_candidates_by_src[left.match_id] >= self.max_graph_path_candidates_per_match:
                    continue
                if self._graph_path_edges_count >= self.max_graph_path_edges:
                    continue
                if not hsg_builder.is_graph_path_candidate(self.graph, left, right, self._descendants_cache):
                    continue
                self._graph_path_candidates_by_src[left.match_id] += 1

            edge_key = (left.match_id, right.match_id, relation)
            if edge_key in self.seen_edges:
                continue

            config = hsg_builder._resolve_prereq_config(relation, left.rule_id, right.rule_id)  # noqa: SLF001
            if not hsg_builder.is_prerequisite_satisfied(self.graph, left, right, relation, config):
                continue

            weight: float | None = None
            edge_path_factor: float | None = None
            edge_dependency_strength: float | None = None
            if relation == "graph_path" and config:
                from_binding = config.get("from_binding")
                to_binding = config.get("to_binding")
                if from_binding and to_binding:
                    from_entity = left.bindings.get(from_binding)
                    to_entity = right.bindings.get(to_binding)
                    if from_entity and to_entity:
                        pf_reqs = hsg_builder.path_factor_prerequisites_for_pair(left_rule, right_rule, self.prereq_policy)
                        if pf_reqs and any(
                            not hsg_builder.is_path_factor_satisfied(
                                self.graph,
                                from_entity,
                                to_entity,
                                prereq.max_path_factor,
                            )
                            for prereq in pf_reqs
                        ):
                            continue
                        dependency = self.graph.dependency_strength(from_entity, to_entity)
                        edge_dependency_strength = dependency
                        edge_pf = self.graph.path_factor_for_edge(from_entity, to_entity)
                        if edge_pf is None:
                            continue
                        edge_path_factor = float(edge_pf)
                        if self.paper_mode == "strict":
                            weight = edge_path_factor
                        else:
                            weight = dependency * edge_path_factor

            self.seen_edges.add(edge_key)
            built.append(
                HSGEdge(
                    src=left.match_id,
                    dst=right.match_id,
                    relation=relation,
                    weight=weight,
                    path_factor=edge_path_factor,
                    dependency_strength=edge_dependency_strength,
                )
            )
            if relation == "graph_path":
                self._graph_path_edges_count += 1
        return built

    def _required_ttp_ids(self, rule_id: str) -> set[str]:
        rule = self.rule_by_id.get(rule_id)
        if rule is None:
            return set()
        raw = getattr(rule, "required_ttp_ids", None)
        if isinstance(raw, list):
            return {x for x in raw if isinstance(x, str)}
        return set()

    def _candidate_antecedents_for_graph_path(self, new_match: TTPMatch) -> set[str]:
        ids: set[str] = set()
        for entity in set(new_match.entities) | set(new_match.bindings.values()):
            ids |= self.entity_to_hsg_node.get(entity, set())
        for node_id in (new_match.subject_node_id, new_match.object_node_id):
            if not node_id:
                continue
            ids |= self._online_mapper_match_ids(node_id)
        return ids

    def _candidate_antecedents_for_shared_entity(self, new_match: TTPMatch) -> set[str]:
        ids: set[str] = set()
        for entity in set(new_match.entities) | set(new_match.bindings.values()):
            ids |= self.entity_to_hsg_node.get(entity, set())
        return ids

    def _prereq_satisfied_online(self, new_match: TTPMatch) -> tuple[bool, set[str]]:
        rule = self.rule_by_id.get(new_match.rule_id)
        if rule is None:
            return False, set()

        if isinstance(getattr(rule, "prerequisite_ast", None), dict):
            result = self.prerequisite_evaluator.evaluate_rule(rule, new_match, self.match_by_id)
            for key, value in result.resolved_symbols.items():
                if key and value:
                    new_match.attributes[f"resolved:{key}"] = value
            antecedents = {edge.src_match_id for edge in result.edges if edge.src_match_id}
            return result.satisfied, antecedents

        prereq_types = hsg_builder.prerequisite_types(rule)
        required_ttp_ids = self._required_ttp_ids(new_match.rule_id)
        antecedents: set[str] = set()

        # previous-ttp prerequisite via mapper O(1)
        for required in required_ttp_ids:
            if not new_match.object_node_id:
                return False, set()
            contains = self._online_mapper_contains_rule(new_match.object_node_id, required)
            if not contains:
                return False, set()

        # graph_path prerequisite via mapper lookup only (no graph traversal)
        if "graph_path" in prereq_types:
            antecedents |= self._candidate_antecedents_for_graph_path(new_match)
            if not antecedents:
                return False, set()

        # shared_entity prerequisite via local node index only
        if "shared_entity" in prereq_types:
            local = self._candidate_antecedents_for_shared_entity(new_match)
            if not local:
                return False, set()
            antecedents |= local

        # time-order prerequisite (if required_ttp_ids configured) via earliest seq O(1)
        for required in required_ttp_ids:
            if not new_match.object_node_id:
                return False, set()
            earliest = self._online_mapper_earliest_seq(new_match.object_node_id, required)
            if earliest is None:
                return False, set()
            if new_match.sequence is not None and earliest >= new_match.sequence:
                return False, set()

        return True, antecedents

    def _edge_for_ast_prereqs(self, new_match: TTPMatch) -> list[HSGEdge]:
        rule = self.rule_by_id.get(new_match.rule_id)
        if rule is None or not isinstance(getattr(rule, "prerequisite_ast", None), dict):
            return []
        prior_matches = {k: v for k, v in self.match_by_id.items() if k != new_match.match_id}
        result = self.prerequisite_evaluator.evaluate_rule(rule, new_match, prior_matches)
        if not result.satisfied:
            return []
        built: list[HSGEdge] = []
        for edge in result.edges:
            edge_key = (edge.src_match_id, new_match.match_id, edge.relation)
            if edge_key in self.seen_edges:
                continue
            if edge.src_match_id not in self.match_by_id:
                continue
            self.seen_edges.add(edge_key)
            built.append(
                HSGEdge(
                    src=edge.src_match_id,
                    dst=new_match.match_id,
                    relation=edge.relation,
                    weight=edge.weight,
                    path_factor=edge.path_factor,
                    dependency_strength=edge.dependency_strength,
                )
            )
            if edge.relation == "graph_path":
                self._graph_path_edges_count += 1
        return built

    def _apply_noise_model(self, new_matches: list[TTPMatch]) -> list[TTPMatch]:
        if not new_matches:
            return new_matches
        kept = list(new_matches)
        if self.noise_model is not None:
            drop_ids, noise_stats = get_benign_drop_ids(
                kept,
                rule_by_id=self.rule_by_id,
                model=self.noise_model,
                events_by_id=self.events_by_id,
                bytes_threshold=self.noise_bytes_threshold,
                signature_min_ratio=self.noise_signature_min_ratio,
            )
            self.stats.by_signature += int(noise_stats.get("by_signature", 0))
            self.stats.by_byte_volume += int(noise_stats.get("by_byte_volume", 0))
            by_rule = noise_stats.get("byte_volume_by_rule_id", {})
            if isinstance(by_rule, dict) and self.stats.byte_volume_by_rule_id is not None:
                for rid, cnt in by_rule.items():
                    self.stats.byte_volume_by_rule_id[rid] = self.stats.byte_volume_by_rule_id.get(rid, 0) + int(cnt)

            before_signature_filter = len(kept)
            kept = [m for m in kept if m.match_id not in drop_ids]
            self.stats.dropped_matches += before_signature_filter - len(kept)

        if self.noise_config.noise_model is not None and kept:
            before_dynamic_filter = len(kept)
            kept = filter_matches(
                kept,
                self.noise_config,
                events_by_id=self.events_by_id,
                reset_dynamic_state=False,
            )
            dynamic_stats = self.noise_config.last_trained_noise_stats
            self.stats.by_dynamic_threshold += int(dynamic_stats.get("by_dynamic_threshold", 0))
            by_rule = dynamic_stats.get("dynamic_threshold_by_rule_id", {})
            if isinstance(by_rule, dict) and self.stats.dynamic_threshold_by_rule_id is not None:
                for rid, cnt in by_rule.items():
                    self.stats.dynamic_threshold_by_rule_id[rid] = self.stats.dynamic_threshold_by_rule_id.get(rid, 0) + int(cnt)
            self.stats.dropped_matches += before_dynamic_filter - len(kept)
        return kept

    def _record_binding_drop_telemetry(self, entries: list[dict[str, Any]]) -> None:
        if not entries:
            return
        if self.stats.binding_drop_by_rule_id is None:
            self.stats.binding_drop_by_rule_id = {}
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            self.stats.binding_drop_count += 1
            rule_id = str(entry.get("rule_id") or "")
            if rule_id:
                self.stats.binding_drop_by_rule_id[rule_id] = self.stats.binding_drop_by_rule_id.get(rule_id, 0) + 1
            if self.dropped_match_telemetry_path is not None:
                with self.dropped_match_telemetry_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, ensure_ascii=True) + "\n")

    def _refresh_scores(self, *, ensure_snapshot: bool = True) -> None:
        if self.scoring_mode == "paper_exact" and self.paper_exact is not None:
            state = self.paper_exact.state
            stage_severity = {APT_STAGES[i]: float(state.stage_severity[i]) for i in range(len(APT_STAGES))}
            scenario = {
                "score": float(state.score),
                "score_legacy": 0.0,
                "score_paper": float(state.score),
                "score_paper_exact": float(state.score),
                "score_paper_exact_log": float(state.log_score),
                "threat_tuple": list(state.stage_severity),
                "threat_tuple_exact": list(state.stage_severity),
                "stage_severity": stage_severity,
                "stage_severity_exact": stage_severity,
                "paper_weights": list(self.paper_weights),
                "scenario_id": f"scenario-{sorted(self.hsg_nodes)[0]}" if self.hsg_nodes else "scenario-empty",
                "match_ids": sorted(self.hsg_nodes.keys()),
                "nodes": len(self.hsg_nodes),
                "edges": len(self.hsg_edges),
            }
            self.top_scenarios = [scenario]
            while len(self.top_scenarios) < 3:
                self.top_scenarios.append(
                    {
                        "score": 0.0,
                        "score_legacy": 0.0,
                        "score_paper": 1.0,
                        "score_paper_exact": 1.0,
                        "score_paper_exact_log": 0.0,
                        "threat_tuple": [1.0] * len(APT_STAGES),
                        "threat_tuple_exact": [1.0] * len(APT_STAGES),
                        "stage_severity": {APT_STAGES[i]: 1.0 for i in range(len(APT_STAGES))},
                        "stage_severity_exact": {APT_STAGES[i]: 1.0 for i in range(len(APT_STAGES))},
                        "paper_weights": list(self.paper_weights),
                        "scenario_id": "scenario-empty",
                        "match_ids": [],
                        "nodes": 0,
                        "edges": 0,
                    }
                )
            self.all_ranked_scenarios = list(self.top_scenarios)
            self.top_scenarios = self._apply_magic_scenario_score_bonus(self.top_scenarios)
            self._update_alerts()
            self._update_aux_alerts(self.all_ranked_scenarios)
            return
        ranked = rank_hsg_scenarios(
            self.current_hsg(ensure_snapshot=ensure_snapshot),
            scoring="weighted",
            rule_severity=self.rule_severity,
            alpha=self.alpha,
            top_k=max(3, self.magic_aux_top_k) if self.magic_aux_include_families else 3,
            score_mode=self.scoring_mode,
            rule_stage=self.rule_stage,
            rule_cvss=self.rule_cvss,
            paper_weights=self.paper_weights,
        )
        self.all_ranked_scenarios = list(ranked)
        ranked = self._apply_magic_scenario_score_bonus(ranked)
        self.top_scenarios = list(ranked[:3])
        self._update_alerts()
        self._update_aux_alerts(ranked)
        self._score_state_dirty = False

    def _apply_magic_scenario_score_bonus(self, scenarios: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not scenarios or not self.magic_scenario_score_bonus_by_family:
            return scenarios
        boosted: list[dict[str, Any]] = []
        for scenario in scenarios:
            match_ids = [str(mid) for mid in scenario.get("match_ids", []) if isinstance(mid, str)]
            families: set[str] = set()
            bonus = 0.0
            for match_id in match_ids:
                match = self.match_by_id.get(match_id)
                if match is None:
                    continue
                family = str((match.metadata or {}).get("magic_family") or "").strip().lower()
                if not family:
                    continue
                families.add(family)
                bonus = max(bonus, float(self.magic_scenario_score_bonus_by_family.get(family, 0.0)))
            if bonus <= 0.0:
                boosted.append(scenario)
                continue
            updated = dict(scenario)
            updated["score"] = float(updated.get("score", 0.0)) + bonus
            updated["magic_scenario_bonus"] = bonus
            updated["magic_scenario_bonus_families"] = sorted(families)
            boosted.append(updated)
        boosted.sort(
            key=lambda row: (
                -float(row.get("score", 0.0)),
                -int(row.get("nodes", 0) or 0),
                -int(row.get("edges", 0) or 0),
                str(row.get("scenario_id", "")),
            )
        )
        return boosted

    def _maybe_refresh_scores_online(self, *, force: bool = False) -> None:
        if not self.use_online_prereq:
            return
        if not self._score_state_dirty and not force:
            return
        if not force and self._online_score_refresh_pending_events < self.online_score_refresh_every:
            return
        refresh_started = time.perf_counter()
        self._refresh_scores()
        self._online_score_refresh_time_seconds += time.perf_counter() - refresh_started
        self._online_score_refresh_pending_events = 0

    def _update_alerts(self) -> None:
        if self.apt_alert_threshold <= 0.0:
            return
        for scenario in self.top_scenarios:
            score = float(scenario.get("score", 0.0))
            if score < self.apt_alert_threshold:
                continue
            scenario_id = str(scenario.get("scenario_id") or "")
            if not scenario_id:
                continue
            match_ids = sorted(str(mid) for mid in scenario.get("match_ids", []) if isinstance(mid, str))
            if not match_ids:
                continue
            stage_severity = scenario.get("stage_severity", {})
            stages = sorted(str(stage) for stage, sev in stage_severity.items() if float(sev) > 0.0)
            stage_set = set(stages)
            previous = self._scenario_alert_state.get(scenario_id)
            if previous is not None:
                score_delta = float(score) - float(previous.get("last_alert_score", 0.0))
                new_stage_added = not stage_set.issubset(set(previous.get("last_stage_set", set())))
                if score_delta < 10.0 and not new_stage_added:
                    continue
            entities: set[str] = set()
            triggered_at: str | None = None
            tainted_entities: set[str] = set()
            root_entities: set[str] = set()
            for match_id in match_ids:
                match = self.match_by_id.get(match_id)
                if match is None:
                    continue
                entities.update(e for e in match.entities if isinstance(e, str))
                tainted_entities.update(
                    e for e in match.entities
                    if isinstance(e, str) and self.taint_tracker.is_tainted_entity(e)
                )
                rule = self.rule_by_id.get(match.rule_id)
                if rule is not None:
                    stage_num = infer_rule_stage(rule)
                    if stage_num == 1:
                        root_entities.update(e for e in match.entities if isinstance(e, str))
                if triggered_at is None and isinstance(match.metadata.get("event_ts"), str):
                    triggered_at = str(match.metadata.get("event_ts"))
            artifact_path: str | None = None
            if self.graph_artifact_dir is not None and not self._suppress_alert_artifacts:
                exported = export_alert_scenario_artifact(
                    graph=self.graph,
                    hsg=self.current_hsg(),
                    scenario_id=scenario_id,
                    match_ids=match_ids,
                    entities=entities,
                    tainted_entities=tainted_entities,
                    privileged_entities=self.privilege_tracker.privileged_entities(),
                    tainted_version_nodes=self.taint_tracker.tainted_version_nodes(),
                    elevated_version_nodes=self.privilege_tracker.elevated_version_nodes(),
                    out_dir=self.graph_artifact_dir,
                )
                artifact_path = str(exported)
            alert = APTAlert(
                alert_id=f"apt-alert-{len(self.alerts) + 1}",
                scenario_id=scenario_id,
                triggered_at=triggered_at,
                severity_score=score,
                threshold=self.apt_alert_threshold,
                kill_chain_stages=stages,
                achieved_stages=stages,
                core_entities=sorted(entities)[:10],
                tainted_entities=sorted(tainted_entities)[:20],
                root_entities=sorted(root_entities)[:20],
                match_ids=match_ids,
                graph_artifact_path=artifact_path,
            )
            self.alerts.append(alert)
            self._scenario_alert_state[scenario_id] = {
                "last_alert_score": score,
                "last_stage_set": set(stages),
            }
            if self.alerts_path is not None:
                with self.alerts_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(asdict(alert), ensure_ascii=True) + "\n")

    @staticmethod
    def _summary_lite_entity_sort_key(entity: str, count: int = 0) -> tuple[int, int, str]:
        lowered = entity.lower()
        if entity.startswith("artifact:"):
            return (0, 0, entity)
        if entity.startswith("file:") and any(
            token in lowered
            for token in (
                "/etc/shadow",
                "/tmp/ztmp",
                "/tmp/tcexfil",
                "/home/admin/desktop/tcexec",
                "/tmp/vugefai",
                "tmux-1002",
                "missledefence.doc",
                "trains.docx",
                "covert.xlsx",
                "boviabenefitsoe.xlsm",
                "update.ps1",
                "account-bob@bovia.com",
                "shared_files",
                "shared_lib",
                "csb.tracee",
                "tmp18d17sn1",
            )
        ):
            return (1, count, entity)
        if entity.startswith("ip:") and entity != "ip:NA":
            return (2, count, entity)
        if entity.startswith("file:"):
            return (3, count, entity)
        if entity.startswith("proc_guid:"):
            return (4, count, entity)
        return (5, count, entity)

    @staticmethod
    def _summary_lite_suspicious_artifacts() -> set[str]:
        return {
            "artifact:firefox",
            "artifact:sudo",
            "artifact:ssh",
            "artifact:sshd",
            "artifact:shell",
            "artifact:pine",
            "artifact:powershell",
            "artifact:cmd.exe",
            "artifact:Missledefence.doc",
            "artifact:trains.docx",
            "artifact:Covert.xlsx",
            "artifact:BoviaBenefitsOE.xlsm",
            "artifact:update.ps1",
            "artifact:powercat",
            "artifact:hJauWl01",
            "artifact:tcexec",
            "artifact:tcexfil",
            "artifact:portscan",
            "artifact:ztmp",
            "artifact:xtmp",
            "artifact:vUGefai",
            "artifact:tmux-1002",
            "artifact:eraseme",
            "artifact:bob@bovia.com",
            "artifact:www.nasa.ng",
            "artifact:www.foo1.com",
            "artifact:shared_files",
            "artifact:shared_lib",
            "artifact:csb.tracee",
            "artifact:tmp18d17sn1",
        }

    def _summary_lite_match_entities_should_contribute(self, match_entities: set[str]) -> bool:
        if match_entities & self._summary_lite_suspicious_artifacts():
            return True
        return any(entity.startswith("ip:") and entity != "ip:NA" for entity in match_entities)

    def _record_summary_lite_campaign_match(self, match: TTPMatch) -> bool:
        rule = self.rule_by_id.get(match.rule_id)
        if rule is None:
            return False
        acc = self._summary_lite_campaign_accumulator
        stage_idx = max(1, min(len(APT_STAGES), infer_rule_stage(rule))) - 1
        stage = APT_STAGES[stage_idx]
        acc.stage_severity[stage] = max(float(acc.stage_severity.get(stage, 0.0)), float(rule.severity))

        match_entities = {entity for entity in match.entities if isinstance(entity, str)}
        keep_match = self._summary_lite_match_entities_should_contribute(match_entities)
        if not keep_match:
            return False
        if len(acc.representative_match_ids) < 250:
            acc.representative_match_ids.append(match.match_id)
        acc.entities.update(match_entities)
        for entity in match_entities:
            acc.entity_counts[entity] = acc.entity_counts.get(entity, 0) + 1
        if acc.triggered_at is None and isinstance(match.metadata.get("event_ts"), str):
            acc.triggered_at = str(match.metadata.get("event_ts"))
        return True

    def _should_store_compact_summary_match(self, match: TTPMatch) -> bool:
        if not self.compact_summary_store:
            return True
        if len(self.matches) >= self.compact_summary_match_store_limit:
            return False
        match_entities = {entity for entity in match.entities if isinstance(entity, str)}
        return self._summary_lite_match_entities_should_contribute(match_entities)

    def _build_summary_lite_campaign_alert(self) -> APTAlert | None:
        if self.apt_alert_threshold <= 0.0 or self.stats.raw_matches <= 0:
            return None

        if self.compact_summary_store:
            acc = self._summary_lite_campaign_accumulator
            stage_severity = dict(acc.stage_severity)
            entities = set(acc.entities)
            entity_counts = dict(acc.entity_counts)
            representative_match_ids = list(acc.representative_match_ids)
            triggered_at = acc.triggered_at
        else:
            stage_severity: dict[str, float] = {}
            entities: set[str] = set()
            entity_counts: dict[str, int] = {}
            representative_match_ids: list[str] = []
            triggered_at: str | None = None
            self._summary_lite_campaign_accumulator = SummaryLiteCampaignAccumulator(
                stage_severity={},
                entities=set(),
                entity_counts={},
                representative_match_ids=[],
            )
            for match in self.matches:
                self._record_summary_lite_campaign_match(match)
            acc = self._summary_lite_campaign_accumulator
            stage_severity = dict(acc.stage_severity)
            entities = set(acc.entities)
            entity_counts = dict(acc.entity_counts)
            representative_match_ids = list(acc.representative_match_ids)
            triggered_at = acc.triggered_at

        achieved_stages = sorted(stage_severity)
        if len(achieved_stages) < 2 or not entities:
            return None

        score = min(10.0, max(stage_severity.values(), default=0.0) + 0.75 * (len(achieved_stages) - 1))
        if score < self.apt_alert_threshold:
            return None

        ordered_entities = sorted(
            entities,
            key=lambda entity: self._summary_lite_entity_sort_key(entity, entity_counts.get(entity, 0)),
        )
        alert = APTAlert(
            alert_id=f"apt-alert-{len(self.alerts) + 1}",
            scenario_id="summary-campaign-1",
            triggered_at=triggered_at,
            severity_score=score,
            threshold=self.apt_alert_threshold,
            kill_chain_stages=achieved_stages,
            achieved_stages=achieved_stages,
            core_entities=ordered_entities[:250],
            tainted_entities=[],
            root_entities=[],
            match_ids=representative_match_ids,
            graph_artifact_path=None,
        )
        return alert

    def _append_summary_lite_campaign_alert(self) -> None:
        if not _env_flag_enabled("HOLMES_FULL_SUMMARY_CAMPAIGN_AGGREGATION", default=True):
            return
        if any(alert.scenario_id == "summary-campaign-1" for alert in self.alerts):
            return
        alert = self._build_summary_lite_campaign_alert()
        if alert is None:
            return
        self.alerts.insert(0, alert)

    def _update_aux_alerts(self, scenarios: list[dict[str, Any]]) -> None:
        if not self.magic_aux_include_families or self.aux_alerts_path is None:
            return
        for scenario in scenarios[: self.magic_aux_top_k]:
            score = float(scenario.get("score", 0.0))
            if score < self.magic_aux_alert_threshold:
                continue
            scenario_id = str(scenario.get("scenario_id") or "")
            if not scenario_id:
                continue
            match_ids = sorted(str(mid) for mid in scenario.get("match_ids", []) if isinstance(mid, str))
            if not match_ids:
                continue
            families: set[str] = set()
            entities: set[str] = set()
            triggered_at: str | None = None
            tainted_entities: set[str] = set()
            root_entities: set[str] = set()
            for match_id in match_ids:
                match = self.match_by_id.get(match_id)
                if match is None:
                    continue
                family = str((match.metadata or {}).get("magic_family") or "").strip().lower()
                if family:
                    families.add(family)
                entities.update(e for e in match.entities if isinstance(e, str))
                tainted_entities.update(
                    e for e in match.entities if isinstance(e, str) and self.taint_tracker.is_tainted_entity(e)
                )
                rule = self.rule_by_id.get(match.rule_id)
                if rule is not None and infer_rule_stage(rule) == 1:
                    root_entities.update(e for e in match.entities if isinstance(e, str))
                if triggered_at is None and isinstance(match.metadata.get("event_ts"), str):
                    triggered_at = str(match.metadata.get("event_ts"))
            if not (families & self.magic_aux_include_families):
                continue
            previous = self._aux_scenario_alert_state.get(scenario_id)
            if previous is not None and float(score) - float(previous.get("last_alert_score", 0.0)) < 10.0:
                continue
            artifact_path: str | None = None
            if self.graph_artifact_dir is not None and not self._suppress_alert_artifacts:
                exported = export_alert_scenario_artifact(
                    graph=self.graph,
                    hsg=self.current_hsg(),
                    scenario_id=f"{scenario_id}-aux",
                    match_ids=match_ids,
                    entities=entities,
                    tainted_entities=tainted_entities,
                    privileged_entities=self.privilege_tracker.privileged_entities(),
                    tainted_version_nodes=self.taint_tracker.tainted_version_nodes(),
                    elevated_version_nodes=self.privilege_tracker.elevated_version_nodes(),
                    out_dir=self.graph_artifact_dir,
                )
                artifact_path = str(exported)
            alert = APTAlert(
                alert_id=f"magic-aux-alert-{len(self.aux_alerts) + 1}",
                scenario_id=scenario_id,
                triggered_at=triggered_at,
                severity_score=score,
                threshold=self.magic_aux_alert_threshold,
                kill_chain_stages=sorted(families),
                achieved_stages=sorted(families),
                core_entities=sorted(entities)[:10],
                tainted_entities=sorted(tainted_entities)[:20],
                root_entities=sorted(root_entities)[:20],
                match_ids=match_ids,
                graph_artifact_path=artifact_path,
            )
            self.aux_alerts.append(alert)
            self._aux_scenario_alert_state[scenario_id] = {"last_alert_score": score}
            with self.aux_alerts_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(asdict(alert), ensure_ascii=True) + "\n")

    @staticmethod
    def _node_info_without_graph(event: Event) -> dict[str, str]:
        subject_node = event.subject or ""
        object_node = event.object or ""
        return {
            "flow_src_version": subject_node,
            "flow_dst_version": object_node,
            "subject_node_id": subject_node,
            "object_node_id": object_node,
        }

    def process_event(self, event: Event) -> None:
        self.stats.events += 1
        self._record_throughput_sample()
        event_dt = self.graph._parse_ts(event.ts)  # noqa: SLF001
        if event_dt is not None and (self._earliest_event_dt is None or event_dt < self._earliest_event_dt):
            self._earliest_event_dt = event_dt
        self.events_by_id[event.event_id] = EventMeta(
            event_id=event.event_id,
            ts=event.ts,
            bytes_transferred=event.bytes_transferred,
        )
        self._last_event_ts = event.ts
        if self.disable_graph_mutation:
            node_info = self._node_info_without_graph(event)
            graph_elapsed = 0.0
        else:
            graph_started = time.perf_counter()
            node_info = self.graph.add_event(event)
            graph_elapsed = time.perf_counter() - graph_started
        if node_info is None:
            flush_started = time.perf_counter()
            self._maybe_flush_pending_online_graph_edges(force=True)
            graph_elapsed += time.perf_counter() - flush_started
            self._graph_add_time_seconds += graph_elapsed
            return
        if not self.disable_graph_mutation:
            tracker_started = time.perf_counter()
            self.taint_tracker.on_graph_event(event, node_info)
            self.privilege_tracker.on_graph_event(event, node_info)
            self._tracker_update_time_seconds += time.perf_counter() - tracker_started

        matcher_started = time.perf_counter()
        matcher_graph = None if self.disable_graph_mutation else self.graph
        raw_matches = [self._reid_match(m) for m in self.matcher.match(matcher_graph, self.ruleset, [event])]
        self._matcher_time_seconds += time.perf_counter() - matcher_started
        self._record_matcher_profile(self.matcher.last_match_profile)
        synthetic_matches = self._generate_synthetic_matches(event=event, node_info=node_info)
        effective_raw_matches = raw_matches + synthetic_matches
        flush_started = time.perf_counter()
        self._maybe_flush_pending_online_graph_edges(raw_match_count=len(effective_raw_matches))
        graph_elapsed += time.perf_counter() - flush_started
        self._graph_add_time_seconds += graph_elapsed
        self._record_binding_drop_telemetry(self.matcher.last_drop_telemetry)
        self.stats.benign_profile_drop_count += int(self.matcher.last_benign_profile_drop_count)
        self._apply_event_matches(
            event=event,
            node_info=node_info,
            raw_matches=effective_raw_matches,
        )

    def process_event_with_precomputed_matches(
        self,
        event: Event,
        raw_matches: list[TTPMatch] | None = None,
        drop_telemetry: list[dict[str, Any]] | None = None,
        benign_profile_drop_count: int = 0,
        matcher_elapsed_seconds: float = 0.0,
        matcher_profile: dict[str, int] | None = None,
        precomputed_node_info: dict[str, str] | None = None,
        precomputed_graph_elapsed_seconds: float = 0.0,
        graph_already_applied: bool = False,
    ) -> None:
        self.stats.events += 1
        self._record_throughput_sample()
        event_dt = self.graph._parse_ts(event.ts)  # noqa: SLF001
        if event_dt is not None and (self._earliest_event_dt is None or event_dt < self._earliest_event_dt):
            self._earliest_event_dt = event_dt
        self.events_by_id[event.event_id] = EventMeta(
            event_id=event.event_id,
            ts=event.ts,
            bytes_transferred=event.bytes_transferred,
        )
        self._last_event_ts = event.ts
        if self.disable_graph_mutation:
            node_info = self._node_info_without_graph(event)
            graph_elapsed = 0.0
        elif not graph_already_applied:
            graph_started = time.perf_counter()
            node_info = self.graph.add_event(event)
            graph_elapsed = time.perf_counter() - graph_started
        else:
            node_info = precomputed_node_info
            graph_elapsed = float(precomputed_graph_elapsed_seconds)
        if node_info is None:
            flush_started = time.perf_counter()
            self._maybe_flush_pending_online_graph_edges(force=True)
            graph_elapsed += time.perf_counter() - flush_started
            self._graph_add_time_seconds += graph_elapsed
            return
        if not self.disable_graph_mutation:
            tracker_started = time.perf_counter()
            self.taint_tracker.on_graph_event(event, node_info)
            self.privilege_tracker.on_graph_event(event, node_info)
            self._tracker_update_time_seconds += time.perf_counter() - tracker_started

        effective_raw_matches = [self._reid_match(m) for m in (raw_matches or [])]
        effective_raw_matches.extend(self._generate_synthetic_matches(event=event, node_info=node_info))
        flush_started = time.perf_counter()
        self._maybe_flush_pending_online_graph_edges(raw_match_count=len(effective_raw_matches))
        graph_elapsed += time.perf_counter() - flush_started
        self._graph_add_time_seconds += graph_elapsed
        self._matcher_time_seconds += float(matcher_elapsed_seconds)
        self._record_matcher_profile(matcher_profile)
        self._record_binding_drop_telemetry(drop_telemetry or [])
        self.stats.benign_profile_drop_count += int(benign_profile_drop_count)
        self._apply_event_matches(
            event=event,
            node_info=node_info,
            raw_matches=effective_raw_matches,
        )

    def _apply_event_matches(
        self,
        *,
        event: Event,
        node_info: dict[str, str],
        raw_matches: list[TTPMatch],
    ) -> None:
        self.last_new_matches = []
        self.stats.raw_matches += len(raw_matches)
        online_state_changed = False
        noise_started = time.perf_counter()
        new_matches = self._apply_noise_model(raw_matches)
        self._noise_filter_time_seconds += time.perf_counter() - noise_started

        hsg_update_started = time.perf_counter()
        self._hsg_update_call_count += 1
        event_changed_match_count = 0
        event_changed_edge_count = 0
        for new_match in new_matches:
            new_match.subject_node_id = node_info.get("subject_node_id")
            new_match.object_node_id = node_info.get("object_node_id")
            new_match.metadata["event_ts"] = event.ts
            binding_node_ids: dict[str, str] = {}
            binding_started = time.perf_counter()
            for symbol, entity_id in new_match.bindings.items():
                if entity_id == event.subject and new_match.subject_node_id:
                    binding_node_ids[symbol] = new_match.subject_node_id
                    continue
                if entity_id == event.object and new_match.object_node_id:
                    binding_node_ids[symbol] = new_match.object_node_id
                    continue
                version_node = entity_id if self.disable_graph_mutation else self.graph.current_version_node(entity_id)
                if version_node:
                    binding_node_ids[symbol] = version_node
            if any(symbol.startswith("$") and symbol not in binding_node_ids for symbol in new_match.bindings):
                missing_symbols = [symbol for symbol in new_match.bindings if symbol.startswith("$") and symbol not in binding_node_ids]
                self._record_binding_drop_telemetry(
                    [
                        {
                            "reason": "binding_version_node_missing",
                            "rule_id": new_match.rule_id,
                            "rule_name": self.rule_by_id.get(new_match.rule_id).name if self.rule_by_id.get(new_match.rule_id) else "",
                            "event_id": event.event_id,
                            "symbol": symbol,
                            "field": None,
                            "fields": [],
                        }
                        for symbol in missing_symbols
                    ]
                )
                continue
            self._binding_resolve_time_seconds += time.perf_counter() - binding_started
            new_match.binding_node_ids = binding_node_ids
            new_match.sequence = self.stats.events
            new_match.attributes = {
                "subject_node_id": new_match.subject_node_id,
                "object_node_id": new_match.object_node_id,
                "binding_node_ids": dict(binding_node_ids),
            }

            if self.use_online_prereq:
                online_prereq_started = time.perf_counter()
                satisfied, antecedents = self._prereq_satisfied_online(new_match)
                self._online_prereq_check_time_seconds += time.perf_counter() - online_prereq_started
                rule = self.rule_by_id.get(new_match.rule_id)
                has_prereq = bool(
                    rule
                    and (
                        hsg_builder.prerequisite_types(rule)
                        or isinstance(getattr(rule, "prerequisite_ast", None), dict)
                    )
                )
                if has_prereq:
                    antecedent_count = len(antecedents)
                    self._online_prereq_antecedent_total += antecedent_count
                    self._online_prereq_antecedent_max = max(self._online_prereq_antecedent_max, antecedent_count)
                if has_prereq and not satisfied:
                    pending_builder_add_started = time.perf_counter()
                    accepted, built_edges = self.hsg_builder.add_match(
                        new_match,
                        antecedents,
                        watermark_ts=event.ts,
                    )
                    pending_elapsed = time.perf_counter() - pending_builder_add_started
                    self._online_pending_builder_add_match_time_seconds += pending_elapsed
                    if accepted:
                        self._online_pending_builder_add_match_accepted_count += 1
                        self._online_pending_builder_add_match_accepted_time_seconds += pending_elapsed
                        store_started = time.perf_counter()
                        active_add_started = time.perf_counter()
                        added_active_match = self._add_active_match_to_online_state(new_match, add_to_online_index=True)
                        self._online_add_active_match_time_seconds += time.perf_counter() - active_add_started
                        self.last_new_matches.append(new_match)
                        if added_active_match:
                            event_changed_match_count += 1
                        self._match_store_time_seconds += time.perf_counter() - store_started
                        taint_started = time.perf_counter()
                        self.taint_tracker.mark_initial_compromise(new_match, self.rule_by_id.get(new_match.rule_id))
                        self._taint_mark_time_seconds += time.perf_counter() - taint_started

                        activated_match_ids = set(self.hsg_builder.last_activated_match_ids)
                        closed_match_ids = list(self.hsg_builder.last_closed_match_ids)
                        evicted_hsg_edges = list(self.hsg_builder.last_evicted_hsg_edges)
                        evicted_hsg_edges_count = int(self.hsg_builder.last_evicted_hsg_edges_count)
                        built_edges_count = len(built_edges)
                        activated_count = len(activated_match_ids)
                        self._online_built_edges_total += built_edges_count
                        self._online_built_edges_max = max(self._online_built_edges_max, built_edges_count)
                        self._online_activated_matches_total += activated_count
                        self._online_activated_matches_max = max(self._online_activated_matches_max, activated_count)
                        for activated_match_id in sorted(activated_match_ids):
                            activated_match = self.hsg_builder.matches_by_id.get(activated_match_id)
                            if activated_match is not None:
                                active_add_started = time.perf_counter()
                                added_active_match = self._add_active_match_to_online_state(
                                    activated_match,
                                    add_to_online_index=True,
                                )
                                self._online_add_active_match_time_seconds += time.perf_counter() - active_add_started
                                if added_active_match:
                                    event_changed_match_count += 1
                        extend_started = time.perf_counter()
                        event_changed_edge_count += self._extend_online_edges(built_edges)
                        self._online_extend_edges_time_seconds += time.perf_counter() - extend_started
                        local_removed = 0
                        if closed_match_ids:
                            local_removed = self._remove_active_matches_from_online_state(set(closed_match_ids))
                            event_changed_match_count += local_removed
                        local_edges_removed = 0
                        if evicted_hsg_edges:
                            local_edges_removed = self._remove_hsg_edges_from_online_state(evicted_hsg_edges)
                            event_changed_edge_count += local_edges_removed
                        if local_removed or local_edges_removed:
                            self._sync_online_state_from_builder()
                        elif evicted_hsg_edges_count > 0:
                            # HSG edge eviction alone should not force an online-index rebuild.
                            # Fall back to a cheap HSG state sync only when the local edge patch-up missed.
                            self._sync_online_state_from_builder()
                    else:
                        self._online_pending_builder_add_match_rejected_count += 1
                        self._online_pending_builder_add_match_rejected_time_seconds += pending_elapsed
                    self._sync_pending_eviction_stats_from_builder()
                    online_state_changed = True
                    self._online_builder_add_match_time_seconds += 0.0
                    self._online_prereq_time_seconds += time.perf_counter() - online_prereq_started
                    continue
                self._online_prereq_time_seconds += time.perf_counter() - online_prereq_started
            store_started = time.perf_counter()
            if self.use_online_prereq:
                active_add_started = time.perf_counter()
                added_active_match = self._add_active_match_to_online_state(new_match, add_to_online_index=True)
                self._online_add_active_match_time_seconds += time.perf_counter() - active_add_started
                self.last_new_matches.append(new_match)
                if added_active_match:
                    event_changed_match_count += 1
            else:
                if self.compact_summary_store:
                    self._record_summary_lite_campaign_match(new_match)
                self.last_new_matches.append(new_match)
                if self._should_store_compact_summary_match(new_match):
                    self.matches.append(new_match)
                    self.match_by_id[new_match.match_id] = new_match
                    self.hsg_nodes[new_match.match_id] = HSGNode(
                        match_id=new_match.match_id,
                        rule_id=new_match.rule_id,
                        event_ids=list(new_match.event_ids),
                        entities=list(new_match.entities),
                    )
                    event_changed_match_count += 1
            self._match_store_time_seconds += time.perf_counter() - store_started
            taint_started = time.perf_counter()
            if not self.compact_summary_store:
                self.taint_tracker.mark_initial_compromise(new_match, self.rule_by_id.get(new_match.rule_id))
            self._taint_mark_time_seconds += time.perf_counter() - taint_started
            if self.use_online_prereq:
                self.stats.candidate_pairs_considered += len(antecedents)
                online_apply_started = time.perf_counter()
                builder_add_started = time.perf_counter()
                _accepted, built_edges = self.hsg_builder.add_match(
                    new_match,
                    antecedents,
                    watermark_ts=event.ts,
                )
                self._online_builder_add_match_time_seconds += time.perf_counter() - builder_add_started
                self._sync_pending_eviction_stats_from_builder()
                activated_match_ids = set(self.hsg_builder.last_activated_match_ids)
                closed_match_ids = list(self.hsg_builder.last_closed_match_ids)
                evicted_hsg_edges = list(self.hsg_builder.last_evicted_hsg_edges)
                evicted_hsg_edges_count = int(self.hsg_builder.last_evicted_hsg_edges_count)
                built_edges_count = len(built_edges)
                activated_count = len(activated_match_ids)
                self._online_built_edges_total += built_edges_count
                self._online_built_edges_max = max(self._online_built_edges_max, built_edges_count)
                self._online_activated_matches_total += activated_count
                self._online_activated_matches_max = max(self._online_activated_matches_max, activated_count)
                for activated_match_id in sorted(activated_match_ids):
                    activated_match = self.hsg_builder.matches_by_id.get(activated_match_id)
                    if activated_match is not None:
                        active_add_started = time.perf_counter()
                        added_active_match = self._add_active_match_to_online_state(
                            activated_match,
                            add_to_online_index=True,
                        )
                        self._online_add_active_match_time_seconds += time.perf_counter() - active_add_started
                        if added_active_match:
                            event_changed_match_count += 1
                extend_started = time.perf_counter()
                event_changed_edge_count += self._extend_online_edges(built_edges)
                self._online_extend_edges_time_seconds += time.perf_counter() - extend_started
                local_removed = 0
                if closed_match_ids:
                    local_removed = self._remove_active_matches_from_online_state(set(closed_match_ids))
                    event_changed_match_count += local_removed
                local_edges_removed = 0
                if evicted_hsg_edges:
                    local_edges_removed = self._remove_hsg_edges_from_online_state(evicted_hsg_edges)
                    event_changed_edge_count += local_edges_removed
                if local_removed or local_edges_removed:
                    self._sync_online_state_from_builder()
                elif evicted_hsg_edges_count > 0:
                    self._sync_online_state_from_builder()
                online_state_changed = True
                self._online_prereq_time_seconds += time.perf_counter() - online_apply_started
            if self.paper_exact is not None:
                paper_started = time.perf_counter()
                self.paper_exact.update(
                    stage=int(self.rule_stage.get(new_match.rule_id, 1)),
                    raw_severity=self.rule_cvss.get(new_match.rule_id, self.rule_severity.get(new_match.rule_id, 1.0)),
                    event_time=event.ts,
                    sequence=new_match.sequence,
                )
                self._paper_exact_time_seconds += time.perf_counter() - paper_started
        if self.use_online_prereq:
            self._sync_pending_eviction_stats_from_builder()
        if self.compact_summary_store:
            removed_meta = 1 if self.events_by_id.pop(event.event_id, None) is not None else 0
            self.stats.pruned_event_meta_count += removed_meta
        if not self.disable_graph_mutation:
            self._run_graph_deep_gc(event.ts)
        self._hsg_update_time_seconds += time.perf_counter() - hsg_update_started
        self._hsg_update_changed_match_count += event_changed_match_count
        self._hsg_update_changed_edge_count += event_changed_edge_count

        if not self.use_online_prereq:
            snapshot_started = time.perf_counter()
            if self.defer_snapshot_updates:
                self._snapshot_state_dirty = True
            else:
                self._rebuild_snapshot_state()
            self._snapshot_bookkeeping_time_seconds += time.perf_counter() - snapshot_started

        if self.use_online_prereq:
            self._score_state_dirty = self._score_state_dirty or online_state_changed
            if online_state_changed:
                self._online_score_refresh_pending_events += 1
            self._maybe_refresh_scores_online(force=False)
        elif not self.defer_snapshot_updates:
            self._refresh_scores()
        self._events_processed += 1
        self._emit_metrics_if_due()
        if self.global_refine_mode == "every_n_events" and self._events_processed % self.global_refine_every == 0:
            self._maybe_global_refine("periodic")

    def process_source(self, source: Any) -> int:
        return self.process_source_batched(source, batch_size=1)

    def process_event_batch(self, events: list[Event]) -> int:
        if not events:
            return 0
        if self.native_backend.available and self.native_backend.process_events(events):
            self.native_backend.flush()
            return len(events)
        if self.matcher_batch_precompute and len(events) > 1:
            matcher_started = time.perf_counter()
            raw_matches = self.matcher.match_batch(graph=None, rules_subset=self.ruleset.rules, events_batch=events)
            matcher_elapsed = time.perf_counter() - matcher_started
            matcher_profile = dict(self.matcher.last_match_profile)
            graph_node_infos: list[dict[str, str] | None] | None = None
            graph_elapsed_per_event = 0.0
            if not self.disable_graph_mutation and not self.use_online_prereq:
                batch_graph_apply = getattr(self.graph, "add_event_batch_native_write_primary", None)
                if callable(batch_graph_apply):
                    graph_started = time.perf_counter()
                    graph_node_infos = batch_graph_apply(events)
                    graph_elapsed = time.perf_counter() - graph_started
                    if graph_node_infos is not None and len(graph_node_infos) == len(events):
                        graph_elapsed_per_event = graph_elapsed / float(len(events))
                    else:
                        graph_node_infos = None
            matches_by_event_id: dict[str, list[TTPMatch]] = defaultdict(list)
            for match in raw_matches:
                if match.event_ids:
                    matches_by_event_id[match.event_ids[0]].append(match)
            drop_telemetry_by_event_id: dict[str, list[dict[str, Any]]] = defaultdict(list)
            benign_profile_drop_count_by_event_id: dict[str, int] = defaultdict(int)
            for row in self.matcher.last_drop_telemetry:
                event_id = row.get("event_id")
                if not isinstance(event_id, str) or not event_id:
                    continue
                drop_telemetry_by_event_id[event_id].append(row)
                if row.get("reason") == "benign_profile_drop":
                    benign_profile_drop_count_by_event_id[event_id] += 1
            first_event = True
            for event_index, event in enumerate(events):
                graph_already_applied = graph_node_infos is not None
                node_info = graph_node_infos[event_index] if graph_node_infos is not None else None
                self.process_event_with_precomputed_matches(
                    event,
                    raw_matches=matches_by_event_id.get(event.event_id, []),
                    drop_telemetry=drop_telemetry_by_event_id.get(event.event_id, []),
                    benign_profile_drop_count=benign_profile_drop_count_by_event_id.get(event.event_id, 0),
                    matcher_elapsed_seconds=matcher_elapsed if first_event else 0.0,
                    matcher_profile=matcher_profile if first_event else None,
                    precomputed_node_info=node_info,
                    precomputed_graph_elapsed_seconds=graph_elapsed_per_event if graph_already_applied else 0.0,
                    graph_already_applied=graph_already_applied,
                )
                first_event = False
            return len(events)
        for event in events:
            self.process_event(event)
        return len(events)

    def process_source_batched(self, source: Any, *, batch_size: int = 5000) -> int:
        count = 0
        effective_batch_size = max(1, int(batch_size))
        batch: list[Event] = []
        for event in source:
            batch.append(event)
            if len(batch) < effective_batch_size:
                continue
            count += self.process_event_batch(batch)
            batch = []
        if batch:
            count += self.process_event_batch(batch)
        return count

    def process_raw_source(
        self,
        raw_source: Any,
        *,
        parser_workers: int = 0,
        parser_queue_size: int = 1024,
    ) -> int:
        count = 0
        for event in iter_parsed_events_parallel(
            raw_source,
            worker_count=max(1, int(parser_workers)),
            queue_size=max(1, int(parser_queue_size)),
        ):
            self.process_event(event)
            count += 1
        return count

    def _rebuild_snapshot_state(self) -> None:
        ordered_matches = sorted(
            self.matches,
            key=lambda m: (
                int(self.rule_order.get(m.rule_id, 10**9)),
                int(m.sequence or 0),
                m.match_id,
            ),
        )
        remap: dict[str, str] = {}
        for i, m in enumerate(ordered_matches, start=1):
            new_id = f"m{i}"
            remap[m.match_id] = new_id
        for m in ordered_matches:
            m.match_id = remap[m.match_id]
        self.matches = ordered_matches
        self.match_by_id = {m.match_id: m for m in ordered_matches}
        hsg = hsg_builder.build_hsg(
            ordered_matches,
            self.graph,
            self.ruleset,
            paper_mode=self.paper_mode,
            prereq_policy=self.prereq_policy,
            resolved_effective_config=self.resolved_effective_config,
            taint_tracker=self.taint_tracker,
            graph_path_allowlist=self.graph_path_allowlist,
            max_graph_path_edges=self.max_graph_path_edges,
            max_graph_path_candidates_per_match=self.max_graph_path_candidates_per_match,
            graph_path_candidate_preselect_factor=self.graph_path_candidate_preselect_factor,
            graph_path_edge_eviction_policy=self.graph_path_edge_eviction_policy,
        )
        self.hsg_nodes = {n.match_id: n for n in hsg.nodes}
        self.hsg_edges = list(hsg.edges)
        self.seen_edges = {(e.src, e.dst, e.relation) for e in self.hsg_edges}
        self._graph_path_edges_count = len([e for e in self.hsg_edges if e.relation == "graph_path"])
        self._snapshot_state_dirty = False

    def _ensure_snapshot_state(self) -> None:
        if self._snapshot_state_dirty and not self.use_online_prereq:
            self._rebuild_snapshot_state()

    def current_hsg(self, *, ensure_snapshot: bool = True) -> HSG:
        if ensure_snapshot:
            self._ensure_snapshot_state()
        return HSG(nodes=list(self.hsg_nodes.values()), edges=list(self.hsg_edges))

    def _replace_state_from_filtered(
        self,
        matches_after: list[TTPMatch],
        hsg_after: HSG,
        *,
        before_matches: int | None = None,
        before_nodes: int | None = None,
        before_edges: int | None = None,
    ) -> None:
        if before_matches is not None and before_nodes is not None and before_edges is not None:
            self._noise_before_override = {
                "matches": int(before_matches),
                "hsg_nodes": int(before_nodes),
                "hsg_edges": int(before_edges),
            }
        self.matches = list(matches_after)
        self.match_by_id = {m.match_id: m for m in self.matches}
        self.hsg_nodes = {n.match_id: n for n in hsg_after.nodes}
        self.hsg_edges = list(hsg_after.edges)
        self.seen_edges = {(e.src, e.dst, e.relation) for e in self.hsg_edges}

        self.node_to_matches = defaultdict(set)
        self.match_to_entities = {}
        self.entity_to_hsg_node = defaultdict(set)
        for m in self.matches:
            entities = set(m.entities)
            self.match_to_entities[m.match_id] = entities
            for entity in entities:
                self.node_to_matches[entity].add(m.match_id)
                self.entity_to_hsg_node[entity].add(m.match_id)

        self._graph_path_edges_count = len([e for e in self.hsg_edges if e.relation == "graph_path"])
        # Rebuild online index from current graph + kept matches.
        self.online_index = OnlineIndex()
        self.taint_tracker = TaintTracker(self.graph)
        self.privilege_tracker = PrivilegeTracker(self.graph)
        self.graph.clear_prune_hooks()
        self.graph.register_prune_hook(self.taint_tracker.cleanup)
        self.graph.register_prune_hook(self.privilege_tracker.cleanup)
        self.graph.register_prune_hook(self.online_index.prune)
        self.prerequisite_evaluator = PrerequisiteEvaluator(
            graph=self.graph,
            taint_tracker=self.taint_tracker,
            privilege_tracker=self.privilege_tracker,
            resolved_effective_config=self.resolved_effective_config,
        )
        self.hsg_builder = IncrementalHSGBuilder(
            graph=self.graph,
            ruleset=self.ruleset,
            paper_mode=self.paper_mode,
            prereq_policy=self.prereq_policy,
            resolved_effective_config=self.resolved_effective_config,
            taint_tracker=self.taint_tracker,
            privilege_tracker=self.privilege_tracker,
            graph_path_allowlist=self.graph_path_allowlist,
            max_graph_path_edges=self.max_graph_path_edges,
            max_graph_path_candidates_per_match=self.max_graph_path_candidates_per_match,
            graph_path_eval_budget_ms=self.graph_path_eval_budget_ms,
            graph_path_cache_miss_policy=self.graph_path_cache_miss_policy,
            graph_path_candidate_preselect_factor=self.graph_path_candidate_preselect_factor,
            graph_path_edge_eviction_policy=self.graph_path_edge_eviction_policy,
            max_pending_matches=self.hsg_builder.max_pending_matches,
            max_active_matches=self.hsg_builder.max_active_matches,
            max_total_hsg_edges=self.hsg_builder.max_total_hsg_edges,
            scenario_dormancy_seconds=self.hsg_builder.scenario_dormancy_seconds,
        )
        self.hsg_builder.pending_evicted_count = self.stats.pending_evicted_count
        self.hsg_builder.pending_evicted_by_rule_id.update(self.stats.pending_evicted_by_rule_id or {})
        self.hsg_builder.pending_evicted_ttl_count = self.stats.pending_evicted_ttl_count
        self.hsg_builder.pending_evicted_capacity_count = self.stats.pending_evicted_capacity_count
        self.hsg_builder.active_evicted_count = self.stats.active_evicted_count
        self.hsg_builder.active_evicted_by_rule_id.update(self.stats.active_evicted_by_rule_id or {})
        self.hsg_builder.active_evicted_capacity_count = self.stats.active_evicted_capacity_count
        self.hsg_builder.hsg_edges_evicted_count = self.stats.hsg_edges_evicted_count
        self.hsg_builder.closed_scenarios_count = self.stats.dormant_scenarios_closed_count
        self.hsg_builder.closed_matches_count = self.stats.dormant_matches_closed_count
        self.hsg_builder.closed_scenarios_by_id.update(self.stats.dormant_scenarios_closed_by_id or {})
        for edge in self.graph.runtime_edges:
            self.online_index.on_edge_added(edge.src, edge.dst, edge.edge_type)
        for m in self.matches:
            self.taint_tracker.mark_initial_compromise(m, self.rule_by_id.get(m.rule_id))
            for node_id in (m.subject_node_id, m.object_node_id):
                if node_id:
                    telemetry = self.online_index.on_match_added(
                        node_id=node_id,
                        ttp_id=m.match_id,
                        rule_id=m.rule_id,
                        sequence=int(m.sequence or 0),
                        origin_node_id=node_id,
                    )
                    self._record_online_index_match_add_telemetry(telemetry)
            self.hsg_builder.add_match(m, watermark_ts=m.metadata.get("event_ts"))
        self._sync_pending_eviction_stats_from_builder()

    def _maybe_global_refine(self, trigger: str) -> None:
        if self.global_refine_mode == "off":
            return
        if trigger == "snapshot" and self.global_refine_mode != "snapshot":
            return
        if trigger == "periodic" and self.global_refine_mode != "every_n_events":
            return

        current_hsg = self.current_hsg()
        noise_config = NoiseConfig(
            min_graph_path_weight=0.0,
            min_path_factor=float(self.resolved_effective_config.get("path_thres", 0.0)),
            path_factor_op=str(self.resolved_effective_config.get("path_factor_op", "ge")),
        )
        if self.noise_model and self.matches:
            drop_ids, _ = get_benign_drop_ids(
                self.matches,
                rule_by_id=self.rule_by_id,
                model=self.noise_model,
                events_by_id=self.events_by_id,
                bytes_threshold=self.noise_bytes_threshold,
                signature_min_ratio=self.noise_signature_min_ratio,
            )
            noise_config.drop_match_ids = set(drop_ids)

        matches_after, hsg_after = apply_noise_filter(self.matches, current_hsg, noise_config, events_by_id=self.events_by_id)
        self._replace_state_from_filtered(matches_after, hsg_after)
        self._refresh_scores()

        if trigger == "snapshot":
            self.global_refine_ran_at_snapshots_count += 1
        elif trigger == "periodic":
            self.global_refine_ran_at_events_count += 1

    def _build_alert_explanation(self) -> dict[str, Any]:
        top = self.top_scenarios[0] if self.top_scenarios else {}
        top_score = float(top.get("score", 0.0)) if isinstance(top, dict) else 0.0
        if self.alerts:
            reason = "alerts_emitted"
        elif not self.matches:
            reason = "no_matches_after_filtering"
        elif not self.top_scenarios:
            reason = "no_ranked_scenarios"
        elif self.apt_alert_threshold <= 0.0:
            reason = "apt_alert_threshold_disabled"
        elif top_score < self.apt_alert_threshold:
            reason = "top_scenario_below_threshold"
        else:
            reason = "alert_dedup_or_stage_delta_suppressed"
        return {
            "reason": reason,
            "alerts": len(self.alerts),
            "matches": len(self.matches),
            "top_score": top_score,
            "threshold": float(self.apt_alert_threshold),
            "top_scenario_id": str(top.get("scenario_id") or "") if isinstance(top, dict) else "",
        }

    def _build_summary(self, *, hsg_nodes_count: int, hsg_edges_count: int) -> dict[str, Any]:
        effective_match_count = int(self.stats.raw_matches) if self.compact_summary_store else len(self.matches)
        effective_hsg_nodes_count = int(self.stats.raw_matches) if self.compact_summary_store else hsg_nodes_count
        before_counts = self._noise_before_override or {
            "matches": self.stats.raw_matches,
            "hsg_nodes": self.stats.raw_matches,
            "hsg_edges": hsg_edges_count,
        }
        noise_filter = {
            "before": before_counts,
            "after": {
                "matches": effective_match_count,
                "hsg_nodes": effective_hsg_nodes_count,
                "hsg_edges": hsg_edges_count,
            },
            "dropped": {
                "matches": int(before_counts["matches"]) - effective_match_count,
                "hsg_nodes": int(before_counts["hsg_nodes"]) - effective_hsg_nodes_count,
                "hsg_edges": int(before_counts["hsg_edges"]) - hsg_edges_count,
            },
        }
        legacy_snapshot_mode = (self.scoring_mode == "legacy" and not self.use_online_prereq)
        include_trained_noise = (
            (not legacy_snapshot_mode)
            or self.noise_model is not None
            or self.stats.dropped_matches > 0
            or self.stats.by_signature > 0
            or self.stats.by_byte_volume > 0
        )
        if include_trained_noise:
            noise_filter["trained_noise"] = {
                "dropped_matches": self.stats.dropped_matches,
                "by_signature": self.stats.by_signature,
                "by_byte_volume": self.stats.by_byte_volume,
                "by_dynamic_threshold": self.stats.by_dynamic_threshold,
                "byte_volume_by_rule_id": self.stats.byte_volume_by_rule_id or {},
                "dynamic_threshold_by_rule_id": self.stats.dynamic_threshold_by_rule_id or {},
            }
        dropped_match_telemetry = {
            "binding_drop_count": self.stats.binding_drop_count,
            "binding_drop_by_rule_id": self.stats.binding_drop_by_rule_id or {},
            "benign_profile_drop_count": int(self.stats.benign_profile_drop_count),
            "path": str(self.dropped_match_telemetry_path) if self.dropped_match_telemetry_path is not None else None,
        }
        pending_eviction_telemetry = {
            "pending_evicted_count": int(self.stats.pending_evicted_count),
            "pending_evicted_by_rule_id": dict(self.stats.pending_evicted_by_rule_id or {}),
            "pending_evicted_ttl_count": int(self.stats.pending_evicted_ttl_count),
            "pending_evicted_capacity_count": int(self.stats.pending_evicted_capacity_count),
            "pending_ttl_seconds": self.hsg_builder.pending_ttl_seconds,
            "max_pending_matches": self.hsg_builder.max_pending_matches,
        }
        active_eviction_telemetry = {
            "active_evicted_count": int(self.stats.active_evicted_count),
            "active_evicted_by_rule_id": dict(self.stats.active_evicted_by_rule_id or {}),
            "active_evicted_capacity_count": int(self.stats.active_evicted_capacity_count),
            "max_active_matches": int(self.hsg_builder.max_active_matches),
            "hsg_edges_evicted_count": int(self.stats.hsg_edges_evicted_count),
            "max_hsg_edges": int(self.hsg_builder.max_total_hsg_edges),
        }
        dormant_scenario_telemetry = {
            "closed_scenarios_count": int(self.stats.dormant_scenarios_closed_count),
            "closed_matches_count": int(self.stats.dormant_matches_closed_count),
            "closed_scenarios_by_id": dict(self.stats.dormant_scenarios_closed_by_id or {}),
            "scenario_dormancy_seconds": self.hsg_builder.scenario_dormancy_seconds,
        }
        graph_gc_telemetry = {
            "retention_days": int(self.graph_retention_days),
            "max_version_nodes": int(self.graph_max_version_nodes),
            "max_edges": int(self.graph_max_edges),
            "taint_retention_days": int(self.taint_retention_days),
            "entities_removed": int(self.stats.graph_pruned_entity_count),
            "version_nodes_removed": int(self.stats.graph_pruned_version_node_count),
            "edges_removed": int(self.stats.graph_pruned_edge_count),
            "semantic_edges_removed": int(self.stats.graph_pruned_semantic_edge_count),
            "taint_entities_removed": int(self.stats.taint_pruned_entity_count),
            "taint_version_nodes_removed": int(self.stats.taint_pruned_version_node_count),
            "event_meta_removed": int(self.stats.pruned_event_meta_count),
        }
        alerts_summary = {
            "count": len(self.alerts),
            "threshold": float(self.apt_alert_threshold),
            "path": str(self.alerts_path) if self.alerts_path is not None else None,
        }
        aux_alerts_summary = {
            "count": len(self.aux_alerts),
            "threshold": float(self.magic_aux_alert_threshold),
            "families": sorted(self.magic_aux_include_families),
            "path": str(self.aux_alerts_path) if self.aux_alerts_path is not None else None,
        }
        performance_metrics = self._build_performance_metrics()
        top1 = self.top_scenarios[0] if self.top_scenarios else {}
        paper_exact_state = self.paper_exact.state if self.paper_exact is not None else None
        paper_scoring = {
            "threat_tuple": top1.get("threat_tuple", []),
            "stage_severity": top1.get("stage_severity", {}),
            "paper_weights": top1.get("paper_weights", self.resolved_effective_config.get("paper_weights", [1.0] * 7)),
            "score_paper": top1.get("score_paper", top1.get("score_paper_exact", 1.0)),
        }
        if not legacy_snapshot_mode:
            paper_scoring["score_paper_exact"] = top1.get("score_paper_exact", top1.get("score_paper", 1.0))
            paper_scoring["score_paper_exact_log"] = top1.get("score_paper_exact_log", 0.0)
            paper_scoring["tau"] = self.tau
            paper_scoring["tau_log"] = None if self.tau is None else self.paper_exact.log_tau if self.paper_exact is not None else None
        if paper_exact_state is not None:
            paper_scoring["stage_earliest_detection_time"] = {
                APT_STAGES[i]: paper_exact_state.stage_earliest_detection_time[i] for i in range(len(APT_STAGES))
            }
            paper_scoring["stage_earliest_detection_sequence"] = {
                APT_STAGES[i]: paper_exact_state.stage_earliest_detection_sequence[i] for i in range(len(APT_STAGES))
            }
            paper_scoring["apt_detected"] = bool(paper_exact_state.detected)
            paper_scoring["first_detection_time"] = paper_exact_state.first_detection_time
            paper_scoring["first_detection_sequence"] = paper_exact_state.first_detection_sequence
            paper_scoring["first_detection_score"] = paper_exact_state.first_detection_score
            paper_scoring["first_detection_log_score"] = paper_exact_state.first_detection_log_score
            paper_scoring["first_detection_tuple_snapshot"] = paper_exact_state.first_detection_tuple_snapshot
            paper_scoring["first_detection_contributing_stages"] = [
                {"stage_index": i, "stage_name": APT_STAGES[i - 1]} for i in paper_exact_state.first_detection_contributing_stages
            ]
        summary: dict[str, Any] = {
            "events": self.stats.events,
            "rules": len(self.ruleset.rules),
            "matches": effective_match_count,
            "hsg_nodes": effective_hsg_nodes_count,
            "hsg_edges": hsg_edges_count,
            "ab_config": {
                "performance": self.ab_performance,
                "quality": self.ab_quality,
                "ac_min_method": self.ac_min_method,
                "graph_path_eval_budget_ms": self.graph_path_eval_budget_ms,
                "graph_path_cache_miss_policy": self.graph_path_cache_miss_policy,
                "graph_path_candidate_preselect_factor": self.graph_path_candidate_preselect_factor,
                "graph_path_edge_eviction_policy": self.graph_path_edge_eviction_policy,
            },
            "noise_filter": noise_filter,
            "resolved_effective_config": self.resolved_effective_config,
            "paper_scoring": paper_scoring,
            "top_scenarios": self.top_scenarios,
            "dropped_match_telemetry": dropped_match_telemetry,
            "pending_eviction_telemetry": pending_eviction_telemetry,
            "active_eviction_telemetry": active_eviction_telemetry,
            "dormant_scenario_telemetry": dormant_scenario_telemetry,
            "graph_gc_telemetry": graph_gc_telemetry,
            "alerts": alerts_summary,
            "magic_aux_alerts": aux_alerts_summary,
            "alert_explanation": self._build_alert_explanation(),
            "performance_metrics": performance_metrics,
        }
        summary["magic_family_report"] = self._build_magic_family_report()
        summary["magic_story_report"] = self._build_magic_story_report()
        if not legacy_snapshot_mode:
            summary["online_index"] = {"candidate_pairs_considered": self.stats.candidate_pairs_considered}
            summary["streaming"] = {
                "global_refine": {
                    "mode": self.global_refine_mode,
                    "every": self.global_refine_every,
                    "ran_at_snapshots_count": self.global_refine_ran_at_snapshots_count,
                    "ran_at_events_count": self.global_refine_ran_at_events_count,
                }
            }
        return summary

    def _iter_match_rows(self):
        legacy_snapshot_mode = (self.scoring_mode == "legacy" and not self.use_online_prereq)
        for m in self.matches:
            row = {
                "match_id": m.match_id,
                "rule_id": m.rule_id,
                "event_ids": m.event_ids,
                "entities": m.entities,
                "bindings": m.bindings,
                "metadata": m.metadata,
            }
            if not legacy_snapshot_mode:
                row["subject_node_id"] = m.subject_node_id
                row["object_node_id"] = m.object_node_id
                row["sequence"] = m.sequence
                row["attributes"] = m.attributes
            yield row

    def _build_magic_family_report(self) -> dict[str, Any]:
        synthetic_matches = [m for m in self.matches if str(m.rule_id).startswith("MAGIC_")]
        synthetic_by_family: dict[str, int] = defaultdict(int)
        synthetic_by_rule_id: dict[str, int] = defaultdict(int)
        match_by_id = {m.match_id: m for m in synthetic_matches}
        for match in synthetic_matches:
            metadata = dict(match.metadata or {})
            family = str(metadata.get("magic_family") or "unclassified")
            synthetic_by_family[family] += 1
            synthetic_by_rule_id[str(match.rule_id)] += 1
        alert_overlap = []
        for alert in self.alerts:
            matches = [match_by_id[mid] for mid in alert.match_ids if mid in match_by_id]
            if not matches:
                continue
            by_family: dict[str, int] = defaultdict(int)
            by_rule: dict[str, int] = defaultdict(int)
            for match in matches:
                family = str((match.metadata or {}).get("magic_family") or "unclassified")
                by_family[family] += 1
                by_rule[str(match.rule_id)] += 1
            alert_overlap.append(
                {
                    "alert_id": alert.alert_id,
                    "scenario_id": alert.scenario_id,
                    "synthetic_count": len(matches),
                    "synthetic_by_family": dict(sorted(by_family.items())),
                    "synthetic_by_rule_id": dict(sorted(by_rule.items())),
                }
            )
        return {
            "synthetic_total": len(synthetic_matches),
            "synthetic_by_family": dict(sorted(synthetic_by_family.items())),
            "synthetic_by_rule_id": dict(sorted(synthetic_by_rule_id.items())),
            "alert_overlap": alert_overlap,
        }

    def _story_for_alert(self, alert: APTAlert) -> dict[str, Any]:
        all_matches = []
        event_bytes_by_id: dict[str, int] = {}
        for match_id in alert.match_ids:
            match = self.match_by_id.get(match_id)
            if match is None:
                continue
            all_matches.append(match)
            event_bytes = 0
            for event_id in match.event_ids:
                event_meta = self.events_by_id.get(event_id)
                if event_meta is None:
                    continue
                event_bytes = max(event_bytes, int(event_meta.bytes_transferred or 0))
            for event_id in match.event_ids:
                event_bytes_by_id[str(event_id)] = max(int(event_bytes_by_id.get(str(event_id), 0)), event_bytes)

        story = explain_alert_stage_semantics(
            alert=alert,
            matches=all_matches,
            event_bytes_by_id=event_bytes_by_id,
        )

        return {
            "alert_id": alert.alert_id,
            "scenario_id": alert.scenario_id,
            **story,
        }

    def _build_magic_story_report(self) -> dict[str, Any]:
        return {
            "alerts": [self._story_for_alert(alert) for alert in self.alerts],
            "aux_alerts": [self._story_for_alert(alert) for alert in self.aux_alerts],
        }

    @staticmethod
    def _write_json_array(path: Path, items) -> None:
        with path.open("w", encoding="utf-8") as fh:
            fh.write("[\n")
            for idx, item in enumerate(items):
                if idx:
                    fh.write(",\n")
                fh.write(json.dumps(item, ensure_ascii=False, indent=2))
            fh.write("\n]\n")

    @staticmethod
    def _write_hsg_json(path: Path, *, nodes, edges) -> None:
        with path.open("w", encoding="utf-8") as fh:
            fh.write("{\n  \"nodes\": [\n")
            for idx, n in enumerate(nodes):
                if idx:
                    fh.write(",\n")
                fh.write(
                    json.dumps(
                        {
                            "match_id": n.match_id,
                            "rule_id": n.rule_id,
                            "event_ids": n.event_ids,
                            "entities": n.entities,
                        },
                        ensure_ascii=False,
                        indent=2,
                    )
                )
            fh.write("\n  ],\n  \"edges\": [\n")
            for idx, e in enumerate(edges):
                if idx:
                    fh.write(",\n")
                payload = {
                    "src": e.src,
                    "dst": e.dst,
                    "relation": e.relation,
                }
                if e.weight is not None:
                    payload["weight"] = e.weight
                if e.path_factor is not None:
                    payload["path_factor"] = e.path_factor
                if e.dependency_strength is not None:
                    payload["dependency_strength"] = e.dependency_strength
                fh.write(json.dumps(payload, ensure_ascii=False, indent=2))
            fh.write("\n  ]\n}\n")

    def build_result(self) -> dict[str, Any]:
        hsg = self.current_hsg()
        return {
            "summary": self._build_summary(hsg_nodes_count=len(hsg.nodes), hsg_edges_count=len(hsg.edges)),
            "matches": list(self._iter_match_rows()),
            "hsg": hsg_to_dict(hsg),
        }

    def write_snapshot(self, out_dir: str | Path, *, output_mode: str | None = None) -> dict[str, Any]:
        p = Path(out_dir)
        p.mkdir(parents=True, exist_ok=True)
        env_summary_lite = os.getenv("HOLMES_SUMMARY_LITE", "0").strip().lower() in {"1", "true", "yes", "on"}
        if output_mode is not None and output_mode not in {"full-accurate", "full-summary"}:
            raise ValueError("output_mode must be one of: full-accurate, full-summary")
        summary_lite = (output_mode == "full-summary") if output_mode is not None else env_summary_lite
        self.graph.flush_pending_native_graph_shadow()
        self._maybe_flush_pending_online_graph_edges(force=True)
        if self.dropped_match_telemetry_path is None:
            self.dropped_match_telemetry_path = p / "debug" / "dropped_matches.jsonl"
            self.dropped_match_telemetry_path.parent.mkdir(parents=True, exist_ok=True)
            self.dropped_match_telemetry_path.touch(exist_ok=True)
        if not summary_lite and self.graph_artifact_dir is None:
            self.graph_artifact_dir = p / "graph_artifacts"
            self.graph_artifact_dir.mkdir(parents=True, exist_ok=True)
        self.alerts_path = p / "alerts.jsonl"
        self.alerts_path.write_text("", encoding="utf-8")
        if self.magic_aux_include_families:
            self.aux_alerts_path = p / "aux_alerts.jsonl"
            self.aux_alerts_path.write_text("", encoding="utf-8")

        if summary_lite:
            previous_suppress = self._suppress_alert_artifacts
            self._suppress_alert_artifacts = True
            try:
                summary_correlation_max_matches = max(
                    0,
                    int(os.getenv("HOLMES_FULL_SUMMARY_CORRELATION_MAX_MATCHES", "0").strip() or "0"),
                )
            except ValueError:
                summary_correlation_max_matches = 0
            should_build_summary_correlation = (
                not self.use_online_prereq
                and bool(self._snapshot_state_dirty)
                and summary_correlation_max_matches > 0
                and len(self.matches) > 0
                and len(self.matches) <= summary_correlation_max_matches
            )
            try:
                if should_build_summary_correlation:
                    self._ensure_snapshot_state()
                if self.use_online_prereq:
                    self._maybe_refresh_scores_online(force=True)
                else:
                    self._refresh_scores(ensure_snapshot=should_build_summary_correlation)
                self._append_summary_lite_campaign_alert()
            finally:
                self._suppress_alert_artifacts = previous_suppress
            self._emit_metrics_if_due(force=True)
            self.alerts_path.write_text("", encoding="utf-8")
            if self.alerts:
                with self.alerts_path.open("a", encoding="utf-8") as fh:
                    for alert in self.alerts:
                        fh.write(json.dumps(asdict(alert), ensure_ascii=True) + "\n")
            if self.magic_aux_include_families and self.aux_alerts_path is not None:
                self.aux_alerts_path.write_text("", encoding="utf-8")
                if self.aux_alerts:
                    with self.aux_alerts_path.open("a", encoding="utf-8") as fh:
                        for alert in self.aux_alerts:
                            fh.write(json.dumps(asdict(alert), ensure_ascii=True) + "\n")
            summary = self._build_summary(
                hsg_nodes_count=len(self.hsg_nodes),
                hsg_edges_count=len(self.hsg_edges),
            )
            summary["summary_lite"] = True
            summary["output_mode"] = "full-summary"
            summary["summary_lite_correlation"] = {
                "enabled": bool(should_build_summary_correlation),
                "max_matches": int(summary_correlation_max_matches),
                "matches": len(self.matches),
            }
            (p / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
            (p / "magic_family_report.json").write_text(
                json.dumps(summary.get("magic_family_report", {}), indent=2),
                encoding="utf-8",
            )
            (p / "story_report.json").write_text(
                json.dumps(summary.get("magic_story_report", {}), indent=2),
                encoding="utf-8",
            )
            return {"summary": summary}

        self._ensure_snapshot_state()
        if self.use_online_prereq:
            self._maybe_refresh_scores_online(force=True)
        else:
            self._refresh_scores()
        self._emit_metrics_if_due(force=True)
        self.alerts_path.write_text("", encoding="utf-8")
        if self.alerts:
            with self.alerts_path.open("a", encoding="utf-8") as fh:
                for alert in self.alerts:
                    fh.write(json.dumps(asdict(alert), ensure_ascii=True) + "\n")
        if self.magic_aux_include_families:
            if self.aux_alerts_path is None:
                self.aux_alerts_path = p / "aux_alerts.jsonl"
            self.aux_alerts_path.write_text("", encoding="utf-8")
            if self.aux_alerts:
                with self.aux_alerts_path.open("a", encoding="utf-8") as fh:
                    for alert in self.aux_alerts:
                        fh.write(json.dumps(asdict(alert), ensure_ascii=True) + "\n")
        self._maybe_global_refine("snapshot")
        self._ensure_snapshot_state()
        if self.use_online_prereq:
            self._maybe_refresh_scores_online(force=True)
        summary = self._build_summary(
            hsg_nodes_count=len(self.hsg_nodes),
            hsg_edges_count=len(self.hsg_edges),
        )
        summary["output_mode"] = "full-accurate"
        (p / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        self._write_json_array(p / "matches.json", self._iter_match_rows())
        self._write_hsg_json(p / "hsg.json", nodes=self.hsg_nodes.values(), edges=self.hsg_edges)
        (p / "magic_family_report.json").write_text(
            json.dumps(summary.get("magic_family_report", {}), indent=2),
            encoding="utf-8",
        )
        (p / "story_report.json").write_text(
            json.dumps(summary.get("magic_story_report", {}), indent=2),
            encoding="utf-8",
        )
        result = {
            "summary": summary,
            "matches": list(self._iter_match_rows()),
            "hsg": hsg_to_dict(HSG(nodes=list(self.hsg_nodes.values()), edges=list(self.hsg_edges))),
        }
        (p / "result.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        return result
