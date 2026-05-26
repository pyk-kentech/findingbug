from __future__ import annotations

import json
import os
from pathlib import Path

from engine.core.graph import ProvenanceGraph
from engine.io.events import Event

from .local_subgraph import LocalSubgraphAnomalyProvider
from .phase2_corpus import Phase2CorpusRow
from .phase2_embedding import load_phase2_embedding_model, score_phase2_embedding_row
from .types import AnomalyResult

_HEURISTIC_TO_FAMILY = {
    "credential_file_access": "credential",
    "generic_sensitive_file_access": "recon",
    "service_to_shell": "service",
    "rare_external_connect": "network",
    "shell_external_connect": "network",
    "transfer_external_connect": "network",
    "generic_external_connect": "network",
    "external_transfer": "exfil",
    "burst_external_transfer": "exfil",
}


def _parse_family_thresholds(raw: str) -> dict[str, float]:
    text = raw.strip()
    if not text:
        return {}
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        payload = None
    out: dict[str, float] = {}
    if isinstance(payload, dict):
        items = payload.items()
    else:
        items = []
        for chunk in text.split(","):
            piece = chunk.strip()
            if not piece or "=" not in piece:
                continue
            key, value = piece.split("=", 1)
            items.append((key.strip(), value.strip()))
    for key, value in items:
        family = str(key).strip().lower()
        if not family:
            continue
        try:
            out[family] = max(0.0, float(value))
        except (TypeError, ValueError):
            continue
    return out


def _parse_family_set(raw: str) -> set[str]:
    return {piece.strip().lower() for piece in raw.split(",") if piece.strip()}


def _parse_family_ints(raw: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for family, value in _parse_family_thresholds(raw).items():
        try:
            out[family] = max(0, int(value))
        except (TypeError, ValueError):
            continue
    return out


class Phase2EmbeddingAnomalyProvider(LocalSubgraphAnomalyProvider):
    def __init__(
        self,
        *,
        graph: ProvenanceGraph,
        model_path: str | Path | None = None,
    ) -> None:
        warmstart_raw = (
            os.getenv("HOLMES_MAGIC_PHASE2_WARMSTART_JSONL", "").strip()
            or os.getenv("HOLMES_MAGIC_OPERATIONAL_WARMSTART_JSONL", "").strip()
            or os.getenv("HOLMES_MAGIC_LOCAL_SUBGRAPH_WARMSTART_JSONL", "").strip()
            or "/home/yoonkeun/SIGMA/HOLMES/tmp/magic_seed_refresh_operational_20260501_050000/seed_bank/operational_focus.jsonl"
        )
        super().__init__(
            graph=graph,
            warmstart_path=warmstart_raw,
            benign_seed_log_path=None,
            strict_key_gate=True,
        )
        model_raw = str(model_path).strip() if model_path is not None else os.getenv("HOLMES_MAGIC_PHASE2_MODEL_JSON", "").strip()
        if not model_raw:
            raise ValueError("HOLMES_MAGIC_PHASE2_MODEL_JSON is required for phase2_embedding mode")
        self.model = load_phase2_embedding_model(model_raw)
        threshold_raw = os.getenv("HOLMES_MAGIC_PHASE2_MIN_NORMALIZED_DISTANCE", "1.05").strip()
        try:
            self.min_normalized_distance = max(0.0, float(threshold_raw))
        except ValueError:
            self.min_normalized_distance = 1.05
        family_thresholds_raw = os.getenv(
            "HOLMES_MAGIC_PHASE2_MIN_NORMALIZED_DISTANCE_BY_FAMILY",
            "network=0.95,service=0.95,recon=1.05,credential=1.0",
        )
        self.min_normalized_distance_by_family = _parse_family_thresholds(family_thresholds_raw)
        max_matches_raw = os.getenv(
            "HOLMES_MAGIC_PHASE2_MAX_MATCHES_BY_FAMILY",
            "network=8,service=4,recon=4,credential=4,exfil=2",
        )
        self.max_matches_by_family = _parse_family_ints(max_matches_raw)
        self.score_scale_by_family = _parse_family_thresholds(
            os.getenv("HOLMES_MAGIC_PHASE2_SCORE_SCALE_BY_FAMILY", "exfil=1.35")
        )
        self.severity_scale_by_family = _parse_family_thresholds(
            os.getenv("HOLMES_MAGIC_PHASE2_SEVERITY_SCALE_BY_FAMILY", "exfil=1.15")
        )
        include_families_raw = os.getenv("HOLMES_MAGIC_PHASE2_INCLUDE_FAMILIES", "").strip()
        self.include_families = _parse_family_set(include_families_raw)
        bypass_raw = os.getenv("HOLMES_MAGIC_PHASE2_BYPASS_FAMILIES", "network")
        self.bypass_families = _parse_family_set(bypass_raw)
        self._emitted_by_family_total: dict[str, int] = {}

    def _magic_family_from_result(self, result: AnomalyResult) -> str | None:
        return _HEURISTIC_TO_FAMILY.get(self._heuristic_key(result))

    def generate(self, *, event: Event, node_info: dict[str, str]) -> list[AnomalyResult]:
        candidates = self.candidate_provider.generate(event=event, node_info=node_info)
        accepted: list[AnomalyResult] = []
        for result in candidates:
            magic_family = self._magic_family_from_result(result)
            if not magic_family or magic_family not in self.model.family_stats:
                continue
            if self.include_families and magic_family not in self.include_families:
                continue
            family_emitted = self._emitted_by_family_total.get(magic_family, 0)
            max_matches = int(self.max_matches_by_family.get(magic_family, 0))
            if max_matches > 0 and family_emitted >= max_matches:
                continue
            baseline_key = self._baseline_partition_key(event, result)
            if self.strict_key_gate and self._warmstart_allowed_keys and baseline_key not in self._warmstart_allowed_keys:
                continue
            feature_vector = [round(value, 4) for value in self._feature_vector(event, result, node_info)]
            local_score, local_distance = self._score_feature_vector(baseline_key, feature_vector)
            min_local_distance = 0.0 if magic_family in self.bypass_families else self.min_distance
            if local_score < self.min_score or local_distance < min_local_distance:
                continue
            row = Phase2CorpusRow(
                match_id=result.anomaly_id,
                baseline_key=baseline_key,
                heuristic=self._heuristic_key(result),
                magic_family=magic_family,
                synthetic_rule_id=result.synthetic_rule_id,
                stage=result.stage,
                severity=float(result.severity),
                anomaly_score=float(result.anomaly_score),
                feature_vector=feature_vector,
                event_ids=list(result.event_ids),
                entities=list(result.entities),
            )
            score = score_phase2_embedding_row(self.model, row)
            normalized_distance = float(score["normalized_distance"])
            min_family_distance = self.min_normalized_distance_by_family.get(magic_family, self.min_normalized_distance)
            bypassed = magic_family in self.bypass_families
            if (not bypassed) and normalized_distance < min_family_distance:
                continue
            metadata = dict(result.metadata)
            metadata.update(
                {
                    "source": "magic",
                    "synthetic": True,
                    "magic_family": magic_family,
                    "phase2_model_version": self.model.version,
                    "phase2_normalized_distance": round(normalized_distance, 4),
                    "phase2_distance": round(float(score["distance"]), 4),
                    "phase2_radius_p95": round(float(score["radius_p95"]), 4),
                    "phase2_radius_max": round(float(score["radius_max"]), 4),
                    "phase2_min_normalized_distance": round(float(min_family_distance), 4),
                    "phase2_bypassed": 1 if bypassed else 0,
                    "local_subgraph_score": round(local_score, 4),
                    "local_subgraph_distance": round(local_distance, 4),
                    "local_subgraph_min_distance": round(float(min_local_distance), 4),
                    "local_subgraph_feature_vector": feature_vector,
                    "local_subgraph_baseline_key": baseline_key,
                    "heuristic_stage_seed": result.stage,
                }
            )
            score_scale = float(self.score_scale_by_family.get(magic_family, 1.0))
            severity_scale = float(self.severity_scale_by_family.get(magic_family, 1.0))
            base_score = local_score if bypassed else float(result.anomaly_score) + normalized_distance
            boosted_score = base_score * score_scale
            base_severity = min(
                10.0,
                float(result.severity)
                + min(2.0, (local_score - float(result.anomaly_score)) if bypassed else normalized_distance),
            )
            boosted_severity = min(10.0, base_severity * severity_scale)
            metadata.update(
                {
                    "phase2_score_scale": round(score_scale, 4),
                    "phase2_severity_scale": round(severity_scale, 4),
                }
            )
            accepted.append(
                AnomalyResult(
                    source=result.source,
                    anomaly_id=result.anomaly_id,
                    synthetic_rule_id=result.synthetic_rule_id,
                    stage=result.stage,
                    severity=boosted_severity,
                    anomaly_score=boosted_score,
                    subject_entity=result.subject_entity,
                    object_entity=result.object_entity,
                    entities=list(result.entities),
                    bindings=dict(result.bindings),
                    metadata=metadata,
                    event_ids=list(result.event_ids),
                )
            )
            self._emitted_by_family_total[magic_family] = family_emitted + 1
        return accepted
