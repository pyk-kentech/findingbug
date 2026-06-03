from __future__ import annotations

from engine.core.matcher import TTPMatch
from engine.rules.schema import Rule

from .types import AnomalyResult


def anomaly_result_to_rule(result: AnomalyResult) -> Rule:
    metadata = dict(result.metadata)
    heuristic = str(metadata.get("heuristic") or "").strip().lower()
    return Rule(
        rule_id=result.synthetic_rule_id,
        name=result.synthetic_rule_id,
        severity=float(result.severity),
        apt_stage=str(result.stage),
        prerequisites=["shared_entity"] if heuristic else [],
        event_predicate={"event_type": "__magic_synthetic__"},
        bypass_benign_filter=True,
    )


def anomaly_result_to_ttp_match(result: AnomalyResult) -> TTPMatch:
    entities = [entity for entity in result.entities if isinstance(entity, str) and entity]
    if result.subject_entity and result.subject_entity not in entities:
        entities.append(result.subject_entity)
    if result.object_entity and result.object_entity not in entities:
        entities.append(result.object_entity)
    metadata = dict(result.metadata)
    metadata.setdefault("source", result.source)
    metadata.setdefault("synthetic", True)
    metadata.setdefault("anomaly_id", result.anomaly_id)
    metadata.setdefault("anomaly_score", float(result.anomaly_score))
    metadata.setdefault("synthetic_stage", str(result.stage))
    metadata.setdefault("synthetic_severity", float(result.severity))
    bindings = dict(result.bindings)
    if result.subject_entity:
        bindings.setdefault("$subject", result.subject_entity)
        bindings.setdefault("subject", result.subject_entity)
    if result.object_entity:
        bindings.setdefault("$object", result.object_entity)
        bindings.setdefault("object", result.object_entity)
    return TTPMatch(
        match_id=result.anomaly_id,
        rule_id=result.synthetic_rule_id,
        event_ids=list(result.event_ids),
        entities=entities,
        bindings=bindings,
        metadata=metadata,
    )
