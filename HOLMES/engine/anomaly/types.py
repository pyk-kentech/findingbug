from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(slots=True)
class AnomalyResult:
    source: str
    anomaly_id: str
    synthetic_rule_id: str
    stage: str
    severity: float
    anomaly_score: float
    subject_entity: str | None = None
    object_entity: str | None = None
    entities: list[str] = field(default_factory=list)
    bindings: dict[str, str] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    event_ids: list[str] = field(default_factory=list)
