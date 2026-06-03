from __future__ import annotations

from engine.io.events import Event

from .types import AnomalyResult


class StubAnomalyProvider:
    def __init__(
        self,
        *,
        synthetic_rule_id: str = "MAGIC_ANOMALOUS_PROCESS_EXEC",
        stage: str = "Internal Recon",
        severity: float = 6.0,
    ) -> None:
        self.synthetic_rule_id = synthetic_rule_id
        self.stage = stage
        self.severity = float(severity)

    def generate(
        self,
        *,
        event: Event,
        node_info: dict[str, str],
    ) -> list[AnomalyResult]:
        if not bool(event.raw.get("holmes_magic_stub")):
            return []
        entities: list[str] = []
        if event.subject:
            entities.append(event.subject)
        if event.object and event.object not in entities:
            entities.append(event.object)
        bindings: dict[str, str] = {}
        if event.subject:
            bindings["$subject"] = event.subject
        if event.object:
            bindings["$object"] = event.object
        return [
            AnomalyResult(
                source="magic",
                anomaly_id=f"magic-{event.event_id}",
                synthetic_rule_id=self.synthetic_rule_id,
                stage=self.stage,
                severity=self.severity,
                anomaly_score=0.99,
                subject_entity=event.subject,
                object_entity=event.object,
                entities=entities,
                bindings=bindings,
                metadata={
                    "source": "magic",
                    "synthetic": True,
                    "event_id": event.event_id,
                    "subject_node_id": node_info.get("subject_node_id"),
                    "object_node_id": node_info.get("object_node_id"),
                },
                event_ids=[event.event_id],
            )
        ]
