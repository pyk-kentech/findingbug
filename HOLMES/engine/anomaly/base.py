from __future__ import annotations

from typing import Protocol

from engine.io.events import Event

from .types import AnomalyResult


class AnomalyProvider(Protocol):
    def generate(
        self,
        *,
        event: Event,
        node_info: dict[str, str],
    ) -> list[AnomalyResult]:
        ...
