from __future__ import annotations

from collections import OrderedDict
import json
import os
from pathlib import Path

from engine.core.graph import ProvenanceGraph
from engine.io.events import Event

from .local_subgraph import LocalSubgraphAnomalyProvider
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
    "browser_to_shell": "recon",
}


def _parse_family_map(raw: str) -> dict[str, float]:
    text = str(raw or "").strip()
    if not text:
        return {}
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        payload = None
    items = payload.items() if isinstance(payload, dict) else []
    out: dict[str, float] = {}
    if not items:
        for chunk in text.split(","):
            item = chunk.strip()
            if not item or "=" not in item:
                continue
            key, value = item.split("=", 1)
            try:
                out[key.strip().lower()] = float(value.strip())
            except ValueError:
                continue
        return out
    for key, value in items:
        try:
            out[str(key).strip().lower()] = float(value)
        except (TypeError, ValueError):
            continue
    return out


class MultiFamilyAnomalyProvider:
    """Run multiple local-subgraph providers with isolated warm-start banks."""

    def __init__(self, *, graph: ProvenanceGraph) -> None:
        self.graph = graph
        self.profile = os.getenv("HOLMES_MAGIC_MULTI_FAMILY_PROFILE", "operational_focus").strip().lower() or "operational_focus"
        self.providers = self._build_providers()
        self.family_max_matches = self._family_max_matches()
        self.family_severity_scale = self._family_severity_scale()
        self.family_score_scale = self._family_score_scale()
        self._emitted_by_family_total: dict[str, int] = {}

    def _default_seed_path(self) -> Path | None:
        raw = os.getenv("HOLMES_MAGIC_OPERATIONAL_WARMSTART_JSONL", "").strip()
        if raw:
            return Path(raw)
        raw = os.getenv("HOLMES_MAGIC_LOCAL_SUBGRAPH_WARMSTART_JSONL", "").strip()
        if raw:
            return Path(raw)
        if self.profile == "operational_focus":
            return Path(
                "/home/yoonkeun/SIGMA/HOLMES/tmp/magic_seed_refresh_operational_20260501_050000/seed_bank/operational_focus.jsonl"
            )
        return None

    def _default_operational_seed_dir(self) -> Path | None:
        raw = os.getenv("HOLMES_MAGIC_OPERATIONAL_WARMSTART_DIR", "").strip()
        if raw:
            return Path(raw)
        candidate = Path("/home/yoonkeun/SIGMA/HOLMES/tmp/magic_seed_refresh_operational_20260501_050000/seed_bank")
        return candidate if candidate.exists() else None

    def _family_specs(self) -> list[tuple[str, Path]]:
        raw = os.getenv("HOLMES_MAGIC_MULTI_FAMILY_WARMSTARTS", "").strip()
        specs: list[tuple[str, Path]] = []
        if raw:
            for chunk in raw.split(","):
                item = chunk.strip()
                if not item or "=" not in item:
                    continue
                family, path = item.split("=", 1)
                family = family.strip().lower()
                path = path.strip()
                if family and path:
                    specs.append((family, Path(path)))
            if specs:
                return specs
        if self.profile == "operational_focus":
            seed_dir = self._default_operational_seed_dir()
            if seed_dir is not None:
                operational = seed_dir / "operational_focus.jsonl"
                network = seed_dir / "network_only.jsonl"
                credential = seed_dir / "credential_only.jsonl"
                exfil = seed_dir / "exfil_only.jsonl"
                return [
                    ("recon", operational if operational.exists() else network),
                    ("service", operational if operational.exists() else network),
                    ("network", network if network.exists() else operational),
                    ("credential", credential if credential.exists() else operational),
                    ("exfil", exfil if exfil.exists() else operational),
                ]
        seed_path = self._default_seed_path()
        if seed_path is None:
            return []
        return [("default", seed_path)]

    def _build_providers(self) -> OrderedDict[str, LocalSubgraphAnomalyProvider]:
        providers: OrderedDict[str, LocalSubgraphAnomalyProvider] = OrderedDict()
        for family, path in self._family_specs():
            min_distance_override = 0.0 if family in {"network", "exfil"} else None
            providers[family] = LocalSubgraphAnomalyProvider(
                graph=self.graph,
                warmstart_path=path,
                strict_key_gate=True,
                min_distance_override=min_distance_override,
            )
        return providers

    def _family_max_matches(self) -> dict[str, int]:
        parsed = {key: int(value) for key, value in _parse_family_map(os.getenv("HOLMES_MAGIC_MULTI_FAMILY_MAX_MATCHES", "")).items()}
        if parsed:
            return parsed
        if self.profile == "operational_focus":
            return {"recon": 4, "service": 4, "network": 8, "credential": 4, "exfil": 2}
        return {}

    def _family_severity_scale(self) -> dict[str, float]:
        parsed = _parse_family_map(os.getenv("HOLMES_MAGIC_MULTI_FAMILY_SEVERITY_SCALE", ""))
        if parsed:
            return parsed
        if self.profile == "operational_focus":
            return {"recon": 0.8, "service": 0.6, "network": 1.25, "credential": 1.1, "exfil": 1.05}
        return {}

    def _family_score_scale(self) -> dict[str, float]:
        parsed = _parse_family_map(os.getenv("HOLMES_MAGIC_MULTI_FAMILY_SCORE_SCALE", ""))
        if parsed:
            return parsed
        if self.profile == "operational_focus":
            return {"recon": 0.9, "service": 0.75, "network": 1.15, "credential": 1.1, "exfil": 1.0}
        return {}

    def generate(
        self,
        *,
        event: Event,
        node_info: dict[str, str],
    ) -> list[AnomalyResult]:
        merged: list[AnomalyResult] = []
        seen: set[tuple[str, str, str, str]] = set()
        for family, provider in self.providers.items():
            max_matches = int(self.family_max_matches.get(family, 0))
            severity_scale = float(self.family_severity_scale.get(family, 1.0))
            score_scale = float(self.family_score_scale.get(family, 1.0))
            self._emitted_by_family_total.setdefault(family, 0)
            if max_matches > 0 and self._emitted_by_family_total[family] >= max_matches:
                continue
            for result in provider.generate(event=event, node_info=node_info):
                heuristic_family = _HEURISTIC_TO_FAMILY.get(str(result.metadata.get("heuristic") or "").strip().lower())
                if heuristic_family and family != heuristic_family:
                    continue
                if max_matches > 0 and self._emitted_by_family_total[family] >= max_matches:
                    continue
                metadata = dict(result.metadata)
                metadata["magic_family"] = family
                dedup_key = (
                    str(result.synthetic_rule_id),
                    str(metadata.get("heuristic") or ""),
                    str(result.subject_entity or ""),
                    str(result.object_entity or ""),
                )
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)
                self._emitted_by_family_total[family] += 1
                merged.append(
                    AnomalyResult(
                        source=result.source,
                        anomaly_id=result.anomaly_id,
                        synthetic_rule_id=result.synthetic_rule_id,
                        stage=result.stage,
                        severity=min(10.0, float(result.severity) * severity_scale),
                        anomaly_score=float(result.anomaly_score) * score_scale,
                        subject_entity=result.subject_entity,
                        object_entity=result.object_entity,
                        entities=list(result.entities),
                        bindings=dict(result.bindings),
                        metadata=metadata,
                        event_ids=list(result.event_ids),
                    )
                )
        return merged
