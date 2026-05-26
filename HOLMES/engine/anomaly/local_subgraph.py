from __future__ import annotations

from collections import defaultdict
import json
import math
import os
from pathlib import Path, PurePosixPath

from engine.core.graph import ProvenanceGraph
from engine.io.events import Event

from .heuristic import HeuristicAnomalyProvider
from .types import AnomalyResult


def _looks_like_guid(value: str) -> bool:
    raw = str(value or "").strip().lower()
    if len(raw) != 36:
        return False
    parts = raw.split("-")
    if [len(part) for part in parts] != [8, 4, 4, 4, 12]:
        return False
    try:
        int(raw.replace("-", ""), 16)
    except ValueError:
        return False
    return True


def _l2(left: list[float], right: list[float]) -> float:
    return math.sqrt(sum((float(a) - float(b)) ** 2 for a, b in zip(left, right)))


def _mean_vector(rows: list[list[float]]) -> list[float]:
    if not rows:
        return []
    dim = len(rows[0])
    return [sum(row[idx] for row in rows) / float(len(rows)) for idx in range(dim)]


def _normalized_family(name: str) -> str:
    raw = str(name or "").strip().lower().replace(".exe", "")
    if _looks_like_guid(raw):
        return "proc_guid"
    if raw in {"bash", "sh", "zsh", "dash"}:
        return "sh"
    if raw in {"python", "python2", "python3", "perl", "ruby", "node"}:
        return "script_runtime"
    return raw or "unknown"


def _normalize_baseline_key(value: str) -> str:
    parts = [part.strip().lower() for part in str(value or "").split("|")]
    if len(parts) >= 2 and parts[0] in {"external_transfer", "burst_external_transfer"} and parts[1] == "internal_recon":
        # Exfil-attempt rows are intentionally down-staged for GT alignment, but they should
        # still share the same benign bank / phase2 family centroid as high-confidence exfil rows.
        parts[1] = "exfiltration"
    if len(parts) >= 4:
        parts[3] = _normalized_family(parts[3])
    return "|".join(parts)


class LocalSubgraphAnomalyProvider:
    """Candidate-only local scorer with a rolling benign baseline."""

    _DEFAULT_BASELINES = {
        "browser_to_shell": [0.30, 0.25, 0.18, 0.02, 0.45, 0.20, 0.92],
        "credential_file_access": [0.18, 0.12, 0.22, 0.18, 0.80, 0.10, 0.30],
        "generic_sensitive_file_access": [0.14, 0.10, 0.18, 0.10, 0.55, 0.08, 0.28],
        "service_to_shell": [0.20, 0.15, 0.18, 0.04, 0.35, 0.15, 0.88],
        "rare_external_connect": [0.16, 0.12, 0.18, 0.10, 0.30, 0.80, 0.90],
        "shell_external_connect": [0.18, 0.14, 0.18, 0.10, 0.32, 0.82, 0.92],
        "transfer_external_connect": [0.20, 0.12, 0.18, 0.30, 0.40, 0.80, 0.95],
        "external_transfer": [0.20, 0.12, 0.18, 0.30, 0.40, 0.80, 0.95],
        "burst_external_transfer": [0.22, 0.12, 0.20, 0.36, 0.42, 0.85, 0.97],
    }

    def __init__(
        self,
        *,
        graph: ProvenanceGraph,
        warmstart_path: str | Path | None = None,
        benign_seed_log_path: str | Path | None = None,
        strict_key_gate: bool | None = None,
        min_score_override: float | None = None,
        min_distance_override: float | None = None,
    ) -> None:
        self.graph = graph
        self.candidate_provider = HeuristicAnomalyProvider()
        self.min_score = float(min_score_override) if min_score_override is not None else self._float_env("HOLMES_MAGIC_LOCAL_SUBGRAPH_MIN_SCORE", 1.0)
        self.min_distance = float(min_distance_override) if min_distance_override is not None else self._float_env("HOLMES_MAGIC_LOCAL_SUBGRAPH_MIN_DISTANCE", 0.1)
        self.k = max(1, int(self._float_env("HOLMES_MAGIC_LOCAL_SUBGRAPH_K", 3)))
        strict_raw = os.getenv("HOLMES_MAGIC_LOCAL_SUBGRAPH_WARMSTART_STRICT_KEYS", "").strip().lower()
        env_strict = strict_raw not in {"", "0", "false", "no", "off"}
        self.strict_key_gate = bool(strict_key_gate) if strict_key_gate is not None else env_strict
        warmstart_path_raw = str(warmstart_path).strip() if warmstart_path is not None else os.getenv("HOLMES_MAGIC_LOCAL_SUBGRAPH_WARMSTART_JSONL", "").strip()
        benign_seed_log_raw = str(benign_seed_log_path).strip() if benign_seed_log_path is not None else os.getenv("HOLMES_MAGIC_LOCAL_SUBGRAPH_BENIGN_SEED_LOG", "").strip()
        self.benign_seed_log_path = Path(benign_seed_log_raw) if benign_seed_log_raw else None
        if self.benign_seed_log_path is not None:
            self.benign_seed_log_path.parent.mkdir(parents=True, exist_ok=True)
            self.benign_seed_log_path.write_text("", encoding="utf-8")
        self._warmstart_vectors_by_key: dict[str, list[list[float]]] = defaultdict(list)
        self._warmstart_allowed_keys: set[str] = set()
        if warmstart_path_raw:
            self._load_warmstart(Path(warmstart_path_raw))

    @staticmethod
    def _float_env(name: str, default: float) -> float:
        raw = os.getenv(name, "").strip()
        if not raw:
            return default
        try:
            return float(raw)
        except ValueError:
            return default

    def _load_warmstart(self, path: Path) -> None:
        if not path.exists():
            return
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                try:
                    payload = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(payload, dict):
                    continue
                key = str(payload.get("baseline_key") or (payload.get("metadata") or {}).get("local_subgraph_baseline_key") or "").strip()
                feature_vector = payload.get("feature_vector")
                if feature_vector is None and isinstance(payload.get("metadata"), dict):
                    feature_vector = payload["metadata"].get("local_subgraph_feature_vector")
                if not key or not isinstance(feature_vector, list) or not feature_vector:
                    continue
                try:
                    vector = [float(value) for value in feature_vector]
                except (TypeError, ValueError):
                    continue
                normalized_key = _normalize_baseline_key(key)
                self._warmstart_allowed_keys.add(normalized_key)
                self._warmstart_vectors_by_key[normalized_key].append(vector)

    def _heuristic_key(self, result: AnomalyResult) -> str:
        return str(result.metadata.get("heuristic") or "").strip().lower()

    def _subject_image_family(self, event: Event) -> str:
        raw = dict(event.raw or {})
        for key in ("Image", "image", "ParentImage", "ProcessName"):
            value = str(raw.get(key) or "").strip().lower()
            if value:
                family = _normalized_family(PurePosixPath(value).name)
                if family != "unknown":
                    return family
        if event.subject and ":" in event.subject:
            family = _normalized_family(event.subject.split(":", 1)[1])
            if family != "unknown":
                return family
        return "unknown"

    def _process_family(self, event: Event, result: AnomalyResult) -> str:
        heuristic = self._heuristic_key(result)
        object_text = str(event.object or "").lower()
        if heuristic == "browser_to_shell":
            return "browser"
        if heuristic == "credential_file_access":
            return "credential"
        if heuristic in {"generic_sensitive_file_access"}:
            return "script"
        if heuristic == "service_to_shell":
            return "service"
        if heuristic in {"external_transfer", "burst_external_transfer"}:
            return "transfer"
        if heuristic in {"rare_external_connect", "shell_external_connect", "transfer_external_connect"}:
            return "network"
        if object_text.startswith("ip:"):
            return "network"
        return "other"

    def _baseline_heuristic_key(self, result: AnomalyResult) -> str:
        heuristic = self._heuristic_key(result)
        if heuristic in {"shell_external_connect", "transfer_external_connect", "generic_external_connect"}:
            return "rare_external_connect"
        return heuristic

    def _baseline_subject_image_family(self, event: Event, result: AnomalyResult) -> str:
        heuristic = self._heuristic_key(result)
        subject_family = self._subject_image_family(event)
        if heuristic in {"rare_external_connect", "shell_external_connect", "transfer_external_connect", "generic_external_connect"}:
            if subject_family in {"unknown", "proc_guid", "sshd"}:
                return "proc_guid"
        return subject_family

    def _stage_slug(self, result: AnomalyResult) -> str:
        return str(result.stage or result.metadata.get("heuristic_stage_seed") or "").strip().lower().replace(" ", "_")

    def _baseline_partition_key(self, event: Event, result: AnomalyResult) -> str:
        return _normalize_baseline_key(
            "|".join(
                [
                    self._baseline_heuristic_key(result),
                    self._stage_slug(result),
                    self._process_family(event, result),
                    self._baseline_subject_image_family(event, result),
                ]
            )
        )

    def _feature_vector(self, event: Event, result: AnomalyResult, node_info: dict[str, str]) -> list[float]:
        del node_info
        raw = dict(event.raw or {})
        subject_family = self._subject_image_family(event)
        object_text = str(event.object or "").lower()
        command = " ".join(
            str(raw.get(key) or "").lower() for key in ("CommandLine", "TargetCommandLine", "cmdline") if raw.get(key)
        )
        feature_vector = [
            1.0 if subject_family in {"firefox", "chrome", "chromium"} else 0.1,
            1.0 if "bash" in command or "sh " in command or object_text.startswith("proc:") else 0.1,
            1.0 if object_text.startswith("file:") else 0.1,
            1.0 if object_text.startswith("ip:") else 0.1,
            min(1.0, float(event.bytes_transferred or 0) / 100000.0),
            1.0 if "shadow" in object_text or "sudoers" in object_text else 0.1,
            min(1.0, float(result.anomaly_score) / 2.0),
        ]
        return [round(value, 4) for value in feature_vector]

    def _score_feature_vector(self, baseline_key: str, feature_vector: list[float]) -> tuple[float, float]:
        if baseline_key in self._warmstart_vectors_by_key:
            rows = self._warmstart_vectors_by_key[baseline_key]
            centroid = _mean_vector(rows)
        else:
            heuristic = baseline_key.split("|", 1)[0]
            centroid = list(self._DEFAULT_BASELINES.get(heuristic, [0.2] * len(feature_vector)))
        distance = _l2(feature_vector, centroid)
        local_score = distance + 1.0
        return local_score, distance

    def _log_benign_seed(self, baseline_key: str, feature_vector: list[float], result: AnomalyResult) -> None:
        if self.benign_seed_log_path is None:
            return
        payload = {
            "baseline_key": baseline_key,
            "feature_vector": feature_vector,
            "heuristic": self._heuristic_key(result),
            "stage": result.stage,
            "metadata": {
                "local_subgraph_baseline_key": baseline_key,
                "local_subgraph_feature_vector": feature_vector,
                "local_subgraph_process_family": baseline_key.split("|")[2] if baseline_key.count("|") >= 2 else "",
                "local_subgraph_subject_image_family": baseline_key.split("|")[3] if baseline_key.count("|") >= 3 else "",
            },
        }
        with self.benign_seed_log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, ensure_ascii=True) + "\n")

    def generate(
        self,
        *,
        event: Event,
        node_info: dict[str, str],
    ) -> list[AnomalyResult]:
        candidates = self.candidate_provider.generate(event=event, node_info=node_info)
        accepted: list[AnomalyResult] = []
        for result in candidates:
            heuristic_key = self._baseline_partition_key(event, result)
            feature_vector = self._feature_vector(event, result, node_info)
            self._log_benign_seed(heuristic_key, feature_vector, result)
            if self.strict_key_gate and self._warmstart_allowed_keys and heuristic_key not in self._warmstart_allowed_keys:
                continue
            local_score, distance = self._score_feature_vector(heuristic_key, feature_vector)
            if local_score < self.min_score or distance < self.min_distance:
                continue
            metadata = dict(result.metadata)
            metadata.update(
                {
                    "source": "magic",
                    "synthetic": True,
                    "heuristic_stage_seed": result.stage,
                    "local_subgraph_baseline_key": heuristic_key,
                    "local_subgraph_feature_vector": feature_vector,
                    "local_subgraph_score": round(local_score, 4),
                    "local_subgraph_distance": round(distance, 4),
                    "local_subgraph_process_family": heuristic_key.split("|")[2] if heuristic_key.count("|") >= 2 else "",
                    "local_subgraph_subject_image_family": heuristic_key.split("|")[3] if heuristic_key.count("|") >= 3 else "",
                }
            )
            accepted.append(
                AnomalyResult(
                    source=result.source,
                    anomaly_id=result.anomaly_id,
                    synthetic_rule_id=result.synthetic_rule_id,
                    stage=result.stage,
                    severity=min(10.0, float(result.severity) + min(2.0, local_score - float(result.anomaly_score))),
                    anomaly_score=local_score,
                    subject_entity=result.subject_entity,
                    object_entity=result.object_entity,
                    entities=list(result.entities),
                    bindings=dict(result.bindings),
                    metadata=metadata,
                    event_ids=list(result.event_ids),
                )
            )
        return accepted
