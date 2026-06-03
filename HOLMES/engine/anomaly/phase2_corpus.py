from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
from typing import Any, Iterable, Iterator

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


@dataclass(slots=True)
class Phase2CorpusRow:
    match_id: str
    baseline_key: str
    heuristic: str
    magic_family: str
    synthetic_rule_id: str
    stage: str
    severity: float
    anomaly_score: float
    feature_vector: list[float]
    event_ids: list[str]
    entities: list[str]


def _row_from_match(match: dict[str, Any]) -> Phase2CorpusRow | None:
    rule_id = str(match.get("rule_id") or "")
    if not rule_id.startswith("MAGIC_"):
        return None
    metadata = dict(match.get("metadata") or {})
    baseline_key = str(metadata.get("local_subgraph_baseline_key") or "").strip()
    feature_vector = metadata.get("local_subgraph_feature_vector")
    if not baseline_key or not isinstance(feature_vector, list) or not feature_vector:
        return None
    try:
        vector = [float(value) for value in feature_vector]
    except (TypeError, ValueError):
        return None
    heuristic = str(metadata.get("heuristic") or "")
    magic_family = str(metadata.get("magic_family") or "").strip() or _HEURISTIC_TO_FAMILY.get(heuristic, "unclassified")
    return Phase2CorpusRow(
        match_id=str(match.get("match_id") or ""),
        baseline_key=baseline_key,
        heuristic=heuristic,
        magic_family=magic_family,
        synthetic_rule_id=rule_id,
        stage=str(metadata.get("synthetic_stage") or metadata.get("heuristic_stage_seed") or ""),
        severity=float(metadata.get("synthetic_severity") or 0.0),
        anomaly_score=float(metadata.get("anomaly_score") or 0.0),
        feature_vector=vector,
        event_ids=[str(value) for value in match.get("event_ids") or []],
        entities=[str(value) for value in match.get("entities") or []],
    )


def iter_phase2_corpus_rows(matches: Iterable[dict[str, Any]]) -> Iterator[Phase2CorpusRow]:
    for match in matches:
        row = _row_from_match(match)
        if row is not None:
            yield row


def build_phase2_corpus_report(rows: Iterable[Phase2CorpusRow]) -> dict[str, Any]:
    by_family: Counter[str] = Counter()
    by_rule_id: Counter[str] = Counter()
    total = 0
    for row in rows:
        total += 1
        by_family[row.magic_family] += 1
        by_rule_id[row.synthetic_rule_id] += 1
    return {
        "rows": total,
        "by_family": dict(sorted(by_family.items())),
        "by_rule_id": dict(sorted(by_rule_id.items())),
    }


def corpus_row_to_dict(row: Phase2CorpusRow) -> dict[str, Any]:
    return asdict(row)
