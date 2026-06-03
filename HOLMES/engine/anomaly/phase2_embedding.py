from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import math
from pathlib import Path
from typing import Any

from .phase2_corpus import Phase2CorpusRow


@dataclass(slots=True)
class Phase2FamilyStats:
    count: int
    centroid: list[float]
    radius_p95: float
    radius_max: float


@dataclass(slots=True)
class Phase2EmbeddingModel:
    version: str
    rows: int
    input_dim: int
    projected_dim: int
    projection_indices: list[int]
    feature_means: list[float]
    feature_stds: list[float]
    family_stats: dict[str, Phase2FamilyStats]


def _mean(values: list[float]) -> float:
    if not values:
        return 0.0
    return sum(values) / float(len(values))


def _std(values: list[float], *, mean_value: float) -> float:
    if not values:
        return 1.0
    variance = sum((value - mean_value) ** 2 for value in values) / float(len(values))
    out = math.sqrt(max(variance, 0.0))
    return out if out > 1e-9 else 1.0


def _l2_distance(left: list[float], right: list[float]) -> float:
    return math.sqrt(sum((float(a) - float(b)) ** 2 for a, b in zip(left, right)))


def _percentile(sorted_values: list[float], q: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return float(sorted_values[0])
    q = min(1.0, max(0.0, float(q)))
    idx = q * float(len(sorted_values) - 1)
    lo = int(math.floor(idx))
    hi = int(math.ceil(idx))
    if lo == hi:
        return float(sorted_values[lo])
    frac = idx - float(lo)
    return float(sorted_values[lo] * (1.0 - frac) + sorted_values[hi] * frac)


def _project(vector: list[float], indices: list[int]) -> list[float]:
    return [float(vector[idx]) for idx in indices]


def _normalize(vector: list[float], means: list[float], stds: list[float]) -> list[float]:
    return [(float(value) - float(mean)) / float(std) for value, mean, std in zip(vector, means, stds)]


def train_phase2_embedding_model(rows: list[Phase2CorpusRow], *, projection_dim: int | None = None) -> Phase2EmbeddingModel:
    if not rows:
        raise ValueError("rows must not be empty")
    input_dim = len(rows[0].feature_vector)
    if input_dim <= 0:
        raise ValueError("feature vectors must not be empty")
    for row in rows:
        if len(row.feature_vector) != input_dim:
            raise ValueError("all feature vectors must have the same dimension")

    dim = input_dim if projection_dim is None else max(1, min(int(projection_dim), input_dim))
    feature_columns = [[float(row.feature_vector[idx]) for row in rows] for idx in range(input_dim)]
    feature_means = [_mean(column) for column in feature_columns]
    feature_stds = [_std(column, mean_value=feature_means[idx]) for idx, column in enumerate(feature_columns)]

    normalized_rows = [_normalize(list(row.feature_vector), feature_means, feature_stds) for row in rows]
    variances = []
    for idx in range(input_dim):
        col = [vector[idx] for vector in normalized_rows]
        center = _mean(col)
        variances.append((_mean([(value - center) ** 2 for value in col]), idx))
    projection_indices = [idx for _var, idx in sorted(variances, key=lambda item: (-item[0], item[1]))[:dim]]

    projected_by_family: dict[str, list[list[float]]] = {}
    for row, norm_vector in zip(rows, normalized_rows):
        projected_by_family.setdefault(row.magic_family, []).append(_project(norm_vector, projection_indices))

    family_stats: dict[str, Phase2FamilyStats] = {}
    for family, vectors in projected_by_family.items():
        centroid = [sum(vector[idx] for vector in vectors) / float(len(vectors)) for idx in range(dim)]
        distances = sorted(_l2_distance(vector, centroid) for vector in vectors)
        family_stats[family] = Phase2FamilyStats(
            count=len(vectors),
            centroid=centroid,
            radius_p95=_percentile(distances, 0.95),
            radius_max=distances[-1] if distances else 0.0,
        )

    return Phase2EmbeddingModel(
        version="phase2-centroid-v1",
        rows=len(rows),
        input_dim=input_dim,
        projected_dim=dim,
        projection_indices=projection_indices,
        feature_means=feature_means,
        feature_stds=feature_stds,
        family_stats=family_stats,
    )


def score_phase2_embedding_row(model: Phase2EmbeddingModel, row: Phase2CorpusRow) -> dict[str, Any]:
    if len(row.feature_vector) != model.input_dim:
        raise ValueError("row feature vector dimension mismatch")
    normalized = _normalize(list(row.feature_vector), model.feature_means, model.feature_stds)
    projected = _project(normalized, model.projection_indices)
    family_stats = model.family_stats.get(row.magic_family)
    if family_stats is None:
        raise KeyError(f"unknown family: {row.magic_family}")
    distance = _l2_distance(projected, family_stats.centroid)
    radius = family_stats.radius_p95 if family_stats.radius_p95 > 0.0 else max(family_stats.radius_max, 1.0)
    return {
        "magic_family": row.magic_family,
        "distance": distance,
        "radius_p95": family_stats.radius_p95,
        "radius_max": family_stats.radius_max,
        "normalized_distance": distance / radius if radius > 0.0 else distance,
        "projected_dim": model.projected_dim,
    }


def save_phase2_embedding_model(model: Phase2EmbeddingModel, path: str | Path) -> None:
    payload = asdict(model)
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def load_phase2_embedding_model(path: str | Path) -> Phase2EmbeddingModel:
    payload = json.loads(Path(path).read_text())
    family_stats = {family: Phase2FamilyStats(**stats) for family, stats in dict(payload.get("family_stats") or {}).items()}
    return Phase2EmbeddingModel(
        version=str(payload.get("version") or "phase2-centroid-v1"),
        rows=int(payload.get("rows") or 0),
        input_dim=int(payload.get("input_dim") or 0),
        projected_dim=int(payload.get("projected_dim") or 0),
        projection_indices=[int(value) for value in payload.get("projection_indices") or []],
        feature_means=[float(value) for value in payload.get("feature_means") or []],
        feature_stds=[float(value) for value in payload.get("feature_stds") or []],
        family_stats=family_stats,
    )
