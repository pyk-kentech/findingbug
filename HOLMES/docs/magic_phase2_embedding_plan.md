# MAGIC Phase 2

## Goal

2차 목표는 현재의 `heuristic + warmstart bank`를 넘어, learned representation 기반 anomaly source를 붙이는 것이다.

즉:

- 지금:
  - heuristic candidate
  - local-subgraph engineered feature
  - KNN-like benign bank distance
- 2차:
  - process/local graph corpus
  - learned embedding
  - embedding-space outlier scoring


## Why Phase 2 Exists

현재 1차 이식은 운영 가능한 baseline을 만들었지만, 아래 한계가 남아 있다.

- seed bank / slice mismatch에 민감
- family heuristic 확장 비용이 큼
- `alert 2/3` 같은 blind spot을 feature engineering으로만 메우기 어려움

따라서 2차는 새 heuristic를 계속 늘리는 대신, representation을 일반화하는 쪽으로 간다.


## Phase 2 Deliverables

1. phase2 corpus export
2. training/eval split contract
3. embedding trainer skeleton
4. online inference adapter
5. synthetic match bridge


## Current Baseline

현재 `phase2 hybrid` 기준안은 아래 설정이다.
다만 이 경로는 운영 baseline이 아니라 연구/비교 전용이다.

- mode: `HOLMES_MAGIC_MODE=phase2_embedding`
- model:
  - `/home/yoonkeun/SIGMA/HOLMES/tmp/magic_phase2_models/operational_focus_v6_phase2_centroid.json`
- family gate:
  - `HOLMES_MAGIC_PHASE2_MIN_NORMALIZED_DISTANCE=1.05`
  - `HOLMES_MAGIC_PHASE2_MIN_NORMALIZED_DISTANCE_BY_FAMILY='network=0.95,service=0.95,recon=1.05,credential=1.0,exfil=1.0'`
- bypass:
  - `HOLMES_MAGIC_PHASE2_BYPASS_FAMILIES='network'`
- dedup:
  - `HOLMES_MAGIC_DEDUP_MODE_BY_FAMILY='network=object_only,credential=object_only'`

이 기준은 `5M` 재평가에서 `scenario-m1000`의 synthetic overlap을

- `62` (`credential 31 + network 31`)
- -> `10` (`credential 5 + network 5`)

로 낮추면서 alert 수는 유지한 설정이다.

권장 실행 경로:

```bash
/home/yoonkeun/SIGMA/HOLMES/scripts/run_magic_phase2_hybrid.sh
```

다음 coverage 확장 설계:

- [magic_exfil_family_design.md](/home/yoonkeun/SIGMA/HOLMES/docs/magic_exfil_family_design.md:1)

현재 상태:

- online code path는 `exfil` family를 인식한다
- 하지만 기존 `operational_focus_v6_phase2_centroid.json`은 `exfil` family stats가 없을 수 있다
- 따라서 실제 재평가는 seed bank refresh -> corpus export -> model retrain 이후에 의미가 있다


## Data Contract

학습 코퍼스는 최소 아래 필드를 가져야 한다.

- `baseline_key`
- `heuristic`
- `magic_family`
- `synthetic_rule_id`
- `stage`
- `severity`
- `anomaly_score`
- `feature_vector`
- `event_ids`
- `entities`

이 contract는:

- [phase2_corpus.py](/home/yoonkeun/SIGMA/HOLMES/engine/anomaly/phase2_corpus.py:1)
- [export_magic_phase2_corpus.py](/home/yoonkeun/SIGMA/HOLMES/scripts/export_magic_phase2_corpus.py:1)

에 맞춰 고정한다.
