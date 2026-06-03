# HOLMES Detection Result Summary

작성 기준: 2026-05-22  
대상: DARPA Engagement 3 TC audit logs under `/home/yoonkeun/datasets/Engagement3/data`

이 문서는 포스터/논문 Result 섹션에 넣기 위한 탐지 성능 요약이다. 시각화 산출물이 아니라, GT 비교 결과와 F1 계열 수치를 정리한다.

## What Was Done

HOLMES를 DARPA E3 full-summary 평가에 맞게 보강했다.

- THEIA, TRACE, FiveDirections, CADETS E3 run을 최신 rules/normalizer/matcher 기준으로 재실행했다.
- 분할 archive는 개별 part만 보지 않고, 같은 TA1의 full audit log로 합쳐 평가하는 경로를 추가했다.
- `compare_holmes_gt_json.py`로 run output과 `configs/darpa_e3_ground_truth.json`을 비교했다.
- `scripts/evaluate_detection_metrics.py`로 scenario/stage/entity 단위 precision, recall, F1을 산출했다.
- ClearScope는 GT 항목과 rules는 추가했지만, full canonical/run이 아직 진행 중이라 아래 aggregate에서는 제외했다.

## Metric Definitions

### GT Scenario Coverage F1

GT scenario가 `matched`인지 보는 coverage 중심 지표다.

```text
TP = matched GT scenarios
FN = partial or missing GT scenarios
FP = not modeled at scenario-universe level
```

현재 completed datasets에서는 모든 GT scenario가 matched라 coverage F1은 1.00이다. 이 값은 "GT 공격 시나리오를 커버했는가"에 대한 지표다.

### Alert-Penalized Strict F1

Alert 수까지 벌점으로 넣는 보수적 지표다.

```text
TP = matched GT scenarios
FP = total emitted alerts - GT matched best-alert IDs
FN = non-matched GT scenarios
```

이 지표는 campaign aggregate/supporting alert가 여러 개 나오면 FP가 증가한다. 즉 탐지 coverage가 좋아도 alert precision이 낮으면 F1이 낮아진다.

### Stage Micro F1

GT required stages와 best alert stage hits를 micro-average로 비교한다.

```text
TP = matched stages
FP = detected extra stages
FN = missed required stages
```

### Entity Metrics

GT required entity token이 alert entity에 포함되는지 비교한다. 현재 alert는 provenance entity를 많이 담기 때문에 entity precision/F1은 낮게 나오며, entity recall이 더 의미 있는 지표다.

## Latest Completed Results

| Dataset | Run directory | Events | Matches | Alerts | GT scenarios | Matched | Coverage F1 | Alert-penalized F1 | Stage F1 | Entity recall |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| TRACE | `tmp/engagement3_trace_e3_attack_day1_fixed_full_summary_v2` | 21,914,150 | 126,907 | 4 | 4 | 4 | 1.000 | 0.727 | 0.710 | 1.000 |
| THEIA | `tmp/theia_canonical_full_summary_rules_v26_no_runtime_edge_objects_event_flags_profile_clean` | 4,812,909 | 9,690 | 4 | 1 | 1 | 1.000 | 0.400 | 1.000 | 1.000 |
| FiveDirections | `tmp/engagement3_fivedirections_e3_full_summary_v2` | 30,402,585 | 25,145 | 4 | 3 | 3 | 1.000 | 0.667 | 0.750 | 1.000 |
| CADETS | `tmp/engagement3_cadets_e3_full_summary_v2` | 13,880,763 | 30,376 | 4 | 1 | 1 | 1.000 | 0.400 | 0.800 | 1.000 |

## Aggregate Over Completed Datasets

Completed datasets: TRACE, THEIA, FiveDirections, CADETS.

| Metric | Value |
|---|---:|
| Total events processed | 71,010,407 |
| Total matches | 192,118 |
| Total primary alerts | 16 |
| GT scenarios | 9 |
| Matched GT scenarios | 9 |
| Missing/partial GT scenarios | 0 |
| GT scenario coverage F1 | 1.000 |
| Stage micro precision | 0.619 |
| Stage micro recall | 1.000 |
| Stage micro F1 | 0.765 |
| Entity micro precision | 0.018 |
| Entity micro recall | 1.000 |
| Entity micro F1 | 0.036 |
| Alert-penalized strict precision | 0.562 |
| Alert-penalized strict recall | 1.000 |
| Alert-penalized strict F1 | 0.720 |
| Related-alert precision proxy | 0.812 |
| Related-alert recall proxy | 1.000 |
| Related-alert F1 proxy | 0.897 |

## Interpretation

The main positive result is GT scenario coverage: across the completed E3 datasets, HOLMES matched all currently encoded GT scenarios.

```text
9 / 9 GT scenarios matched
GT scenario coverage F1 = 1.00
```

Stage reconstruction is also usable but not perfect:

```text
Stage micro F1 = 0.765
Stage recall = 1.00
```

This means HOLMES did not miss required GT stages in the completed runs, but some alerts include additional stages. That lowers stage precision.

Entity recall is perfect on the encoded GT tokens:

```text
Entity recall = 1.00
```

Entity precision/F1 is low because alerts intentionally retain broad provenance evidence. This should not be used as the headline metric unless entity export is narrowed.

Alert-penalized F1 is lower than coverage F1:

```text
TRACE: 0.727
THEIA: 0.400
FiveDirections: 0.667
CADETS: 0.400
Aggregate strict alert-penalized F1: 0.720
```

This is expected because the metric treats extra supporting/campaign alerts as false positives. It measures alert compactness, not only attack coverage.

## Poster-Ready Result Text

Suggested wording:

```text
HOLMES was evaluated on completed DARPA E3 TA1 audit logs from TRACE, THEIA, FiveDirections, and CADETS. Across 71.0M processed events and 9 encoded ground-truth attack scenarios, HOLMES matched all GT scenarios (scenario coverage F1 = 1.00). Stage-level reconstruction achieved 0.765 micro-F1 with 1.00 recall, indicating that required attack stages were recovered while some alerts contained additional stage evidence. A stricter alert-penalized metric, which counts extra emitted alerts as false positives, produced dataset-level F1 scores from 0.40 to 0.73, showing remaining room for alert compaction and precision improvement.
```

Short table for poster:

| Dataset | Events | GT matched | Coverage F1 | Stage F1 | Alert-penalized F1 |
|---|---:|---:|---:|---:|---:|
| TRACE | 21.9M | 4/4 | 1.00 | 0.71 | 0.73 |
| THEIA | 4.8M | 1/1 | 1.00 | 1.00 | 0.40 |
| FiveDirections | 30.4M | 3/3 | 1.00 | 0.75 | 0.67 |
| CADETS | 13.9M | 1/1 | 1.00 | 0.80 | 0.40 |
| Aggregate | 71.0M | 9/9 | 1.00 | 0.765 | 0.72 |

## Caveats

- ClearScope is not included yet because the full run/GT comparison is still pending.
- Coverage F1 and alert-penalized F1 answer different questions. Do not mix them in the same sentence without defining them.
- Entity precision is not a strong headline metric in the current output format because campaign alerts retain many provenance entities.
- Latest run directories should be used. Older TRACE/THEIA partial runs report much lower F1 and should not be mixed with the current results.

## Reproduction Commands

Regenerate per-run detection metrics:

```bash
cd /home/yoonkeun/SIGMA/HOLMES

python scripts/evaluate_detection_metrics.py \
  --comparison tmp/engagement3_trace_e3_attack_day1_fixed_full_summary_v2/gt_json_comparison.json \
  --run-dir tmp/engagement3_trace_e3_attack_day1_fixed_full_summary_v2

python scripts/evaluate_detection_metrics.py \
  --comparison tmp/theia_canonical_full_summary_rules_v26_no_runtime_edge_objects_event_flags_profile_clean/gt_json_comparison.json \
  --run-dir tmp/theia_canonical_full_summary_rules_v26_no_runtime_edge_objects_event_flags_profile_clean

python scripts/evaluate_detection_metrics.py \
  --comparison tmp/engagement3_fivedirections_e3_full_summary_v2/gt_json_comparison.json \
  --run-dir tmp/engagement3_fivedirections_e3_full_summary_v2

python scripts/evaluate_detection_metrics.py \
  --comparison tmp/engagement3_cadets_e3_full_summary_v2/gt_json_comparison.json \
  --run-dir tmp/engagement3_cadets_e3_full_summary_v2
```
