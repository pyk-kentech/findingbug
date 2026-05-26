# 기존 공격 탐지 평가 보고서

작성 기준: 2026-05-21  
대상 프로젝트: `/home/yoonkeun/SIGMA/HOLMES`  
목적: 현재 코드가 아직 "다음 공격 예측"까지 구현한 상태는 아니므로, 먼저 **기존 공격 탐지 성능**을 정량 평가하기 위한 기준과 현재 산출 수치를 정리한다.

---

## 1. 무엇을 했는가

기존 HOLMES run 결과와 ground-truth comparison 결과를 이용해 탐지 성능 metric을 계산하는 후처리 스크립트를 추가했다.

추가 파일:

- `scripts/evaluate_detection_metrics.py`
- `tests/test_evaluate_detection_metrics.py`

입력:

- `<run-dir>/gt_json_comparison.json`
- `<run-dir>/alerts.jsonl`
- `<run-dir>/aux_alerts.jsonl`

출력:

- `<run-dir>/detection_metrics.json`

실행 예:

```bash
python scripts/evaluate_detection_metrics.py \
  --comparison tmp/engagement3_trace_e3_attack_day1_full_summary/gt_json_comparison.json \
  --run-dir tmp/engagement3_trace_e3_attack_day1_full_summary
```

검증:

```bash
pytest -q tests/test_evaluate_detection_metrics.py
```

검증 결과:

```text
1 passed
```

---

## 2. 왜 이 평가가 필요한가

이 프로젝트의 최종 목표는 감지된 공격 evidence를 기반으로 다음 공격 단계를 예측하는 것이다. 하지만 현재 구현과 산출물은 아직 **기존 공격 탐지 및 stage reconstruction** 중심이다.

따라서 포스터 Result에서는 다음 공격 예측 성능을 말하기 전에, 현재 시스템이 기존 공격을 얼마나 잘 탐지하는지 먼저 보여줘야 한다.

현재 평가의 핵심 질문:

1. GT 공격 scenario를 alert가 잡았는가?
2. GT의 공격 stage를 얼마나 복원했는가?
3. GT entity evidence를 얼마나 포함했는가?
4. matched와 partial을 어떻게 해석할 것인가?

---

## 3. 평가 단위

### 3.1 Scenario-level Detection

GT scenario 단위로 탐지 여부를 평가한다.

`gt_json_comparison.json`의 scenario status를 사용한다.

- `matched`: required stage와 required entity가 모두 충족됨
- `partial`: stage 또는 entity 일부만 충족됨
- `missing`: 관련 alert가 없음

두 가지 기준을 함께 계산한다.

| 기준 | TP 처리 | 의미 |
|---|---|---|
| strict | `matched`만 TP | 보수적 평가 |
| relaxed | `matched`, `partial`을 TP | 공격 관련 evidence를 일부라도 잡았는지 평가 |

strict와 relaxed를 둘 다 내는 이유는, DARPA TC 로그에서 일부 GT entity가 관측 불가능하거나 alert가 stage는 맞추지만 entity가 부족한 경우가 있기 때문이다.

### 3.2 Stage-level Detection

GT scenario의 required stages와 alert의 detected stages를 set으로 비교한다.

계산 방식:

- TP_stage = GT stage와 detected stage의 교집합 개수
- FP_stage = detected에는 있지만 GT에는 없는 stage 개수
- FN_stage = GT에는 있지만 detected하지 못한 stage 개수

이 지표가 포스터에서 가장 중요하다. 이 프로젝트는 단순 alert 발생이 아니라 APT stage progression을 복원하는 것이 핵심이기 때문이다.

### 3.3 Entity-level Detection

GT required entity token과 alert entity를 비교한다.

예:

- GT token: `firefox`
- alert entity: `artifact:firefox`
- hit 처리

주의:

현재 alert는 `core_entities`, `tainted_entities`, `root_entities`에 많은 provenance entity를 포함할 수 있다. 따라서 entity FP가 크게 잡히고 entity precision/F1이 낮게 나오는 경향이 있다.

해석:

- entity recall은 "중요 증거를 포함했는가"를 보는 데 유용하다.
- entity precision/F1은 현재 alert entity export 방식상 보조 지표로만 쓰는 것이 안전하다.

---

## 4. 계산 공식

공통 precision/recall/F1:

```text
Precision = TP / (TP + FP)
Recall    = TP / (TP + FN)
F1        = 2 * Precision * Recall / (Precision + Recall)
```

Scenario strict:

```text
TP = matched scenario 수
FP = 전체 alert 수 - strict TP에 사용된 alert 수
FN = 전체 GT scenario 수 - matched scenario 수
```

Scenario relaxed:

```text
TP = matched 또는 partial scenario 수
FP = 전체 alert 수 - relaxed TP에 사용된 alert 수
FN = 전체 GT scenario 수 - relaxed TP 수
```

Stage micro:

```text
TP = 모든 scenario에서 맞춘 stage 수 합
FP = 모든 scenario에서 불필요하게 나온 stage 수 합
FN = 모든 scenario에서 놓친 stage 수 합
```

Entity micro:

```text
TP = 모든 scenario에서 맞춘 required entity token 수 합
FP = alert에 포함된 entity 중 required token hit로 쓰이지 않은 수
FN = 놓친 required entity token 수
```

---

## 5. 현재 산출 수치

### 5.1 TRACE attack-day summary run

Run:

```text
tmp/engagement3_trace_e3_attack_day1_full_summary
```

Metric file:

```text
tmp/engagement3_trace_e3_attack_day1_full_summary/detection_metrics.json
```

기본 수치:

| 항목 | 값 |
|---|---:|
| GT scenarios | 1 |
| total alerts | 4 |
| scenario status | partial 1 |
| stage status | partial 1 |
| entity status | matched 1 |

Scenario detection:

| 기준 | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| strict | 0 | 4 | 1 | 0.000 | 0.000 | 0.000 |
| relaxed | 1 | 3 | 0 | 0.250 | 1.000 | 0.400 |

Stage detection:

| TP | FP | FN | Precision | Recall | F1 |
|---:|---:|---:|---:|---:|---:|
| 1 | 3 | 1 | 0.250 | 0.500 | 0.333 |

Entity detection:

| TP | FP | FN | Precision | Recall | F1 |
|---:|---:|---:|---:|---:|---:|
| 2 | 78 | 0 | 0.025 | 1.000 | 0.049 |

해석:

- TRACE sample GT scenario는 완전 match는 아니고 partial이다.
- 중요한 entity(`/etc/shadow`, `128.55.12.10`)는 모두 포함했다.
- 그러나 stage는 Exfiltration을 놓쳐 stage recall이 0.5다.
- alert entity가 많이 포함되어 entity precision은 낮다.

포스터 표현:

```text
TRACE: Relaxed scenario F1 = 0.40, Stage F1 = 0.33, Entity Recall = 1.00
```

---

### 5.2 THEIA attack-day full-summary run

Run:

```text
tmp/theia_canonical_full_summary_rules_v18_prev_fast_profile_clean
```

Metric file:

```text
tmp/theia_canonical_full_summary_rules_v18_prev_fast_profile_clean/detection_metrics.json
```

기본 수치:

| 항목 | 값 |
|---|---:|
| GT scenarios | 1 |
| total alerts | 4 |
| scenario status | partial 1 |
| stage status | matched 1 |
| entity status | partial 1 |

Scenario detection:

| 기준 | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| strict | 0 | 4 | 1 | 0.000 | 0.000 | 0.000 |
| relaxed | 1 | 3 | 0 | 0.250 | 1.000 | 0.400 |

Stage detection:

| TP | FP | FN | Precision | Recall | F1 |
|---:|---:|---:|---:|---:|---:|
| 4 | 0 | 0 | 1.000 | 1.000 | 1.000 |

Entity detection:

| TP | FP | FN | Precision | Recall | F1 |
|---:|---:|---:|---:|---:|---:|
| 4 | 76 | 3 | 0.050 | 0.571 | 0.092 |

해석:

- THEIA는 stage 관점에서는 GT required stage를 모두 맞췄다.
- 하지만 entity token 일부가 부족해 scenario는 partial로 남았다.
- 즉 "공격 단계 복원"은 강하지만 "정확한 entity evidence"는 부족하다.

포스터 표현:

```text
THEIA: Relaxed scenario F1 = 0.40, Stage F1 = 1.00, Entity Recall = 0.57
```

---

### 5.3 FiveDirections full run

Run:

```text
tmp/engagement3_fivedirections_e3_full_summary_v2
```

Metric file:

```text
tmp/engagement3_fivedirections_e3_full_summary_v2/detection_metrics.json
```

기본 수치:

| 항목 | 값 |
|---|---:|
| GT scenarios | 3 |
| total alerts | 4 |
| scenario status | matched 3 |
| stage status | matched 3 |
| entity status | matched 3 |

Scenario detection:

| 기준 | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| strict | 3 | 3 | 0 | 0.500 | 1.000 | 0.667 |
| relaxed | 3 | 3 | 0 | 0.500 | 1.000 | 0.667 |

Stage detection:

| TP | FP | FN | Precision | Recall | F1 |
|---:|---:|---:|---:|---:|---:|
| 9 | 6 | 0 | 0.600 | 1.000 | 0.750 |

Entity detection:

| TP | FP | FN | Precision | Recall | F1 |
|---:|---:|---:|---:|---:|---:|
| 4 | 236 | 0 | 0.017 | 1.000 | 0.033 |

해석:

- FiveDirections는 strict 기준에서도 3개 GT scenario를 모두 matched로 잡았다.
- stage recall도 1.0으로 모든 required stage를 포함했다.
- stage precision은 0.6으로, GT에 없는 stage evidence도 함께 포함되었다.
- entity recall은 1.0이지만 alert entity 수가 많아 precision은 낮다.

포스터 표현:

```text
FiveDirections: Strict scenario F1 = 0.67, Stage F1 = 0.75, Stage Recall = 1.00
```

---

## 6. Result 표 추천

포스터에는 entity F1보다 scenario/stage 중심으로 표를 구성하는 것이 안전하다.

| Dataset | GT Scenarios | Alerts | Scenario F1 strict | Scenario F1 relaxed | Stage Precision | Stage Recall | Stage F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| TRACE attack-day sample | 1 | 4 | 0.00 | 0.40 | 0.25 | 0.50 | 0.33 |
| THEIA attack-day | 1 | 4 | 0.00 | 0.40 | 1.00 | 1.00 | 1.00 |
| FiveDirections full | 3 | 4 | 0.67 | 0.67 | 0.60 | 1.00 | 0.75 |

보조 표:

| Dataset | Entity Precision | Entity Recall | Entity F1 | 해석 |
|---|---:|---:|---:|---|
| TRACE | 0.025 | 1.000 | 0.049 | GT 핵심 entity는 잡았지만 alert entity가 많음 |
| THEIA | 0.050 | 0.571 | 0.092 | stage는 완전, 일부 GT entity 부족 |
| FiveDirections | 0.017 | 1.000 | 0.033 | GT entity는 포함, entity export가 넓음 |

---

## 7. 발표용 해석

현재 결과는 다음처럼 말하는 것이 가장 정확하다.

> 현재 시스템은 다음 공격 예측 단계까지 평가하지 않고, 먼저 기존 공격 탐지와 stage reconstruction을 평가하였다. FiveDirections에서는 strict scenario F1 0.67과 stage F1 0.75를 보였고, THEIA에서는 scenario는 partial이지만 required stage를 모두 복원해 stage F1 1.00을 달성했다. TRACE sample에서는 핵심 entity evidence는 모두 포함했으나 Exfiltration stage를 놓쳐 stage F1은 0.33으로 나타났다.

더 짧은 포스터 문구:

> We first evaluate attack detection before next-stage forecasting. The system achieves high stage recall on THEIA and FiveDirections, while scenario-level strict F1 remains conservative due to partial entity matching and broad alert entity sets.

한국어:

> 다음 단계 예측에 앞서 기존 공격 탐지 성능을 평가한 결과, THEIA와 FiveDirections에서 높은 stage recall을 보였으며, FiveDirections는 strict 기준에서도 GT scenario 3개를 모두 탐지했다. 다만 alert에 포함되는 entity 범위가 넓어 entity precision은 낮게 측정되었다.

---

## 8. 해석상 주의점

### 8.1 strict F1은 보수적이다

`partial`은 실제로 공격 관련 evidence를 잡았지만 GT의 모든 stage/entity를 만족하지 못한 경우다. strict에서는 이를 FN으로 처리하므로 수치가 낮게 나온다.

포스터에서는 strict와 relaxed를 둘 다 제시하는 것이 좋다.

### 8.2 entity precision은 낮게 나올 수밖에 없다

현재 alert entity는 analyst context를 위해 넓게 export된다. GT token hit와 직접 관련 없는 entity가 많이 포함되므로 entity FP가 커진다.

따라서 entity F1을 메인으로 쓰면 시스템이 과도하게 나빠 보일 수 있다.

추천:

- 메인: scenario F1, stage F1, stage recall
- 보조: entity recall, entity status counts

### 8.3 GT scenario 수가 적은 run은 F1 변동이 크다

TRACE/THEIA 현재 metric은 GT scenario가 1개인 comparison 기준이다. 이 경우 alert 하나의 status 변화가 F1을 크게 바꾼다.

논문/최종 발표에서는 여러 run을 합산한 micro-average가 필요하다.

---

## 9. 다음에 해야 할 평가

### 9.1 여러 dataset 합산 micro-average

현재는 run별 `detection_metrics.json`을 따로 만든 상태다. 다음 단계는 여러 metrics 파일을 합쳐 전체 micro-average를 내는 것이다.

대상 후보:

- TRACE attack day full
- THEIA attack day
- FiveDirections full
- CADETS full

### 9.2 alert entity export 정제

entity precision을 의미 있게 만들려면 alert entity를 다음처럼 나누는 것이 좋다.

- `evidence_entities`: GT 비교용 핵심 entity
- `context_entities`: analyst 참고용 주변 entity

현재는 둘이 섞여 있어 entity FP가 커진다.

### 9.3 다음 공격 예측 metric은 이후 단계

다음 공격 예측은 아직 현재 코드의 주 산출물이 아니다. 예측 평가를 하려면 먼저 다음 항목이 필요하다.

- 관측 prefix stage sequence
- 예측한 next stage distribution
- 실제 GT next stage
- Accuracy@1, Accuracy@3, transition F1

현재 포스터 Result에서는 prediction score를 넣지 않는 것이 맞다.

---

## 10. 결론

현재 단계의 평가 결론은 다음이다.

1. 기존 공격 탐지 평가는 `gt_json_comparison.json` 기반 후처리로 가능하다.
2. strict/relaxed scenario F1을 둘 다 산출해 partial detection을 투명하게 해석한다.
3. stage F1은 이 연구의 핵심 결과 지표로 적합하다.
4. entity F1은 현재 alert entity export 방식 때문에 보조 지표로만 사용해야 한다.
5. 다음 공격 예측 평가는 기존 탐지 평가가 정리된 이후 별도 metric으로 설계해야 한다.

포스터 Result 섹션의 현재 최종 메시지는 다음이 가장 안전하다.

> The current system is evaluated as an attack detection and stage reconstruction pipeline. It detects all FiveDirections GT scenarios under strict matching, reconstructs all required THEIA stages, and exposes remaining limitations in TRACE exfiltration-stage recovery and entity precision.
