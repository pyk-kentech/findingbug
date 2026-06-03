# THEIA Full Enablement Plan

## Goal

목표는 `THEIA` 입력도 `TRACE`처럼 HOLMES에서 dataset-specific 응급처치 없이 끝까지 돌고,
의미 있는 alert를 내게 만드는 것이다.

현재 상태는 아래와 같다.

- `TRACE`
  - 운영 기준선 있음
  - `operational_focus` full 5M 완주
  - alert / story / GT 비교까지 정리됨
- `THEIA`
  - raw archive -> jsonl 변환 가능
  - reduced raw / canonical intermediate 경로 추가됨
  - canonical event-only full 파일 생성 완료
  - `full-summary` 경로는 hang 없이 완주
  - calibrated threshold 기준 alert는 발생하지만, 현재 증거는 callback / foothold 수준에 머문다

즉 `THEIA full complete`는 확보됐고, 남은 핵심은 `THEIA useful detection`의 coverage와 semantics를 TRACE 수준으로 끌어올리는 것이다.

## Current Run Status

2026-05-09 기준 canonical full-summary calibrated run:

- run dir: `/home/yoonkeun/SIGMA/HOLMES/tmp/theia_canonical_full_summary_calibrated`
- events processed: `4,812,909`
- matches: `5`
- HSG nodes / edges: `5 / 0`
- alerts above threshold: `2`
- aux alerts: `5`
- alert threshold: `7.0`
- repeated external IP: `ip:128.55.12.10`
- story class: `callback_only`
- GT JSON comparison: `partial`

Interpretation:

- HOLMES now detects two THEIA callback / foothold findings instead of producing `alert = 0`.
- This is not yet a full reconstruction of the GT scenario.
- Missing GT coverage remains for `Initial Compromise`, `Privilege Escalation`, `Exfiltration`, and GT entity tokens such as `firefox`, `sudo`, `ssh`, `drakon`, `shell`, `gatech`, `allstate`.

2026-05-09 rules v2 diagnostic run:

- run dir: `/home/yoonkeun/SIGMA/HOLMES/tmp/theia_canonical_full_summary_rules_v2`
- events processed: `4,812,909`
- matches: `13,938`
- HSG nodes / edges: `13,938 / 0`
- alerts above threshold: `3`
- top score: `9.0`
- GT JSON comparison: `partial`

Interpretation:

- Preserving existing canonical `cdr.semantic_relations` and broadening THEIA process-field selectors opens normal rule coverage.
- However, the top alert policy still selects single-event high-severity findings, mostly `Privilege Escalation` or `ip:NA` follow-on activity.
- This run is useful as a coverage diagnostic, but the earlier calibrated callback report is still the cleaner analyst-facing interpretation.
- Next work should focus on scenario correlation/ranking, not more one-off selectors.

## What We Learned

### 1. raw CDM를 그대로 HOLMES에 넣으면 너무 느리다

- `TRACE benchmark`는 이미 HOLMES 친화적인 입력이다.
- `THEIA raw CDM`는 `Host`, `Principal`, `Subject`, `FileObject`, `NetFlowObject`, `Event`가 섞여 있다.
- raw 그대로 넣으면 `online prereq / pair-edge / graph-path` 비용이 급증한다.

### 2. object-only reducer는 충분하지 않다

- 참조 객체만 남기는 reducer를 넣어도 line 수 감소는 매우 작았다.
- 병목은 `비핵심 object clutter`보다 `Event 자체의 분포`에 더 가깝다.

### 3. non-online fast path는 마지막 snapshot rebuild에 걸린다

- `online prereq off`는 처리 중엔 빠르다.
- 하지만 마지막 `write_snapshot()`에서 `_rebuild_snapshot_state()`가 전체 HSG를 다시 만들어 hang/stall이 발생한다.

### 4. summary-lite를 너무 세게 자르면 alert까지 죽는다

- heavy artifact만 생략해야 한다.
- scenario scoring / alert generation까지 건너뛰면 `matches > 0`, `alerts = 0`, `top_scenarios = []`가 된다.

### 5. 지금 문제는 버그 하나가 아니라 입력 계약 문제다

- TRACE 경로는 어느 정도 정렬돼 있다.
- THEIA는 아직 `HOLMES canonical intermediate` 기준으로 fully stabilized 되지 않았다.

## Current Pipeline

현재 THEIA용 권장 전처리 파이프라인:

1. archive -> raw jsonl
2. raw jsonl -> reduced raw jsonl
3. reduced raw -> canonical event-only jsonl
4. canonical jsonl -> HOLMES run

관련 스크립트:

- archive 변환:
  - `/home/yoonkeun/SIGMA/HOLMES/scripts/convert_darpa_archive_to_jsonl.py`
- raw reducer:
  - `/home/yoonkeun/SIGMA/HOLMES/scripts/reduce_darpa_cdm_for_holmes.py`
- canonical intermediate:
  - `/home/yoonkeun/SIGMA/HOLMES/scripts/normalize_to_holmes_intermediate.py`

공식 intermediate 계약:

- `/home/yoonkeun/SIGMA/HOLMES/docs/holmes_intermediate_schema.md`

## Remaining Problems

### A. full complete와 alert quality를 동시에 못 맞춤

- `fast`:
  - 빠르다
  - 하지만 final snapshot / alert generation tradeoff가 남는다
- `balanced`:
  - alert/scenario를 살릴 수 있다
  - 하지만 느리다

### B. THEIA 전용 semantics / noise calibration이 없다

- TRACE 기준선에 맞춘 operational preset이 THEIA 분포에 그대로 맞지 않는다.
- 즉 canonical input까지 맞춰도 score/ranking이 THEIA에서 바로 잘 동작한다는 보장은 없다.

### C. engine가 raw dataset-agnostic하지 않다

- 현재는 `dataset adapter`와 `engine runtime`의 경계가 아직 완전히 고정되지 않았다.
- 궁극적으로는 엔진이 canonical intermediate만 받도록 해야 한다.

## What To Do Next

우선순위 순서:

1. `run_pipeline` 입력 계약을 canonical-only로 고정
- raw dataset를 직접 넣는 관행 중단
- 문서와 스크립트에서 canonical intermediate를 공식 입력으로 명시

2. THEIA full benchmark 입력을 canonical jsonl 기준으로 다시 만들기
- 현재 `reduced.v2`만으로는 부족하다
- canonical event-only 파일을 full 대상으로 만들어 별도 benchmark로 고정

3. THEIA dedicated scoring calibration
- TRACE와 같은 ruleset을 쓰더라도
- THEIA에서 top scenario가 생기는지 / score가 쌓이는지 다시 봐야 한다
- 필요하면 THEIA용 noise / warmstart / family cap을 최소 범위에서만 추가

4. summary-lite 경계 재정리
- `summary-lite`는 heavy artifact만 생략
- `top_scenarios`, `alerts`, `magic_family_report`는 유지
- 즉 “complete but lightweight”의 정의를 명확히 유지

5. final artifact layering
- `full-accurate`
  - summary + matches + hsg + result + story
- `full-summary`
  - summary + alerts + family report
- output policy를 두 단계로 고정

## Success Criteria

THEIA enablement가 끝났다고 부를 조건:

1. `canonical event-only THEIA full`이 존재한다
2. `full-summary` 모드가 hang 없이 끝난다
3. `alerts > 0` 또는 명확한 `why not` explanation이 summary에 남는다
4. `full-accurate` 모드도 현실적인 시간 안에 끝난다
5. TRACE/THEIA 모두 같은 intermediate schema를 쓴다

## Non-Goals

현재 단계에서 하지 않을 것:

- dataset마다 completely separate engine fork 만들기
- GT에 맞추기 위한 one-off rule hack
- phase2를 THEIA 운영 기준선으로 밀어 넣기

## Practical Interpretation

현재는 `THEIA를 돌리는 법`은 생겼다.
하지만 `THEIA를 TRACE 수준으로 안정적이고 의미 있게 탐지하는 법`은 아직 정리되지 않았다.

따라서 다음 작업의 본질은 튜닝이 아니라:

- `입력 표준화`
- `canonical benchmark 고정`
- `THEIA scoring calibration`

세 가지다.
