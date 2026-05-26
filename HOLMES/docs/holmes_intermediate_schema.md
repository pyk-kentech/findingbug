# HOLMES Intermediate Schema

HOLMES 본체는 dataset-specific raw log를 직접 기대하지 않는다.  
앞단 adapter가 아래 `event-only canonical jsonl`로 변환한 뒤 엔진에 넣는 것을 기본 계약으로 본다.

## Canonical Event Fields

필수:
- `event_id`
- `ts`
- `event_type`
- `subject`
- `object`

권장:
- `bytes_transferred`
- `subject_state_change`
- `object_state_change`
- `Image`
- `CommandLine`
- `TargetImage`
- `ParentImage`
- `ta1_parser`
- `logsource`
- `cdr`

## Notes

- `cdr.semantic_relations`가 HOLMES graph semantics의 기준이다.
- raw DARPA/THEIA CDM object records는 canonical 출력에 직접 남기지 않는다.
- 다만 adapter cache를 위해 canonicalization 중에는 object records도 읽는다.
- 따라서 raw CDM -> reduced raw -> canonical event-only 순서를 권장한다.

## Recommended Pipelines

TRACE benchmark:
1. raw benchmark jsonl
2. canonicalize
3. run HOLMES

THEIA raw CDM:
1. archive -> raw jsonl
2. reduce raw CDM
3. canonicalize to event-only
4. run HOLMES
