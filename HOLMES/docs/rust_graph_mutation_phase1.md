# Rust Graph Mutation Phase 1

## 0. 2026-04-24 Status Update

오늘 실제로 완료된 것:

- Rust graph write-primary + compact apply seam 정착
- Python online edge apply skip + online edge batch + fused flush 정착
- graph mirror fast edge path 정착
- `entity_versions` Rust read seam 추가
- `version_nodes` meta Rust read seam 추가
- export/read path 일부를 helper 기반으로 치환
- `graph_version_node_metas()` batch seam 추가
- export가 per-edge `graph.edges` materialize 대신 `runtime_edges` 직접 순회 + batch meta 사용

오늘 실제로 safe 판정된 mirror 축소:

1. `HOLMES_NATIVE_GRAPH_MIRROR_DROP_ENTITY_VERSIONS=1`
2. `HOLMES_NATIVE_GRAPH_MIRROR_DROP_VERSION_NODE_META=1`
3. 위 둘을 동시에 켠 조합

500k 기준 best validated run:

- run: `tmp/native_graph_primary_500k_drop_entity_versions_and_version_meta_probe`
- `events_per_second = 1405.8137`
- `rolling_events_per_second_300s = 1591.9486`
- `graph_add_time_seconds = 34.4493`
- `graph_native_mirror_apply_result_time_seconds = 14.2439`
- `online_graph_edge_flush_time_seconds = 4.3761`
- `process_peak_rss_mb = 5127.97`

500k equivalence:

- `summary` 동일
- `matches` 동일
- `hsg` 동일
- `alerts`는 기존과 동일하게 `graph_artifact_path`만 다름

현재 판정:

- `entity_versions`: `safe`
- `version_nodes` value/meta mirror: `safe`
- `current_version`: 아직 `candidate`, 기본값 채택 불가

핵심 해석:

- Python graph mirror의 큰 두 덩어리(`entity_versions`, `version_nodes` meta/value)는 실제로 줄였다.
- 다음 큰 타깃은 `current_version`이다.
- 다만 `current_version`은 hot path와 read path 양쪽에 걸쳐 있어, 바로 제거가 아니라 read-heavy 소비처를 더 native/helper로 밀어낸 뒤 실험해야 한다.

추가로 오늘 확인한 `current_version` 실험 결과:

1. 준비 작업
- `graph_current_version_nodes(entity_ids)` batch seam 추가
- export/runner 일부 current-version 소비처를 batch helper로 전환
- `HOLMES_NATIVE_GRAPH_MIRROR_DROP_CURRENT_VERSION=1` 실험 모드 추가

2. 100k 정확도
- combo baseline 대비 `summary/matches/hsg/alerts` 모두 동일

3. 100k 성능
- baseline: `tmp/native_graph_primary_100k_combo_probe_v2`
- current-version drop v2: `tmp/native_graph_primary_100k_drop_entity_versions_version_meta_current_version_probe_v2`
  - `events_per_second = 1531.6185`
  - `graph_add_time_seconds = 8.3240`
  - `graph_native_mirror_apply_result_time_seconds = 2.9291`
  - `graph_semantic_current_version_lookup_time_seconds = 0.1176`
- lazy read cache 추가 후 v3: `tmp/native_graph_primary_100k_drop_entity_versions_version_meta_current_version_probe_v3`
  - `events_per_second = 1544.3025`
  - `graph_add_time_seconds = 8.0251`
  - `graph_native_mirror_apply_result_time_seconds = 2.9175`
  - `graph_semantic_current_version_lookup_time_seconds = 0.0741`
- baseline 대비 아직 느림
  - baseline `events_per_second = 1614.6121`
  - baseline `graph_add_time_seconds = 6.6945`

판단:

- `current_version` write mirror를 완전히 끄는 방향은 정확도는 맞지만 아직 성능상 손해다.
- 남은 병목은 `semantic_relations`와 local bookkeeping이 current-version batch fallback을 반복하는 구조다.
- 그래서 `current_version`는 아직 `safe`가 아니고, 당분간 기본값으로 채택하지 않는다.

`v10_graphfast` 이후 첫 Rust graph ownership 확장 범위를 고정하는 문서.

## 1. 왜 지금 이 단계로 가는가

현재 full 500만 기준점은 아래와 같다.

- run: `HOLMES/tmp/holmes_stream_full_campaign_v10_graphfast`
- `775.1 eps`
- `5171 matches`
- `12 alerts`
- RSS 약 `83.9 GB`

남아 있는 큰 Python 비용:

- `graph_add_time_seconds = 904.3s`
- `online_graph_edge_flush_time_seconds = 562.4s`
- `online_score_refresh_time_seconds = 732.1s`

Python 미세 최적화는 이미 많이 반영됐다.

- `rankopt`
- `bulkmerge`
- `graphfast`

따라서 다음 이득은 `graph.add_event()`의 authoritative ownership을 Rust로 옮길 때 가장 크다.

## 2. 현재 Rust graph가 이미 가진 것

파일: `native-rust/src/lib.rs`

현재 `NativeGraphState`는 이미 아래를 가진다.

- `current_version_by_entity`
- `version_counter_by_entity`
- `entity_versions`
- `edges`
- `adj_all`
- `entity_last_seen_ts_micros`
- `version_last_seen_ts_micros`
- `add_event()`
- `current_version_node()`
- `prune_preview()`
- `prune_apply()`

즉 지금 Rust graph는 단순 shadow가 아니라, Python `graph.add_event()`의 코어 mutation 구조를 이미 축약 형태로 구현하고 있다.

## 3. 아직 Python graph와 다른 점

Phase 1에서 가장 주의할 차이는 아래다.

### 3-1. semantic relation state가 없다

Python graph는 아래를 가진다.

- `semantic_relations`
- `semantic_adj`
- `semantic_rev_adj`

하지만 현재 Rust graph에는 `semantic_relations`가 없다.

이건 바로 full authoritative takeover를 막는 1차 제약이다.

### 3-2. edge metadata가 단순하다

현재 Rust edge는 사실상 아래 수준이다.

- `src`
- `dst`
- `event_type`

Python graph처럼 아래를 직접 보존하지 않는다.

- `event_id`
- `ts`
- `edge_type`
- `relation`
- `src_entity`
- `dst_entity`

즉 export/debug/snapshot 수준까지 Rust를 곧바로 authoritative로 쓰기엔 정보가 부족하다.

### 3-3. process_batch는 아직 no-op에 가깝다

`NativeBatchEngine.process_batch()`는 아직 `Ok(false)`를 반환한다.

즉 현재 Rust는 end-to-end batch owner가 아니라:

- graph shadow
- online index mutation
- online query seam

위주다.

## 4. 그래서 Phase 1 범위를 이렇게 자른다

Phase 1 목표는 "graph 전체를 Rust로 완전 이전"이 아니다.

목표는 아래다.

### Phase 1 목표

Rust가 아래 mutation 코어를 authoritative로 소유한다.

1. `ensure_entity`
2. `current_version`
3. `new_version_node`
4. `version transition link`
5. `data flow link`
6. timestamp-based version/entity last_seen update

그리고 Python은 아래를 유지한다.

1. `semantic_relations` mirror
2. snapshot/export용 rich runtime edge view
3. fallback / shadow check
4. prune hook side effects

즉 한 줄로 말하면:

`graph mutation core는 Rust authoritative`,  
`graph metadata/export shell은 Python mirror`

로 나눈다.

## 5. Phase 1에서 하지 않을 것

아래는 이번 단계에서 건드리지 않는다.

1. graph를 코어별로 분할하는 병렬화
2. `semantic_relations`까지 한 번에 Rust authoritative화
3. `process_batch() -> True` 전체 takeover
4. snapshot/export를 Rust가 직접 생성
5. HSG/builder/scorer 전체 이전

이 다섯 개는 Phase 1 범위를 넘는다.

## 6. 구현 순서

### Step A. authoritative graph apply seam 추가

`engine/native/backend.py`

새 seam을 추가한다.

- `apply_graph_payloads(payloads) -> list[dict]`

반환 payload는 최소 아래를 포함한다.

- `flow_src_version`
- `flow_dst_version`
- `subject_node_id`
- `object_node_id`
- `changed_entities`

선택적으로 아래도 포함 가능하다.

- `created_version_nodes`
- `created_edges`

핵심은 Python `graph.add_event()`가 지금 계산하는 return payload를 Rust에서도 받을 수 있게 하는 것이다.

### Step B. Rust `NativeGraphState::add_event()` 결과 구조화

현재 Rust `add_event()`는 side effect만 있고 결과를 반환하지 않는다.

이를 아래 형태로 바꾼다.

- `NativeGraphApplyResult`

포함 필드:

- `flow_src_version`
- `flow_dst_version`
- `subject_node_id`
- `object_node_id`

필요하면 아래도 같이:

- `changed_entities`
- `version_transition_edges_added`
- `data_flow_edges_added`

### Step C. Python ProvenanceGraph authoritative mode 추가

`engine/core/graph.py`

새 모드:

- `HOLMES_NATIVE_GRAPH_WRITE_PRIMARY=1`

이 모드에서는 `add_event()`가:

1. Rust authoritative apply를 먼저 호출
2. Rust 결과 payload를 받음
3. Python mirror를 최소 비용으로 동기화

하도록 한다.

중요:

Python mirror는 직접 mutation 계산을 다시 하지 않는다.  
Rust에서 나온 결과를 받아 반영만 한다.

### Step D. Python mirror 최소화

Phase 1에서 Python mirror는 아래만 유지한다.

1. `runtime_edges` / `_provenance_edge_records`
2. `version_nodes`
3. `current_version`
4. `entity_versions`
5. `nodes`
6. `entity_last_seen_ts` / `version_last_seen_ts`

하지만 계산의 source of truth는 Rust다.

즉 Python은 "재계산자"가 아니라 "반영자"가 된다.

### Step E. semantic relation은 별도 mirror path 유지

`semantic_relations`는 일단 Python에서 계속 유지한다.

이유:

- 현재 Rust graph에는 semantic state가 없음
- runner/HSG/export가 바로 그 정보를 쓸 수 있음

따라서 Phase 1에서는:

- graph structural mutation만 Rust authoritative
- semantic relation register는 Python 유지

로 자르는 것이 안전하다.

## 7. 동등성 체크 기준

Phase 1 성공 여부는 아래가 같아야 한다.

### Graph apply level

- `flow_src_version`
- `flow_dst_version`
- `subject_node_id`
- `object_node_id`
- `current_version(entity)`

### Full pipeline level

- `matches`
- `alerts`
- `hsg_edges`

### 운영 level

- fallback 없이 100k smoke 통과
- fallback 없이 full 500만 완주

## 8. 기대 효과

이 단계에서 노리는 직접 효과는 아래다.

1. `graph_add_time_seconds` 감소
2. Python `current_version` / version bump / edge append 오버헤드 제거
3. 이후 Rust online_index와 graph가 같은 authoritative state 위에서 붙을 수 있게 됨

즉 Phase 1은 단순 성능 패치가 아니라:

`online_index primary -> graph primary`

로 넘어가는 구조 전환 단계다.

## 9. 첫 구현 체크리스트

- [ ] `engine/native/backend.py`에 graph apply authoritative seam 추가
- [ ] `native-rust/src/lib.rs`에 `NativeGraphApplyResult` 추가
- [ ] Rust `add_event()`가 apply result 반환
- [ ] Python `ProvenanceGraph.add_event()`에 `HOLMES_NATIVE_GRAPH_WRITE_PRIMARY` 분기 추가
- [ ] Python mirror update helper 추가
- [ ] 100k A/B 정합성 체크
- [ ] full 500만 A/B 정합성 체크

## 9-A. 현재 완료 체크리스트

- [x] `engine/native/backend.py` graph apply authoritative seam
- [x] Rust `NativeGraphApplyResult`
- [x] Rust `apply_graph_payload_compact`
- [x] Python `ProvenanceGraph.add_event()` write-primary 분기
- [x] compact result 기반 Python mirror helper
- [x] online authoritative path에서 Python edge apply 제거
- [x] online edge batch seam / fused flush seam
- [x] graph mirror fast edge path
- [x] `entity_versions` Rust read seam
- [x] `version_nodes` meta Rust read seam
- [x] `graph_version_node_metas()` batch seam
- [x] `entity_versions` mirror drop mode 검증
- [x] `version_nodes` value/meta mirror drop mode 검증
- [x] 두 mirror drop mode 조합 500k 검증

## 9-B. 남은 것

1. `current_version` read surface 정리
2. `current_version` mirror를 줄일 수 있는 helper/native seam 추가
3. `semantic_relations` mirror를 줄일 수 있는지 조사
4. 1M / larger trace 재측정
5. full campaign(500만) 재검증
6. `process_batch() -> True` 로 가기 위한 orchestration 이관은 아직 시작 전

## 9-C. 다음 세션용 Prompt

다음 세션에서는 `current_version` mirror 축소를 최우선으로 진행한다.

목표:

- 정확도는 절대 깨지지 않아야 한다.
- `summary / matches / hsg` 동일, `alerts`는 `graph_artifact_path` 차이만 허용한다.
- 이미 safe 판정된 두 mode는 유지한다.

고정 실행 조건:

- `HOLMES_NATIVE_BACKEND=rust`
- `HOLMES_NATIVE_ONLINE_READ_PRIMARY=1`
- `HOLMES_NATIVE_SHADOW_CHECK=0`
- `HOLMES_NATIVE_ONLINE_FLUSH_AUTHORITATIVE=1`
- `HOLMES_NATIVE_GRAPH_WRITE_PRIMARY=1`
- `HOLMES_NATIVE_GRAPH_MIRROR_DROP_ENTITY_VERSIONS=1`
- `HOLMES_NATIVE_GRAPH_MIRROR_DROP_VERSION_NODE_META=1`

바로 다음에 할 일:

1. `current_version`를 직접 읽는 경로를 전부 다시 수집한다.
2. hot path와 read-only path를 분리한다.
3. read-only path부터 helper/native seam으로 옮긴다.
4. `HOLMES_NATIVE_GRAPH_MIRROR_DROP_CURRENT_VERSION=1` 같은 실험용 mode를 아주 작게 넣는다.
5. 100k로 equivalence 확인 후, 통과하면 500k로 올린다.
6. 500k에서 snapshot/export 지연이 생기면 per-call fallback을 batch seam으로 바꾼다.

중요:

- `current_version_node()`를 단순 read-primary로 바꾸는 방식은 이미 100k에서 손해였다.
- 따라서 FFI per-call read-primary 확대가 아니라, 소비처를 줄이거나 batch seam으로 바꾸는 쪽으로 진행한다.
- 정합성 실패 시 바로 원복하고, safe/candidate/unsafe 판정을 문서에 갱신한다.

## 10. 한 줄 결론

Phase 1은 "graph 전체 Rust 이전"이 아니라:

`current_version + version bump + edge append`의 authoritative ownership을 Rust로 옮기고,  
semantic/export shell은 일단 Python mirror로 남기는 단계다.
