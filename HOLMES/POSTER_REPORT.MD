# HOLMES/SIGMA/MAGIC 중간 포스터 발표용 코드 분석 보고서

작성 기준: 2026-05-21  
분석 대상: `/home/yoonkeun/SIGMA/HOLMES`  
핵심 산출물: DARPA Transparent Computing Engagement 3 로그를 대상으로 HOLMES식 APT kill-chain correlation, SIGMA식 rule matching, MAGIC식 anomaly recovery, streaming/online prerequisite indexing, Rust native acceleration seam을 결합한 APT 탐지 연구 프로토타입.

---

## 1. 한 문장 요약

이 프로젝트는 대규모 provenance log에서 개별 의심 이벤트를 단순 나열하는 것이 아니라, `정규화된 이벤트 -> 버전드 provenance graph -> rule/anomaly match -> HOLMES Scenario Graph(HSG) -> kill-chain stage scoring -> alert/story/GT comparison`으로 이어지는 end-to-end APT 탐지 파이프라인이다.

핵심 novelty는 다음이다.

1. 원 HOLMES 아이디어를 Python streaming pipeline으로 재구현했다.
2. SIGMA-style 탐지 규칙을 provenance graph/HSG correlation에 연결했다.
3. DARPA TC E3 raw CDM을 canonical event-only intermediate로 정규화하는 adapter 계층을 만들었다.
4. rule coverage gap을 MAGIC anomaly provider로 보완했다.
5. offline batch와 online streaming을 같은 엔진(`StreamingEngine`)으로 통합했다.
6. 대규모 실행을 위해 incremental ancestor index, online prerequisite propagation, graph GC, Rust native seam을 추가했다.

---

## 2. 연구 목적

### 2.1 해결하려는 문제

APT 공격은 하나의 이벤트로 관측되지 않는다. 실제 로그에서는 브라우저 실행, 쉘 생성, 파일 접근, 네트워크 연결, 권한 상승, 데이터 전송 같은 작은 신호가 시간적으로 흩어져 나타난다. 기존 단일 rule matching 방식은 다음 한계가 있다.

- 이벤트 하나가 위험하다는 사실은 말해도 공격 campaign 전체를 설명하지 못한다.
- 동일 rule이 반복적으로 매칭되면 analyst에게 noise가 된다.
- kill-chain stage별 진행도와 공격 의미를 직접 보여주기 어렵다.
- 데이터셋마다 raw schema가 달라 재사용 가능한 엔진을 만들기 어렵다.

이 프로젝트의 목적은 이 문제를 `정보 흐름 기반 correlation`으로 풀어, 개별 TTP match를 graph causality와 stage semantics로 묶어 APT scenario를 복원하는 것이다.

### 2.2 발표에서 강조할 목적 문장

> 본 연구는 DARPA TC E3와 같은 대규모 provenance 로그에서 개별 탐지 신호를 공격 단계별 scenario로 상관분석하여, APT 진행 경로와 탐지 근거를 자동으로 요약하는 실시간 지향 탐지 파이프라인을 구현하는 것을 목표로 한다.

---

## 3. 전체 구성

프로젝트는 아래 계층으로 구성된다.

| 계층 | 주요 파일 | 역할 |
|---|---|---|
| 입력 정규화 | `engine/io/events.py`, `engine/io/cdr/*`, `scripts/normalize_to_holmes_intermediate.py` | raw log를 canonical event schema로 변환 |
| 규칙 스키마 | `engine/rules/schema.py`, `rules/*.yaml`, `scripts/adapter.py` | HOLMES/SIGMA-style rule 정의 및 로딩 |
| provenance graph | `engine/core/graph.py` | entity/version node, data-flow edge, version transition edge 관리 |
| rule matcher | `engine/core/matcher.py` | event predicate, SIGMA selector, entity binding 평가 |
| HSG builder | `engine/hsg/builder.py`, `engine/hsg/online_index.py` | TTP match를 scenario graph로 연결 |
| scoring | `engine/hsg/scorer.py`, `engine/hsg/paper_exact.py` | legacy/paper/paper_exact scenario score 계산 |
| streaming engine | `engine/stream/runner.py`, `engine/cli/run_pipeline.py`, `engine/cli/run_stream.py` | batch/stream 실행, alert, snapshot, metrics 생성 |
| MAGIC anomaly | `engine/anomaly/*` | rule miss를 보완하는 synthetic TTP match 생성 |
| noise/benign model | `engine/noise/*` | benign signature, byte volume, dynamic threshold filtering |
| DARPA tooling | `scripts/convert_darpa_archive_to_jsonl.py`, `scripts/reduce_darpa_cdm_for_holmes.py`, `scripts/run_engagement3_full_summary.py` | E3 archive 변환/감축/평가 자동화 |
| native acceleration | `engine/native/backend.py`, `native-rust/src/lib.rs` | Rust graph/online-index migration seam |
| 실험/재현성 | `experiments/*`, `configs/paper_defaults.yaml`, `configs/assumptions.yaml` | paper parameter provenance와 synthetic experiment |
| 검증 | `tests/*.py` | graph, matcher, HSG, streaming, DARPA, MAGIC, native seam 단위/통합 테스트 |

---

## 4. 데이터 흐름

### 4.1 실행 흐름

1. `run_pipeline.py` 또는 `run_stream.py`가 CLI entry point가 된다.
2. 입력 JSONL은 `iter_holmes_intermediate_records_jsonl()`에서 canonical event-only 계약을 검증한다.
3. `normalize_event()`가 `Event` dataclass로 변환한다.
4. `ProvenanceGraph.add_event()`가 subject/object를 versioned graph에 반영한다.
5. `Matcher.match()`가 현재 이벤트에 대해 rule match를 만든다.
6. MAGIC이 켜져 있으면 anomaly provider가 synthetic match를 추가한다.
7. `StreamingEngine._apply_event_matches()`가 match를 저장하고 HSG builder에 전달한다.
8. `IncrementalHSGBuilder`가 shared_entity, graph_path, path_factor prerequisite를 만족하는 match들을 연결한다.
9. `rank_hsg_scenarios()`가 connected component별 score를 계산한다.
10. threshold를 넘으면 `alerts.jsonl`, `summary.json`, `story_report.json`, `gt_comparison.json` 계열 산출물을 만든다.

### 4.2 canonical event schema

공식 입력 계약은 `docs/holmes_intermediate_schema.md`에 정의되어 있다.

필수 필드:

- `event_id`
- `ts`
- `event_type`
- `subject`
- `object`

권장 필드:

- `bytes_transferred`
- `subject_state_change`
- `object_state_change`
- `Image`
- `CommandLine`
- `TargetImage`
- `ParentImage`
- `cdr.semantic_relations`

중요한 설계 선택은 raw DARPA CDM object record를 engine 본체가 직접 처리하지 않는다는 점이다. engine은 dataset-specific schema가 아니라 canonical event-only JSONL만 기대한다. raw CDM의 Host, Subject, FileObject, NetFlowObject 등은 adapter cache를 위한 전처리 단계에서만 사용한다.

---

## 5. 핵심 코드 분석

### 5.1 `engine/io/events.py`: 입력 정규화와 계약 검증

`Event`는 엔진 내부의 표준 이벤트 단위다. 주요 필드는 `event_id`, `ts`, `event_type`, `subject`, `object`, `bytes_transferred`, `semantic_relations`, state-change flag이다.

중요 기능:

- `extract_event_bytes()`: sent/recv, read/write, bytes/size 계열 필드를 하나의 byte volume으로 정규화한다.
- `_parse_event_ts()`: epoch ns/us/ms/sec와 ISO timestamp를 모두 UTC datetime으로 변환한다.
- `validate_holmes_intermediate_record()`: raw DARPA CDM envelope(`datum`)가 들어오면 즉시 에러를 낸다.
- `load_events_jsonl()`: JSONL을 lazy streaming 방식으로 읽는다.

의미:

- 입력 계약을 강하게 고정해 pipeline 내부 복잡도를 줄인다.
- THEIA/TRACE/CADETS 같은 dataset 차이는 adapter가 흡수하고, 엔진은 공통 schema만 본다.

### 5.2 `engine/io/cdr/*`: DARPA/ETW/Auditd adapter

`engine/io/cdr/base.py`는 공통 CDR(Common Data Representation) adapter interface를 제공한다.

핵심 개념:

- `canonical_relation()`: spawned_by, modifies 같은 alias를 spawn/write 등으로 통일한다.
- `GenericCDRAdapter`: 이미 subject/object가 있는 generic event를 semantic relation으로 보강한다.
- `DarpaTCAdapter`: DARPA TC Avro-style envelope와 TA1별 parser를 처리한다.

`engine/io/cdr/darpa_tc.py`는 TRACE, THEIA, FiveDirections, CADETS, ClearScope parser를 제공한다. 이 코드는 Avro union wrapper를 풀고, Subject/Object cache를 유지하며, event의 subject/object entity를 `proc_guid:...`, `file:...`, `ip:...`, `mem:...` 같은 엔진 entity id로 변환한다.

왜 이렇게 구성했는가:

- DARPA TC E3는 TA1별 schema 차이가 크다.
- engine을 dataset-specific하게 만들면 확장성이 떨어진다.
- adapter가 raw schema를 canonical event로 접는 구조가 장기적으로 유지보수 가능하다.

### 5.3 `scripts/reduce_darpa_cdm_for_holmes.py`와 `scripts/normalize_to_holmes_intermediate.py`

DARPA raw CDM에는 이벤트가 아닌 객체 record가 많다. reducer는 다음만 남긴다.

- 항상 필요한 Host/Principal
- event가 참조하는 Subject/FileObject/NetFlowObject/MemoryObject/SrcSinkObject
- HOLMES가 의미 있게 처리하는 event type

그 뒤 normalizer는 event record만 canonical event-only JSONL로 출력한다.

이 구성의 의미:

- raw CDM 전체를 engine에 넣는 비용을 줄인다.
- adapter cache warming은 유지하면서, pipeline 입력은 event-only로 제한한다.
- THEIA full run에서 hang/stall 문제를 줄이는 기반이 된다.

### 5.4 `engine/rules/schema.py`: APT stage와 rule schema

APT stage는 7단계로 고정된다.

1. Initial Compromise
2. Establish Foothold
3. Internal Recon
4. Privilege Escalation
5. Move Laterally
6. Exfiltration
7. Cleanup

`Rule`은 다음을 포함한다.

- `rule_id`, `name`
- `event_predicate`
- `match_logic`
- `entity_bindings`
- `prerequisites`
- `severity`, `cvss`
- `apt_stage`, `stage`
- `bypass_benign_filter`

특히 `PathFactorPrerequisite(max_path_factor=N)`가 들어가 있어, 단순 shared entity가 아니라 graph상의 정보 흐름 거리가 일정 수준 이하인 경우만 stage correlation을 허용한다.

### 5.5 `engine/core/graph.py`: 버전드 provenance graph

이 프로젝트의 중심 자료구조다.

핵심 설계:

- entity는 `file:/tmp/x`, `proc_guid:...`, `ip:...` 같은 문자열이다.
- 실제 graph node는 `entity#vN` 형태의 versioned node다.
- data flow edge와 version transition edge를 분리한다.
- object/subject state change에 따라 새 version node를 만든다.
- 모든 flow edge는 version time상 forward DAG invariant를 만족해야 한다.

중요 메서드:

- `add_event(event)`: 이벤트 하나를 graph mutation으로 반영한다.
- `_flow_direction(event)`: event semantics에 따라 src/dst flow 방향을 결정한다.
- `_entities_requiring_new_version(event)`: 어떤 entity가 새 version이 필요한지 판단한다.
- `dependency_strength(src, dst)`: exact MAC size 기반 `1 / MAC` strength를 계산한다.
- `path_factor(src, dst)`: graph_path edge serialization에 쓰이는 path factor를 계산한다.
- `prune_stale_orphaned(...)`: 오래된 graph entity/version/edge를 제거한다.

왜 versioned graph인가:

- 같은 파일/프로세스 entity가 시간에 따라 상태가 바뀐다.
- 단순 entity graph는 read-before-write와 write-after-read causality를 섞어버릴 수 있다.
- version transition edge를 두면 "어떤 시점의 상태가 어떤 이벤트에 의해 바뀌었는지"를 표현할 수 있다.

### 5.6 `engine/core/matcher.py`: SIGMA-style matcher

`Matcher`는 rule과 event를 비교해 `TTPMatch`를 생성한다.

핵심 기능:

- event predicate prefilter: event_type/op 기반 후보 이벤트 축소
- SIGMA selector evaluation: contains, startswith, endswith, regex, field path, list traversal
- entity type filter: source/target entity type 검사
- entity binding: `$current_process`, `$target_file`, `$remote_ip` 같은 symbolic binding을 실제 entity로 해석
- benign profile drop telemetry
- evidence artifact 추출: firefox, sudo, ssh, shell, tcexfil 같은 GT-friendly artifact token 생성

의미:

- SIGMA rule의 문자열/필드 조건을 provenance graph entity와 연결한다.
- 단순 alert rule을 HSG의 node가 될 수 있는 typed match로 바꾼다.

### 5.7 `engine/hsg/builder.py`: HOLMES Scenario Graph

HSG는 match를 node로, match 간 의미 관계를 edge로 갖는 graph다.

Node:

- `match_id`
- `rule_id`
- `event_ids`
- `entities`

Edge:

- `src`, `dst`
- `relation`
- `weight`
- `path_factor`
- `dependency_strength`

지원 relation:

- `shared_entity`
- `graph_path`
- path factor prerequisite
- prerequisite AST 기반 relation

중요 설계:

- `prereq_policy=union`: source/destination rule prerequisite를 합쳐 legacy behavior 유지
- `prereq_policy=dst_only`: destination rule의 prerequisite만 사용해 paper-style 방향성 강화
- `max_graph_path_edges`, `max_graph_path_candidates_per_match`: 대규모 graph_path 폭발 방지
- pending match 관리: prerequisite가 아직 만족되지 않은 match를 보류하고 나중에 graph/path가 생기면 활성화
- dormant scenario GC: 일정 기간 activity가 없는 scenario를 닫음

왜 이렇게 구성했는가:

- APT는 stage 순서와 causality가 중요하지만 로그는 out-of-order 또는 sparse할 수 있다.
- 즉시 연결되지 않는 match를 버리면 recall이 떨어진다.
- pending/activation 구조는 streaming 환경에서 나중에 생기는 evidence를 correlation할 수 있게 한다.

### 5.8 `engine/hsg/online_index.py`: streaming prerequisite propagation

online index는 version node마다 upstream match mapper를 유지한다.

핵심 개념:

- graph edge가 추가되면 source node mapper가 destination node로 propagate된다.
- match가 추가되면 해당 version node에서 시작해 downstream으로 전파된다.
- prerequisite check는 graph traversal 대신 mapper lookup으로 빠르게 처리할 수 있다.

왜 필요한가:

- full graph traversal 기반 prerequisite check는 5M~30M event run에서 비용이 커진다.
- streaming에서는 매 event마다 HSG를 재구성할 수 없다.
- online index는 "새 edge / 새 match가 생겼을 때 바뀐 부분만 업데이트"하는 구조다.

### 5.9 `engine/hsg/scorer.py`와 `paper_exact.py`: scenario scoring

지원 scoring mode:

- `legacy`: rule severity 합 + edge weight
- `paper`: threat tuple 기반 approximate product
- `paper_exact`: paper의 weighted product에 더 가깝게 stage missing value와 severity mapping을 반영

paper stage tuple:

- 각 stage별 가장 높은 severity를 tuple에 넣는다.
- missing stage는 paper exact에서는 `1`로 처리한다.
- stage severity mapping은 `Low=2`, `Medium=6`, `High=8`, `Critical=10`이다.

의미:

- 단순 match 개수보다 attack stage coverage가 높은 scenario를 더 중요하게 본다.
- score와 stage tuple이 `summary.json`에 남아 발표/분석에 쓰기 쉽다.

### 5.10 `engine/stream/runner.py`: batch와 streaming의 통합 엔진

`StreamingEngine`이 실제 runtime을 담당한다.

주요 책임:

- provenance graph update
- taint/privilege tracker update
- matcher 실행
- MAGIC synthetic match 생성
- noise filtering
- HSG incremental update
- online score refresh
- alert emission
- metrics emission
- graph GC
- snapshot/result export

중요한 점:

- `run_pipeline.py`의 batch 실행도 내부적으로는 `StreamingEngine.process_event_batch()`를 사용한다.
- 즉 offline benchmark와 online streaming이 같은 core path를 공유한다.
- output mode는 `full-accurate`와 `full-summary`로 나뉜다.

### 5.11 MAGIC anomaly modules

MAGIC은 rule 기반 탐지만으로 빠지는 coverage gap을 보완한다.

구성:

- `heuristic.py`: browser-to-shell, service-to-shell, sensitive file access, external transfer 등 후보 anomaly 생성
- `local_subgraph.py`: feature vector와 warmstart baseline distance로 anomaly score 계산
- `multi_family.py`: recon/service/network/credential/exfil family provider를 합침
- `phase2_embedding.py`: phase2 centroid embedding model 학습/스코어링
- `phase2_online.py`: phase2 model을 streaming anomaly provider로 사용
- `synthetic_match.py`: anomaly result를 synthetic rule/match로 변환

MAGIC이 합쳐진 방식:

1. event가 graph에 반영된 뒤 `StreamingEngine._generate_synthetic_matches()`가 anomaly provider를 호출한다.
2. anomaly result는 `MAGIC_ANOMALOUS_*` synthetic rule과 `TTPMatch`로 변환된다.
3. synthetic match는 일반 rule match와 동일하게 HSG에 들어간다.
4. `magic_family_report`와 `magic_story_report`가 synthetic coverage를 별도 요약한다.

의미:

- 규칙이 없는 행동도 stage evidence로 회수할 수 있다.
- 단, 운영 baseline에서는 phase2를 기본으로 쓰지 않고 `operational_focus`를 기본으로 둔다. phase2는 연구 경로로 분리되어 있다.

### 5.12 noise model

`engine/noise/*`는 benign filtering을 제공한다.

기능:

- benign signature frequency 기반 drop
- byte-volume p50/p95/p99/max threshold
- cumulative dynamic threshold
- static YAML filter
- matcher-time benign profile

의미:

- 대규모 log에서 반복적 benign pattern이 HSG를 오염시키는 것을 줄인다.
- `bypass_benign_filter` rule은 high-risk evidence가 benign profile 때문에 사라지지 않게 한다.

### 5.13 Rust native seam

Rust 관련 코드는 `native-rust/src/lib.rs`, Python loader는 `engine/native/backend.py`에 있다.

현재 역할:

- PyO3 extension skeleton
- graph mutation payload apply seam
- native graph shadow/check
- online mapper seam
- prune preview/apply seam
- 일부 read helper

중요 문서: `docs/rust_graph_mutation_phase1.md`

현재 판단:

- Rust가 완전히 engine을 대체한 것은 아니다.
- Python semantic/export shell은 유지하면서 graph mutation core를 Rust로 넘기는 방향이다.
- `entity_versions`와 `version_nodes` mirror 축소는 safe로 판단되었고, `current_version` drop은 정확도는 맞지만 성능상 아직 기본값으로 채택하지 않는다.

---

## 6. 무엇을 합쳤고 어떻게 합쳤는가

### 6.1 HOLMES + SIGMA

합친 것:

- HOLMES: TTP match를 scenario graph로 correlation하는 아이디어
- SIGMA: field selector와 condition 기반 rule matching 방식

합친 방식:

- SIGMA-like rule을 `Rule.match_logic`에 넣는다.
- `Matcher`가 event field/cdr relation을 평가한다.
- match 결과는 `TTPMatch`가 되어 HSG node로 들어간다.

의미:

- 단일 이벤트 rule을 graph-based campaign correlation에 연결했다.

### 6.2 HOLMES + DARPA TC E3

합친 것:

- DARPA Engagement 3 raw CDM archive
- HOLMES canonical event pipeline

합친 방식:

- archive -> raw JSONL
- raw CDM reduce
- canonical event-only normalize
- `run_pipeline`은 canonical-only 입력만 받음

의미:

- TRACE/THEIA/FiveDirections/CADETS 같은 서로 다른 TA1 log를 하나의 엔진 입력으로 통일했다.

### 6.3 HOLMES + MAGIC

합친 것:

- rule 기반 탐지
- anomaly/local-subgraph 기반 synthetic evidence

합친 방식:

- anomaly provider가 synthetic rule/match를 생성한다.
- synthetic match도 일반 HSG node로 들어간다.
- family별 report와 aux alert로 운영/연구 출력을 분리한다.

의미:

- rule miss로 인한 coverage gap을 줄인다.
- exfil family처럼 아직 운영화가 불완전한 신호는 main alert가 아니라 aux alert로 분리해 과대해석을 막는다.

### 6.4 Batch + Streaming

합친 것:

- offline benchmark
- online/event-by-event detection

합친 방식:

- `run_pipeline.py`도 `StreamingEngine`을 사용한다.
- `run_stream.py`는 file follow, directory watch, Kafka source를 지원한다.
- HSG builder와 online index가 incremental update를 담당한다.

의미:

- benchmark와 deployment path의 code divergence를 줄였다.

### 6.5 Python + Rust

합친 것:

- Python 구현의 빠른 실험성
- Rust의 graph mutation/propagation 성능 가능성

합친 방식:

- Python `NativeEngineBackend` interface가 Rust module을 선택적으로 로드한다.
- 환경변수로 Rust backend, shadow check, write-primary/query-primary를 켠다.
- Python semantics를 유지하면서 hot path를 단계적으로 이전한다.

의미:

- 정확도 회귀를 막으면서 성능 병목을 줄일 수 있는 migration path를 만들었다.

---

## 7. 왜 그렇게 구성했는가

### 7.1 canonical intermediate를 둔 이유

raw CDM을 바로 처리하면 dataset-specific parsing, object cache, event filtering, graph semantics가 engine 내부에 섞인다. 이 프로젝트는 이를 막기 위해 canonical event-only schema를 만들었다. 이 선택은 TRACE와 THEIA를 같은 pipeline에 올리기 위한 핵심 조건이다.

### 7.2 versioned graph를 둔 이유

APT provenance에서 같은 entity라도 시간에 따라 상태가 달라진다. 예를 들어 파일을 읽은 프로세스와 이후 수정된 파일을 같은 node로 묶으면 causality가 왜곡된다. version node와 version transition edge를 두면 DAG invariant를 유지하면서 상태 변화를 표현할 수 있다.

### 7.3 HSG를 둔 이유

Provenance graph는 너무 low-level이다. analyst가 봐야 하는 것은 "어떤 공격 단계가 어떤 근거로 연결되었는가"이다. HSG는 low-level entity graph 위의 higher-level match graph로, scenario 단위 scoring과 alert를 가능하게 한다.

### 7.4 online index를 둔 이유

대규모 streaming에서 모든 match 쌍을 재검사하면 비용이 폭발한다. OnlineIndex는 edge/match 추가 시 mapper를 전파해 prerequisite 만족 여부를 빠르게 찾는다. 즉 "전체 재계산"을 "변경분 전파"로 바꾼다.

### 7.5 MAGIC을 분리한 이유

MAGIC은 rule 기반 탐지를 대체하지 않는다. 운영 baseline에서는 rule/HSG가 주 경로이고, MAGIC은 coverage gap을 보완하는 synthetic evidence다. phase2는 아직 full TRACE 안정성과 재현성이 부족하므로 연구 경로로 분리되어 있다.

### 7.6 output mode를 나눈 이유

full run은 수백만~수천만 이벤트다. 항상 full HSG/matches artifact를 쓰면 비용이 크다. 그래서:

- `full-accurate`: summary + matches + hsg + result + story
- `full-summary`: summary + alerts + family report + story 중심

으로 나누어 완주 가능성과 분석 정확도를 조절한다.

---

## 8. 주요 결과

### 8.1 MAGIC operational baseline full 5M

Run: `tmp/magic_operational_focus_5m_stagefix1`

| 항목 | 값 |
|---|---:|
| events | 5,000,000 |
| rules | 12 |
| matches | 5,073 |
| HSG nodes | 5,073 |
| HSG edges | 1,615,841 |
| alerts | 5 |
| aux alerts | 2 |
| throughput | 약 721 events/sec |
| MAGIC synthetic total | 8 |

MAGIC family:

- exfil: 2
- network: 2
- recon: 1
- service: 3

Top scenario:

- `scenario-m1016`
- score: 31,947.32
- nodes: 2,633
- edges: 1,568,241
- stage evidence: Initial Compromise 7.5, Establish Foothold 9.0, Internal Recon 8.0

의미:

- full 5M TRACE 계열 실행에서 HSG correlation과 MAGIC overlap이 실제 alert에 연결된다.
- 운영 baseline은 exfil을 무조건 성공 exfil로 과대해석하지 않고 callback/follow-on/recon 중심 story로 읽는다.

### 8.2 MAGIC GT fix run

Run: `tmp/magic_operational_focus_5m_gtfix1`

| 항목 | 값 |
|---|---:|
| events | 5,000,000 |
| rules | 11 |
| matches | 5,071 |
| HSG edges | 1,615,824 |
| alerts | 5 |
| throughput | 약 838 events/sec |
| MAGIC synthetic total | 6 |

Top scenario `scenario-m1014`는 stage tuple에 Exfiltration 9.0이 포함된다. 다만 aux exfil alert는 0이다. 즉 stage 해석은 개선되었지만 exfil 보조 alert 운영화는 별도 과제로 남아 있다.

### 8.3 Phase2 network/exfil auxiliary experiment

Run: `tmp/magic_phase2_network_exfil_aux_5m_eval`

| 항목 | 값 |
|---|---:|
| events | 5,000,000 |
| rules | 10 |
| matches | 5,067 |
| HSG edges | 1,615,797 |
| alerts | 5 |
| aux alerts | 2 |
| throughput | 약 765 events/sec |
| MAGIC synthetic total | 3 |

의미:

- phase2_embedding은 운영 baseline이 아니라 연구용이다.
- network/exfil family를 aux alert로 분리해 exfil 후보를 확인할 수 있다.
- main alert 품질을 흔들지 않고 연구 신호를 별도 출력하는 구조가 novelty다.

### 8.4 THEIA full-summary run

Run: `tmp/theia_canonical_full_summary_rules_v18_prev_fast_profile_clean`

| 항목 | 값 |
|---|---:|
| events | 4,812,909 |
| rules | 9 |
| matches | 9,690 |
| HSG edges | 0 |
| alerts | 4 |
| throughput | 약 7,626 events/sec |

GT JSON comparison:

- scenario status: partial 1
- stage status: matched 1
- entity status: partial 1

의미:

- THEIA canonical full-summary는 완주한다.
- THEIA는 TRACE처럼 HSG graph_path를 풍부하게 만들지는 못했고, alert는 single-event high severity 중심이다.
- 그래도 canonical pipeline과 alert generation 가능성은 확보했다.

### 8.5 Dataset robustness matrix

`docs/dataset_robustness_matrix.md` 기준 주요 full/accuracy 결과:

| Dataset | Events | Matches | Alerts | GT 상태 |
|---|---:|---:|---:|---|
| trace_e3_attack_day1 | 21,914,150 | 126,907 | 4 | scenario/stage/entity matched 4 |
| theia_e3_attack_day1 | 4,812,909 | 9,690 | 4 | matched 1 |
| fivedirections_e3_full | 30,402,585 | 25,145 | 4 | matched 3 |
| cadets_e3_full | 13,880,763 | 30,376 | 4 | partial 1 |

의미:

- 단일 TRACE benchmark에만 맞춘 것이 아니라 여러 DARPA E3 TA1 입력에서 conversion, canonicalization, run, reporting이 동작한다.
- ClearScope는 등록된 GT scenario가 없어 full accuracy claim을 하지 않는다.

---

## 9. 산출물의 의미

### 9.1 `summary.json`

발표에서 가장 중요한 요약 파일이다.

포함 항목:

- processed event count
- rule/match/HSG count
- top scenarios
- paper scoring tuple
- alert count
- MAGIC family report
- noise filtering result
- performance metrics
- online index/streaming telemetry

### 9.2 `matches.json`

각 TTP match의 rule, event, entity, binding을 담는다. "어떤 이벤트가 어떤 rule에 걸렸는가"를 설명할 때 사용한다.

### 9.3 `hsg.json`

match 간 연결 관계를 담는다. "왜 이 match들이 하나의 scenario로 묶였는가"를 설명할 때 사용한다.

### 9.4 `alerts.jsonl`

threshold를 넘은 APT scenario alert다. analyst-facing 결과물이다.

### 9.5 `story_report.json`

alert를 사람이 읽을 수 있는 story class로 요약한다. 예: callback_only, failed_persistence_or_follow_on.

### 9.6 `gt_comparison.json` / `gt_json_comparison.json`

ground truth와 alert/story를 비교한다. 발표에서 "결과의 의미와 한계"를 말할 때 중요하다.

---

## 10. Novelty 정리

### Novelty 1. HOLMES 재현을 넘어서 streaming-first engine으로 확장

원 HOLMES 개념은 APT stage/TTP correlation이지만, 이 프로젝트는 batch/offline만이 아니라 streaming event 처리, online prerequisite propagation, pending match activation, graph GC까지 구현했다.

### Novelty 2. SIGMA-style rule을 provenance/HSG correlation에 직접 연결

SIGMA는 보통 단일 log event rule matching에 쓰인다. 여기서는 SIGMA selector 결과를 HSG node로 바꾸고 graph_path/path_factor prerequisite로 연결한다.

### Novelty 3. DARPA TC E3 canonical event-only contract

TRACE, THEIA, FiveDirections, CADETS, ClearScope를 engine 내부가 아니라 adapter/normalizer에서 통일한다. 이 계약 덕분에 engine은 dataset-agnostic하게 유지된다.

### Novelty 4. Versioned provenance graph와 exact MAC/path factor 기반 correlation

단순 path 존재 여부가 아니라 versioned DAG와 MAC/path factor를 사용해 match 간 dependency strength를 계산한다. 이는 causal plausibility가 낮은 연결을 줄이는 장치다.

### Novelty 5. MAGIC synthetic evidence integration

rule coverage gap을 heuristic/local-subgraph/phase2 embedding anomaly provider로 보완하고, synthetic match를 일반 HSG node와 동일하게 취급한다. 동시에 family report와 aux alert로 운영/연구 신호를 분리한다.

### Novelty 6. Paper parameter provenance guard

`configs/paper_defaults.yaml`, `configs/assumptions.yaml`, `docs/paper_parameters.md`가 paper explicit parameter와 assumption을 분리한다. 이는 실험 재현성과 논문 정합성 방어에 중요하다.

### Novelty 7. Rust migration seam

Python 구현을 버리지 않고, graph mutation core부터 Rust authoritative로 옮기는 단계적 seam을 만들었다. 정확도 equivalence를 유지하면서 hot path를 이전하는 전략이다.

---

## 11. 발표용 구조 제안

### Poster Section 1: Problem

- APT는 단일 이벤트가 아니라 다단계 campaign이다.
- 로그는 수백만~수천만 이벤트로 크고 noisy하다.
- raw dataset schema가 달라 탐지 엔진 재사용이 어렵다.

### Poster Section 2: Proposed System

그림으로 표현:

`DARPA Raw CDM -> Canonical Event -> Versioned Provenance Graph -> Rule/MAGIC Match -> HSG -> Stage Scoring -> Alert/Story/GT Comparison`

### Poster Section 3: Implementation

강조할 구현 축:

- canonical adapter
- versioned graph
- SIGMA matcher
- incremental HSG
- online index
- MAGIC family
- Rust native seam

### Poster Section 4: Results

대표 수치:

- MAGIC operational full 5M: 5,000,000 events, 5,073 matches, 1,615,841 HSG edges, 5 alerts
- TRACE attack day full: 21,914,150 events, 126,907 matches, 4 alerts, GT matched 4
- THEIA full: 4,812,909 events, 9,690 matches, 4 alerts
- FiveDirections full: 30,402,585 events, 25,145 matches, 4 alerts, GT matched 3

### Poster Section 5: Novelty

짧게:

- HOLMES + SIGMA + DARPA canonicalization + MAGIC anomaly + streaming online index + Rust migration seam

### Poster Section 6: Limitations

- THEIA는 아직 TRACE 수준의 semantic quality가 아니다.
- phase2 exfil은 운영 baseline이 아니라 연구 경로다.
- CADETS entity accuracy는 rerun 후 확인이 필요하다.
- ClearScope는 GT scenario가 없어 accuracy claim을 하지 않는다.

---

## 12. 예상 질문과 답변

### Q1. 이 프로젝트는 HOLMES 논문 재현인가, 새로운 시스템인가?

둘 다다. HOLMES의 TTP-to-APT stage correlation과 HSG 아이디어를 구현 기반으로 삼았지만, 실제 코드는 DARPA TC E3 canonicalization, SIGMA-style matcher, MAGIC synthetic evidence, online streaming index, Rust native seam까지 포함하는 확장 시스템이다.

### Q2. 왜 단순 rule matching이 아니라 graph를 쓰는가?

APT는 event 간 causality가 중요하다. 같은 entity를 공유하거나 provenance graph상 정보 흐름 경로가 있을 때만 match들을 scenario로 묶어야 한다. graph_path/path_factor는 이 causality를 근사한다.

### Q3. MAGIC은 기존 rule과 충돌하지 않는가?

MAGIC은 기존 rule을 대체하지 않는다. anomaly result를 synthetic rule/match로 변환해 HSG에 넣는다. 운영 baseline에서는 `operational_focus`만 기본으로 쓰고, phase2는 연구 경로로 분리한다.

### Q4. 결과가 많으면 false positive 아닌가?

raw match 수는 많을 수 있지만, 최종 산출물은 scenario scoring과 threshold를 거쳐 alert로 줄어든다. 또한 story report와 GT comparison이 alert 의미를 분류한다. 예를 들어 TRACE 후반부는 성공 exfil 확정이 아니라 callback/follow-on 시도로 해석된다.

### Q5. THEIA에서 HSG edge가 0인 이유는 문제 아닌가?

문제라기보다 현재 THEIA canonical semantics와 scoring calibration의 한계다. THEIA full-summary는 완주와 alert generation은 확보했지만, TRACE처럼 graph_path-rich scenario reconstruction은 아직 부족하다.

### Q6. Rust는 실제로 쓰이나?

현재 Rust는 완전 대체가 아니라 migration seam이다. graph mutation/read/prune/online mapper 일부를 Rust로 옮기는 실험이 진행되었고, 일부 mirror 축소는 safe로 판단되었다. Python semantic/export shell은 유지된다.

---

## 13. 한계와 다음 단계

### 한계

- MAGIC phase2 exfil은 full 운영 baseline으로 채택하기엔 안정성과 재현성이 부족하다.
- THEIA는 canonical input과 full-summary 완주는 가능하지만, semantic quality는 TRACE보다 낮다.
- HSG graph_path가 많은 run에서는 memory/time cost가 크다.
- paper exact parameter 중 일부는 논문에 explicit하지 않아 assumptions로 관리한다.
- ClearScope는 GT scenario가 없어 accuracy claim이 제한된다.

### 다음 단계

1. THEIA dedicated scoring calibration
2. phase2 exfil seed/corpus/model 재생성 후 full 5M 안정성 검증
3. CADETS entity ordering fix 이후 full rerun
4. Rust graph mutation core의 authoritative 범위 확대
5. graph_path candidate pruning과 online score refresh의 native acceleration
6. poster/논문용 ablation: rule-only vs rule+MAGIC, snapshot vs online, Python vs Rust seam

---

## 14. 코드/문서별 빠른 인덱스

| 파일 | 발표에서의 의미 |
|---|---|
| `README.md` | 실행 방법, MAGIC baseline, paper mode, DARPA dataset 설명 |
| `docs/holmes_intermediate_schema.md` | canonical event-only 입력 계약 |
| `docs/magic_operational_baseline_v3.md` | 운영 MAGIC baseline과 full 5M 결과 |
| `docs/magic_exfil_family_design.md` | exfil coverage gap과 aux alert 설계 |
| `docs/dataset_robustness_matrix.md` | dataset별 robustness/accuracy claim |
| `docs/rust_graph_mutation_phase1.md` | Rust migration 전략 |
| `engine/io/events.py` | Event schema와 입력 검증 |
| `engine/io/cdr/darpa_tc.py` | DARPA TC adapter |
| `engine/core/graph.py` | versioned provenance graph |
| `engine/core/matcher.py` | SIGMA-style matcher |
| `engine/hsg/builder.py` | incremental HSG builder |
| `engine/hsg/online_index.py` | online prerequisite propagation |
| `engine/hsg/scorer.py` | scenario scoring |
| `engine/stream/runner.py` | runtime orchestration |
| `engine/anomaly/*` | MAGIC anomaly/synthetic match |
| `engine/noise/*` | benign/noise filtering |
| `engine/native/backend.py` | Rust backend interface |
| `native-rust/src/lib.rs` | Rust native graph/index skeleton |
| `scripts/run_engagement3_full_summary.py` | DARPA E3 full run automation |
| `scripts/compare_holmes_gt_json.py` | GT JSON comparison |
| `scripts/compare_holmes_gt_pdf.py` | GT PDF/story comparison |
| `tests/*.py` | regression/equivalence/smoke 검증 |

---

## 15. 결론

이 프로젝트의 핵심은 "APT 탐지를 단일 이벤트 탐지에서 scenario-level correlation으로 끌어올리는 것"이다. 코드 구조는 이를 위해 raw dataset 처리, graph causality, rule matching, anomaly recovery, scenario scoring, alert/story/reporting을 하나의 pipeline으로 묶었다.

중간 포스터에서 가장 강하게 주장할 수 있는 점은 다음이다.

- 대규모 DARPA TC E3 데이터를 실제로 canonicalize하고 full run까지 수행했다.
- HOLMES-style HSG를 구현하고 SIGMA/MAGIC을 연결했다.
- 운영 baseline과 연구 phase2를 분리해 결과 해석을 통제했다.
- 여러 dataset에서 run/GT comparison/robustness matrix를 축적했다.
- 성능 병목을 인식하고 online index 및 Rust seam까지 설계했다.

따라서 본 프로젝트의 의미는 단순 재현이 아니라, 논문 아이디어를 실제 대규모 heterogeneous provenance log에 적용 가능한 end-to-end 탐지 시스템으로 확장했다는 데 있다.
