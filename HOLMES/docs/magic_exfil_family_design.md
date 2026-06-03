# MAGIC Exfil Family Design

## Problem

`scenario-m1206`, `scenario-m1617`는 기존 MAGIC overlap이 0이었다.

- 둘 다 사실상 `Exfiltration` 중심 alert
- 기존 MAGIC family는 `credential/network/recon/service` 중심
- 즉 threshold가 아니라 coverage gap이었다


## v1 Direction

첫 구현은 `burst_external_transfer` heuristic을 `exfil` family로 분리하는 것이다.

핵심 아이디어:

- external IP 대상
- transfer tool / transfer context
- byte volume threshold가 일정 수준 이상


## Wiring

연결 지점:

- [heuristic.py](/home/yoonkeun/SIGMA/HOLMES/engine/anomaly/heuristic.py:1)
- [local_subgraph.py](/home/yoonkeun/SIGMA/HOLMES/engine/anomaly/local_subgraph.py:1)
- [phase2_online.py](/home/yoonkeun/SIGMA/HOLMES/engine/anomaly/phase2_online.py:1)
- [multi_family.py](/home/yoonkeun/SIGMA/HOLMES/engine/anomaly/multi_family.py:1)


## Success Condition

최소 성공 조건은 이렇다.

- `scenario-m1206` 또는 `scenario-m1617`에서 synthetic overlap이 생길 것
- `scenario-m1000`은 다시 과증폭되지 않을 것


## Next Step

실제 효과 평가는 아래 순서로 본다.

1. seed bank refresh
2. phase2 corpus export
3. phase2 model retrain
4. 500k/5M compare
