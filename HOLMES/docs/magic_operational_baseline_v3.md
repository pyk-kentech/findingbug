# MAGIC Operational Baseline v3

## Scope

이 문서는 현재 기본 운영 기준선인 `operational_focus` runbook이다.

- heuristic / local-subgraph 기반
- full 5M 기준 synthetic가 최종 alert에 실제로 연결되는 버전
- `phase2 hybrid`는 별도 연구 경로로 분리
- GT 정합성 평가는 후단 semantics와 story report 기준으로 수행

## Current Baseline

현재 기본 기준선은 아래 실행 스크립트다.

```bash
/home/yoonkeun/SIGMA/HOLMES/scripts/run_magic_operational_focus_v2.sh
```

기본 warmstart는 normalized seed bank를 쓴다.

```bash
/home/yoonkeun/SIGMA/HOLMES/tmp/magic_seed_refresh_operational_20260501_050000/seed_bank_norm/operational_focus.jsonl
```

full 5M `stagefix1` 기준 요약:

- `matches = 5073`
- `alerts = 5`
- `magic_synthetic = 8`
- family: `exfil 2`, `network 2`, `recon 1`, `service 3`
- alert overlap:
  - `apt-alert-1`: synthetic `4`
  - `apt-alert-4`: synthetic `4`

해석 기준:

- `apt-alert-1`, `apt-alert-4`
  - `failed_persistence_or_follow_on`
  - interpreted stages: `Establish Foothold`, `Initial Compromise`, `Internal Recon`
- `apt-alert-2`, `apt-alert-3`, `apt-alert-5`
  - `callback_only`
  - interpreted stages: `Establish Foothold`

즉 TRACE 후반부는 더 이상 운영 baseline에서 raw `Exfiltration` 중심으로 읽지 않는다.

## Primary Script

seed refresh는 아래 스크립트를 기준으로 한다.

```bash
/home/yoonkeun/SIGMA/HOLMES/scripts/refresh_magic_operational_seed_bank.sh
```

full run이 끝나면 family report를 같이 본다.

```bash
python - <<'PY'
import json
from pathlib import Path
base = Path('/home/yoonkeun/SIGMA/HOLMES/tmp/magic_operational_focus_run_v3')
summary = json.loads((base / 'summary.json').read_text())
print(json.dumps(summary.get('magic_family_report', {}), ensure_ascii=False, indent=2))
PY
```

story/GT 비교 공식 산출물:

- `story_report.json`
- `gt_comparison.json`

확인:

```bash
python - <<'PY'
import json
from pathlib import Path
base = Path('/home/yoonkeun/SIGMA/HOLMES/tmp/magic_operational_focus_5m_stagefix1')
print(json.dumps(json.loads((base / 'story_report.json').read_text()), ensure_ascii=False, indent=2)[:4000])
print(json.dumps(json.loads((base / 'gt_comparison.json').read_text())['trace_assessment'], ensure_ascii=False, indent=2))
PY
```


## Phase 2 Note

`phase2 hybrid` 실험 기준안은 operational baseline과 별도로 관리한다.
운영 runbook이 아니라 `연구 전용 runner`로 취급한다.

- 실행 스크립트:
  - `/home/yoonkeun/SIGMA/HOLMES/scripts/run_magic_phase2_hybrid.sh`
- 핵심 차이:
  - `HOLMES_MAGIC_MODE=phase2_embedding`
  - `HOLMES_MAGIC_DEDUP_MODE_BY_FAMILY='network=object_only,credential=object_only'`

현재 `phase2 hybrid`는 full 5M 기준으로도 synthetic가 alert에 붙긴 하지만,
운영 baseline을 대체할 정도의 이득은 아직 없고, full TRACE에선 안정성도 부족하다.

- `matches = 5073`
- `alerts = 5`
- `magic_synthetic = 9`
- family: `network 2`, `recon 1`, `service 3`

다만 `network/exfil` 전용 연구 경로에서는 `exfil`을 메인 top alert가 아니라
`aux alert`로 export할 수 있다.

- output:
  - `aux_alerts.jsonl`
- summary:
  - `magic_aux_alerts`
- full 5M aux 기준:
  - `count = 2`
  - `families = ["exfil"]`

즉 운영은 `operational_focus`, 연구는 `phase2 hybrid`, exfil 출력은 `aux alert`로 분리한다.
운영 문맥에서는 phase2 결과를 참고 실험값으로만 본다.

현재 판단:

- `MAGIC 1차 이식`: 완료
- `operational full baseline`: 완료
- `phase2 exfil full 운영화`: 미완

phase2 network/exfil full run이 끝나면 아래 두 개를 본다.

```bash
python - <<'PY'
import json
from pathlib import Path
base = Path('/home/yoonkeun/SIGMA/HOLMES/tmp/magic_phase2_network_exfil_aux_5m_eval')
summary = json.loads((base / 'summary.json').read_text())
print(json.dumps(summary.get('magic_aux_alerts', {}), ensure_ascii=False, indent=2))
PY
```

```bash
ls /home/yoonkeun/SIGMA/HOLMES/tmp/magic_phase2_network_exfil_aux_5m_eval/aux_alerts.jsonl
```
