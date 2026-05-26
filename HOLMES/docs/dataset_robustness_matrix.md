# Dataset Robustness Matrix

Date: 2026-05-21

Scope checked under `/home/yoonkeun/datasets`:

- `/home/yoonkeun/datasets/Engagement3/data`
- `/home/yoonkeun/datasets/darpa_tc_e3/benchmark`

## Accuracy Runs

These are full or already-complete attack-day runs with ground-truth comparison.

| Dataset | Run dir | Events | Matches | Alerts | Scenario status | Stage status | Entity status |
| --- | --- | ---: | ---: | ---: | --- | --- | --- |
| `trace_e3_attack_day1` | `tmp/engagement3_trace_e3_attack_day1_fixed_full_summary_v2` | 21,914,150 | 126,907 | 4 | `matched: 4` | `matched: 4` | `matched: 4` |
| `theia_e3_attack_day1` | `tmp/theia_canonical_full_summary_rules_v26_no_runtime_edge_objects_event_flags_profile_clean` | 4,812,909 | 9,690 | 4 | `matched: 1` | `matched: 1` | `matched: 1` |
| `fivedirections_e3_full` | `tmp/engagement3_fivedirections_e3_full_summary_v2` | 30,402,585 | 25,145 | 4 | `matched: 3` | `matched: 3` | `matched: 3` |
| `cadets_e3_full` | `tmp/engagement3_cadets_e3_full_summary_v2` | 13,880,763 | 30,376 | 4 | `matched: 1` | `matched: 1` | `matched: 1` |

Notes:

- THEIA GT treats `drakon`, `gatech`, and `allstate` as unobservable because they are not present in the available raw/canonical audit log.
- TRACE accuracy uses the corrected archive converter that reads all tar members, not only the first JSON member.
- FiveDirections accuracy uses the merged full alias across all three JSON archives.
- CADETS full alias and full run are enabled. The v2 full run confirms that campaign summary ordering keeps callback IPs ahead of non-sensitive mirrored web files, producing matched stage and entity coverage.

## Smoke Runs

These are 20k-record-per-archive robustness checks. They prove archive conversion, canonical normalization, pipeline execution, and report rendering do not crash for the available inputs. They are not full accuracy claims unless listed in the accuracy table above.

| Dataset/input | Canonical events | Matches | Alerts | GT smoke status |
| --- | ---: | ---: | ---: | --- |
| `cadets_e3_part0` | 18,200 | 15 | 4 | no GT |
| `cadets_e3_part1` | 18,506 | 129 | 4 | no GT |
| `cadets_e3_part2` | 18,568 | 37 | 4 | no GT |
| `clearscope_e3_part0` | 16,984 | 0 | 0 | no GT |
| `clearscope_e3_part1` | 16,979 | 0 | 0 | no GT |
| `clearscope_e3_part2` | 16,852 | 0 | 0 | no GT |
| `clearscope_e3_full` | 50,815 | 0 | 0 | no GT |
| `fivedirections_e3_part0` | 16,551 | 66 | 4 | no GT |
| `fivedirections_e3_part2` | 16,406 | 54 | 4 | no GT |
| `fivedirections_e3_part3` | 16,195 | 56 | 4 | no GT |
| `fivedirections_e3_full` | 49,152 | 174 | 4 | sample partial; full accuracy matched |
| `theia_e3_1r` | 18,064 | 83 | 4 | no GT |
| `theia_e3_3` | 17,077 | 57 | 4 | no GT |
| `theia_e3_5m` | 18,300 | 152 | 4 | no GT |
| `theia_e3_attack_day1` | 17,244 | 55 | 4 | sample partial; full accuracy matched |
| `trace_e3_part0` | 16,475 | 4 | 4 | no GT |
| `trace_e3_attack_day1` | 13,694 | 257 | 4 | sample partial; full accuracy matched |
| `trace_e3_full` | 30,169 | 257 | 4 | sample partial; attack-day full accuracy matched |
| `benchmark_trace_attack_100k` | 13,694 | 257 | 4 | no GT |
| `benchmark_trace_attack_full` | 13,694 | 257 | 4 | no GT |

## Current Claim

Robustness is now established at two levels:

1. Ground-truth accuracy is established for the configured GT datasets: TRACE attack day, THEIA attack day, FiveDirections full, and CADETS full.
2. CADETS full processing is established on the merged full audit log, with matched stage and entity coverage for the observable GT tokens.
3. Parser/pipeline smoke robustness is established for all Engagement3 JSON archive aliases, including the merged CADETS/ClearScope/FiveDirections/TRACE aliases, and both local DARPA TC E3 benchmark JSONL files under `/home/yoonkeun/datasets`.

This does not claim full ground-truth accuracy for ClearScope because no ClearScope scenario is registered in `configs/darpa_e3_ground_truth.json` and no full ClearScope canonical run has been completed yet.
