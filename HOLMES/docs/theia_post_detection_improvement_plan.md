# THEIA Post-Detection Improvement Plan

## Goal

THEIA E3 6r detection enablement is functionally complete. The next goal is not to add more one-off detections, but to improve:

- alert precision around `summary-campaign-1`
- full-run performance beyond the current Python matcher path
- reproducibility across other DARPA E3 TA1/host datasets

This plan starts from the committed baseline:

- commit: `0b93eed Enable THEIA E3 full-summary detection`
- run dir: `/home/yoonkeun/SIGMA/HOLMES/tmp/theia_canonical_full_summary_rules_v13`
- events processed: `4,812,909`
- matches: `9,690`
- alerts: `4`
- latest optimized throughput: about `9.8k events/s` by summary metrics, `9.9k events/s` by final progress output
- GT result: `stage_status=matched`, `entity_status=partial`, `overall_status=partial`

The `overall_status=partial` is not currently treated as a detector miss. Raw THEIA tarballs, reduced stream, and canonical stream do not expose `allstate`, `drakon`, or `gatech` as meaningful token-boundary entities.

## Non-Goals

- Do not keep adding broad THEIA-specific selectors just to force `overall=matched`.
- Do not treat absent GT entity tokens as detector failures.
- Do not commit large `tmp/` run artifacts.
- Do not mix this work with unrelated `SIGMA_rule_extract` or generated rule churn.

## Track 1: Precision Improvement

Status: implemented in the text report renderer. Core alert JSON keeps full entity detail; `report.txt` now separates campaign coverage from representative trace findings and caps displayed IP/process lists with `+N more` summaries.

### Problem

`summary-campaign-1` is useful for campaign-level stage coverage, but it is broad. It aggregates many IPs and process GUIDs, which can make the report look less precise than the underlying stage coverage.

Current behavior:

- campaign aggregate captures all required stages
- top scenario is analyst-useful for high-level coverage
- entity list is noisy because it includes many process GUIDs and repeated external IPs

### Target Outcome

Keep `summary-campaign-1` for coverage, but add a narrower trace view that is easier to defend:

- top campaign remains available
- report highlights a small number of representative process/IP chains
- GT comparison can cite both campaign coverage and best narrow trace

### Tasks

1. Add compact representative trace extraction.
   - Input: `top_scenarios`, alert entities, match metadata.
   - Output: top N process/IP/entity chains ranked by stage diversity and entity-token hits.
   - Keep this in report/debug artifacts, not in core alert semantics first.

2. Cap noisy entity display.
   - Show first few process GUIDs and external IPs.
   - Add counts such as `+73 more process GUIDs`.
   - Preserve full raw entities in JSON artifacts.

3. Separate coverage aggregate from trace findings.
   - Report labels:
     - `Campaign Coverage Finding`
     - `Representative Trace Findings`
   - This prevents readers from interpreting the aggregate as a single exact attack path.

4. Add precision regression tests.
   - Ensure campaign aggregate still covers all stages.
   - Ensure rendered report does not dump unbounded entity lists.
   - Ensure narrow trace section is deterministic.

### Acceptance Criteria

- THEIA v13-equivalent run still emits all four required GT stages.
- `report.txt` clearly distinguishes aggregate coverage from representative traces.
- No more than a small fixed number of process GUIDs/IPs are printed per finding.
- JSON artifacts retain full detail for audit.

## Track 2: Performance Improvement

Status: in progress. The Python matcher now records rule-event candidate counts, event-prefilter savings, Sigma evaluations, and binding attempts in `performance_metrics`. THEIA runs also opt into batch matcher precompute via `HOLMES_MATCHER_BATCH_PRECOMPUTE=1`, so the matcher can evaluate each process batch once instead of re-entering the full rule loop per event. Offline runs also skip graph edge-hook materialization, prev-version graph edges use a narrow fast path, detailed graph sub-timers are opt-in, runtime/provenance edge storage no longer allocates two records per edge, semantic relation registration avoids redundant per-event copying/normalization on the hot path, the default graph add path bypasses per-event profiling wrappers, tracker no-op events now return before doing relation/privilege propagation work, and THEIA full-summary can skip materializing runtime edge objects while retaining typed graph adjacency and edge counts.

Latest measured profile:

- run dir: `/home/yoonkeun/SIGMA/HOLMES/tmp/theia_canonical_full_summary_rules_v26_no_runtime_edge_objects_event_flags_profile_clean`
- events: `4,812,909`
- matches: `9,690`
- alerts: `4`
- GT result: `stage_status=matched`, `entity_status=partial`, `overall_status=partial`
- throughput: about `9.8k events/s` by summary metrics, `9.9k events/s` by final progress output
- matcher time: `36.0s`
- graph add time: `117.1s`
- tracker update time: `42.0s`
- hsg update time: `9.8s`
- peak RSS: about `10.1GB`, down from about `12.2GB`
- matcher prefilter savings: `42,587,402 / 43,316,181` rule-event pairs, or `98.3%`
- remaining Sigma evaluations: `728,779`
- edge hook time: `0.0s` after skipping graph edge-hook materialization when online prereq is disabled

Interpretation: matcher prefiltering and batch precompute are doing useful work; matcher time dropped from `140.4s` to tens of seconds depending on run noise. Skipping graph hook materialization reduced graph add time from `264.0s` to `245.9s`; prev-version fast-pathing reduced graph add time to `214.3s`; disabling detailed graph sub-timers and unifying runtime/provenance edge storage reduced graph add time further to `186.3s`; semantic hot-path cleanup reduced graph add time to `169.6s`; the default graph fast path reduced graph add time to `128.5s`; tracker fast paths reduced tracker update time from `58.1s` to `42.0s`; and skipping runtime edge object materialization on offline THEIA full-summary reduced graph add time further to `117.1s` and peak RSS from about `12.2GB` to `10.1GB`, while preserving the same events, matches, alerts, and GT stage/entity statuses. With detailed graph timers disabled, fine-grained graph sub-timers are intentionally incomplete; use total `graph_add_time_seconds` and full-run throughput as the primary performance signals. The biggest remaining hotspot is remaining Python graph mutation plus matcher/tracker work. A Rust matcher alone may help, but a stable `>10k events/s` target likely needs native graph mutation or broader batching as well.

### Current Baseline

The current committed path improved full-run throughput to about `9.8k events/s` on THEIA 6r by summary metrics, with final progress output near `9.9k events/s`, by:

- preserving canonical CDR fields
- adding numeric field comparators such as `gte`
- allowing `event_predicate` plus Sigma `match_logic`
- indexing candidate events by `event_type` / `op`
- adding THEIA rule-level event-type prefilters
- evaluating matcher batches once per process batch
- skipping offline graph edge hooks
- fast-pathing prev-version graph edge creation
- making detailed graph sub-timers opt-in via `HOLMES_GRAPH_DETAILED_TIMERS=1`
- storing runtime/provenance edge metadata in one record instead of two
- avoiding redundant semantic relation list copies and relation canonicalization on the graph hot path
- bypassing per-event graph profiling wrappers when `HOLMES_GRAPH_DETAILED_TIMERS=0`
- skipping taint/privilege tracker work for no-op events on the hot path
- skipping runtime edge object materialization for THEIA offline full-summary via `HOLMES_STORE_RUNTIME_EDGES=0`

### Problem

The matcher still runs a Python-heavy rule/event evaluation loop. `HOLMES_MATCHER_WORKERS=4` was not helpful in the tested path because process sharding overhead offset parallelism.

### Target Outcome

Reach a stable throughput target above `10k events/s` for THEIA 6r full-summary without reducing alert quality.

### Tasks

1. Add matcher performance counters.
   - Count candidate events per rule.
   - Count selector evaluations per rule.
   - Count field-match evaluations per rule.
   - Emit to `debug/metrics.jsonl` or a separate matcher profile artifact.

2. Compile rule-level prefilters more generally.
   - Extract mandatory exact `event_type` selectors from Sigma conditions when safe.
   - Avoid requiring each YAML rule to manually define `event_predicate`.
   - Keep explicit `event_predicate` as an override/fast path.

3. Cache hot field lookups.
   - Per-event case-insensitive lookup already exists at field level.
   - Extend profiling before adding broader caches.
   - Avoid memory-heavy caches over all 4.8M events unless measured.

4. Evaluate native/Rust matcher path.
   - Candidate scope:
     - simple field extraction
     - exact/contains/numeric comparators
     - selector condition evaluation
   - Keep Python rule loading and report generation initially.

5. Re-test multiprocessing only after reducing serialization overhead.
   - Larger batches may help only if worker startup and event serialization are controlled.
   - Do not make multi-worker default until measured.

6. Reduce graph bookkeeping overhead.
   - Profile and optimize version-transition edge creation.
   - Avoid materializing full edge views when hooks can consume lightweight edge data.
   - Keep HSG/online-index semantics unchanged; benchmark before and after on THEIA 6r.

### Acceptance Criteria

- Full THEIA 6r run stays semantically equivalent to v13:
  - `events=4,812,909`
  - `matches=9,690` or an explained equivalent
  - `stage_status=matched`
- Throughput target: `>10k events/s` sustained, or documented blocker with metrics.
- Focused tests plus one full run pass.

## Track 3: Other DARPA E3 TA1/Host Expansion

### Problem

THEIA is now enabled, but this does not prove CADETS, TRACE, FiveDirections, or ClearScope are equally stable under the same canonical pipeline and reporting contract.

Available archives are under:

- `/home/yoonkeun/datasets/Engagement3/data/cadets/`
- `/home/yoonkeun/datasets/Engagement3/data/trace/`
- `/home/yoonkeun/datasets/Engagement3/data/fivedirections/`
- `/home/yoonkeun/datasets/Engagement3/data/clearscope/`
- `/home/yoonkeun/datasets/Engagement3/data/theia/`

### Target Outcome

Create a reproducible dataset matrix:

- raw archive conversion status
- reducer status
- canonicalization status
- full-summary completion
- alert count
- GT comparison status where GT exists

### Tasks

1. Build a dataset inventory script.
   - List E3 archives.
   - Detect TA1/source names.
   - Report JSON/bin availability and sizes.

2. Standardize archive-to-canonical commands.
   - One script wrapper per dataset family, or one parameterized script.
   - Avoid hardcoded THEIA-only paths except as defaults.

3. Run smoke subsets first.
   - 10k events
   - 100k events
   - then full run

4. Add dataset-specific normalization gaps only when observed.
   - Do not preemptively add selectors.
   - Use canonical schema contract as the boundary.

5. Create comparison reports.
   - `tmp/<dataset>_canonical_full_summary_<version>/report.txt`
   - `gt_json_comparison.json` when ground truth mapping exists

### Acceptance Criteria

- At least one non-THEIA E3 dataset completes canonical full-summary.
- Dataset matrix is committed as a small markdown or JSON summary.
- Any dataset-specific caveat is tied to observed raw/canonical evidence.

## Recommended Order

1. Precision reporting cleanup.
2. Matcher profiling counters.
3. General compiled prefilter extraction.
4. One non-THEIA dataset smoke run.
5. Native/Rust matcher feasibility only after Python metrics identify the hot path.

## Current Evidence To Preserve

Useful commands and facts:

```bash
cd /home/yoonkeun/SIGMA/HOLMES

PYTHONPATH=/home/yoonkeun/SIGMA/HOLMES pytest -q \
  tests/test_03_rules_loader.py::test_event_predicate_op_and_event_type_together_rejected \
  tests/test_03_rules_loader.py::test_event_predicate_invalid_key_rejected \
  tests/test_04_matcher.py::test_matcher_combines_event_predicate_with_sigma_match_logic \
  tests/test_04_matcher.py::test_matcher_generates_one_match_for_event_type_predicate_rule \
  tests/test_04_matcher.py::test_matcher_supports_numeric_gte_field_match \
  tests/test_04_matcher.py::test_darpa_rules_match_theia_canonical_process_fields \
  tests/test_compare_holmes_gt_json.py \
  tests/test_07_e2e_cli.py::test_run_pipeline_full_summary_adds_campaign_aggregate_alert
```

Expected:

```text
9 passed
```

THEIA raw token-boundary check:

```bash
for f in /home/yoonkeun/datasets/Engagement3/data/theia/*.json.tar.gz; do
  echo "===== $f ====="
  tar -xOzf "$f" 2>/dev/null | \
    LC_ALL=C grep -iE '(^|[^[:alnum:]_])(allstate|drakon|gatech)([^[:alnum:]_]|$)' | head -20
done
```

Expected:

```text
no token-boundary hits
```

Report wording:

```text
HOLMES detected all required kill-chain stages for THEIA E3 attack-day1.
The remaining partial status is due to entity-token coverage: allstate,
drakon, and gatech are not present as meaningful observable tokens in the
THEIA raw tarballs, reduced stream, or canonical stream.
```
