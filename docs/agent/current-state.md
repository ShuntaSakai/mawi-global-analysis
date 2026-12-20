# Current State

## Selection and analysis

| Entry point | Input and outputs |
| --- | --- |
| `run_pipeline.py` | `baseline`, `threshold_exploration`, and `scan_source_driven_removal` use IPv4 TCP/UDP BPF in Aguri3. The pipeline records canonical flows, Aguri candidates, corrected prefix ledgers and both membership scopes. |
| `mawi_global_analysis.agurim_prime` | Direct Agurim RLS reads IPv4 TCP/UDP canonical records. The packet, byte and flow runs can be validated and compared through `rls_weight_comparison`, including normalized /24 and native views. |
| `mawi_global_analysis.aguri_two_stage` | Aguri3 consumes the same record scope and passes the serialized weighted residuals to Agurim. Its comparator validates the three weights and writes exact native and normalized /24 CSV/JSON. |

Scan analysis retains the Raw, Strict and Broad inclusion decisions on one
fixed selected set. The source-driven config uses provisional pattern count 3
and unique targets 2 for `syn_to_rst`. See the
[execution runbook](../guide/real-data-execution-runbook.md) for preparation
and storage boundaries.

## CAIDA ingest (2026-12-08, 15-minute production 2026-12-13)

CAIDA 2024-07-18 19:00 UTC (160 GiB, Ethernet, header-only, ~59 Gbps) carries ~29%
of packets in MPLS. `scripts/decap_mpls.py` (`mpls-decap-v2`; v2 keeps the
observed original length) strips label stacks in front of IPv4/IPv6 before
`run_pipeline.py`, so flows and Aguri3 see the same packets with no
pipeline/BPF/config change. `flow.py` counts capture-truncated frames that dpkt
cannot decode at the Ethernet layer as `capture_truncated_undecodable`. Do not use
`extract_capture_window.py` on header-only traces (it overwrites the original
length).

The 15-minute window (~7.4e9 packets, ~2.1e8 flows) is processed with two
byte-identical scale-outs:

- `run_pipeline.py --flow-partitions N --flow-workers W [--flow-scratch DIR]`
  routes packets by unordered IP pair (`flow_partition.py`, `ip-pair-crc32-v1`),
  aggregates partitions in parallel with the unchanged `flow.py` and merges by
  original record index. `flows.csv` and `flow_manifest.json` equal the
  single-process cache (same fingerprint); `flow_partition_run.json` records the
  run. `flow_stage.py` is deliberately unchanged to preserve saved artifact identities. No-timeout profiles only.
- `streaming_stages.py` replaces the whole-table reads of membership,
  scan-stats, scan-labels and the label-artifact check (1e6-row chunks, sender
  buckets for scan windows). `membership.py`, `scan_windows.py` and
  `scan_labels.py` are unchanged (covered by saved implementation identities).
  `scripts/verify_streaming_stages.py` rebuilds a finished run's artifacts and
  compares hashes.

Real-data checks: partitioned flows matched the single-process cache for CAIDA
1 min (14,509,218 flows; 26m50s vs 3h26m) and MAWI 202604081400 (35,866,348
flows); chunked stages matched both a whole-table recomputation (CAIDA 1 min,
681 MB vs 18.1 GB) and the old-code MAWI run `agurim-ipv4-tcp-udp-v4`. The
CAIDA 1-minute data was made with `mpls-decap-v1`; its analysis numbers must not
be mixed with v2 results.

The 15-minute production run (`caida-20240718-1900-15m`, mpls-decap-v2,
2026-12-10 to 12-13) is complete: 144,687,991 canonical flows, Overall IPv4
TCP/UDP 134,853,081, selections of 25 (Aguri3 volume), 9 (two-stage flow) and 30
(Random) native prefixes, the three KS bundles with figures, port composition,
traffic classes with port details and the Phase 2 `web` size report. Two fixes
came out of it: `aguri.py` streams gzip captures to Aguri3 on stdin (`-r -`)
instead of decompressing to `/tmp` (cache identity unchanged; 1-minute
candidates identical), and flow-weighted two-stage conversion saturates byte
fields above 2^32−1 and audits the excess (19 flows, 74,941,602,809 B cut; flow
selection and KS unaffected; packet/byte modes still stop). The MAWI two-stage
flow run was rebuilt on flows-v4 with the current code and selected the same 18
prefixes with byte-identical KS CSVs. Timings, disk use and the full command
sequence are in [the CAIDA ingest guide](../guide/caida-ingest.md).

`tests/test_aguri_two_stage_c.py::test_legacy_quickmerge_and_multiblock_controls_match`
fails intermittently (1 of 20 runs on 2026-12-10): with `-H 10` the aguri3
producer/consumer scheduling changes the discounted packet total (3700 vs 7300).
It predates this work.

## Removed workflows (2026-12-08)

Unused by the thesis analysis and removed with their tests: the DITL one-packet
context workflow (`one_packet_context*`, `ditl_*`, `run_one_packet_context.py`,
`run_ditl_one_packet_context.py`, `download_ditl_chunk.py`,
`scripts/report_ditl_disk_preflight.py`), the multi-dataset batch runner
(`batch.py`, `run_batch.py`, `datasets/`), all notebooks 01-06 with
`comparison.py` and `flow_length_individual.py`, and the notebook-only loaders in
`io.py` (`load_run` stays). `flow_length.py`, `host_counts.py`,
`flow_length_cache.py`, `prefix_dashboard.py`, `prefix_ip_behavior.py` and
`capture_window.py` stay: the KS, port-composition, two-stage, normalized24 and
Agurim prime code import them, and KS/port-composition code identity hashes
`flow_length.py`. Historical sections below still mention the removed items.

## RLS weight comparison phase 1 (2026-11-04)

A read-only validation API and `--validate-only` CLI check three saved
canonical-input packet/byte/flow runs for the same input/build/implementation
identity, threshold 1%, disable-heuristics 2, corrected selection and Raw
normalized-/24 evaluation settings. They reuse existing run/cache/producer
checks, verify artifact hashes and row counts and reconstruct the corrected
prefix ledger. They do not execute RLS or compute ECDF/coverage, and do not
reconstruct every membership edge. See [the comparison guide](../guide/rls-weight-comparison.md).

The pre-change full-suite baseline on 2026-11-04 was 686 passed and the same
three Notebook 06 failures recorded above. Final verification: new validation
tests 63 passed; full suite 749 passed and those same three failures;
`git diff --check` passed. Three independent-review findings about converter
audit consistency/type handling and mandatory build provenance were reproduced
with 12 failing regression cases and fixed. Synthetic verification of this new
phase is separate from real MAWI validation; no scientific result is asserted.

## Normalized24 statistics phase 2 (2026-11-04)

Shared Raw /24 analysis adds exact packet/byte totals and mean packet count in
schema 2, preserving quantile/rate/histogram semantics and flow_id-deduplicated
union membership. An optional single-run export streams exact integer
frequencies to CSV and records their hash/schema with the existing provenance
in summary.json; no frequency array is embedded in the default payload/HTML.
Jaccard, coverage, ECDF figures and comparison manifests remain phase-3 work.
See [the statistics guide](../guide/normalized24-statistics.md).

The pre-change baseline was 749 passed and the same three pre-existing
Notebook 06 failures. All ten stage-1 files matched their recorded verification
hashes before this phase. Verification: normalized24 51 passed (16 new cases),
combined normalized24/prime/C/phase-1 tests 163 passed; full suite 765 passed
with the same three pre-existing failures. Independent review found no
actionable issues and independently reran all 51 normalized24 tests.
`git diff --check` passed. Real MAWI execution/performance is not asserted.

## RLS comparison dashboard phase 3 (2026-11-04)

The comparison generator validates the three existing runs, reuses phase-2
exports, compares disk-backed flow-ID masks and exact frequency tables, and
saves coverage, prefix/flow Jaccard, exact ECDF counts and descriptive KS with
integer numerator/denominator. It publishes independent CSV/JSON artifacts,
an offline four-tab interactive HTML, and a hash-bound comparison manifest last.
Validation-only CLI behavior remains available. Input extraction/RLS and
existing data/run/cache files are not modified.

Verification: focused phase-1/2/3 tests 138 passed; final full suite 789 passed
with the same three pre-existing Notebook06 failures (baseline 765/3). A final
UI-specific run passed 24 tests. Independent review verified 500 randomized
exact-KS/bound cases; its schema-display gap was reproduced and fixed. Actual
generated populated and empty synthetic HTMLs passed offline browser controls
with zero console/page errors. A separate render-only stress fixture with 20000
/24s and 4x2000 displayed ECDF points remained responsive; this is not a MAWI
runtime/performance claim. See [dashboard guide](../guide/rls-weight-comparison-dashboard.md).

## Real-data validated

No completed raw-PCAP end-to-end validation is recorded here. The existing
real-data execution runbook states that the `202604081400` workflow was
deferred on the current machine because local storage was insufficient during
canonical-flow generation. A full raw-data run remains separate work and must
be reported with its actual environment, inputs, manifest, and review result.

## Provisional decisions and attention points

- The strict and broad removal configuration exists and is executable. Its
  current provisional thresholds are pattern count 3 and unique targets 2.
  They are experiment settings, not scientific conclusions.
- Historical plans and milestone documents remain in the repository for
  context but are not current specification authority.
- Existing result artifacts and executed notebooks are evidence to inspect,
  not by themselves proof of real-data validation or scientific findings.

## Flow, packet and byte top 30 observed /24s

`mawi_global_analysis.ranked_prefix_selection` reads a saved no-timeout
`flows-v4` cache and ranks all observed IPv4 TCP/UDP endpoint /24s by their
exact source-or-destination flow, packet and original-frame byte totals. The distinct rankings use
numeric address order for ties. Batch generation shares one SQLite population
and one membership pass per reconstruction. The selector records both native
and normalized membership and publishes each success manifest last.

The five current methods are volume, two-stage flow count, top /24 by flow
count, packet count and byte count. The byte extension has synthetic evidence only.
Use `--with-byte` to validate and reuse the four saved Web12 bundles. See [the ranked selection guide](../guide/ranked-prefix-selection.md)
for reuse of saved Service Port v3 and Phase 1/2 bundles and MAWI/CAIDA execution.
The new rankings have fixture evidence. Runtime and disk usage on the full
production captures remain unmeasured.

## Original-length byte counts (2026-12-01)

- Flow schema `flows-v4`: `byte_count`/`frame_byte_count` and directional
  bytes sum PCAP/PCAPNG original frame lengths; `ip_byte_count` sums declared
  IP lengths, matching `mawi-protocol-analysis`. Previously both counted the
  captured (payload-removed) bytes. Transport payload bytes stay captured.
- The PCAPNG reader previously reported the block length as the original
  length; it now reports the EPB/PB `pkt_len`.
- Not yet regenerated on real data. Existing results built on `flows-v3` keep
  valid packet/flow counts but captured-length byte totals. Byte-weighted
  selections (Agurim prime and two-stage byte modes) can change, and the
  canonical Agurim input rejects any flow above 2^32-1 bytes.

## Flow-size KS figures (2026-11-29)

`mawi_global_analysis.flow_size_ks` aggregates exact per-native-prefix
flow-size frequencies and exact KS versus Overall IPv4 from a saved baseline run
(`aggregate`), then renders 4-column paper PDFs/PNGs for the KS, packet, byte and
flow-count orders plus a sort-switching offline HTML (`render`). Synthetic tests
only (`tests/test_flow_size_ks.py`); the 202604081400 baseline run has not been
processed with it here. See [the flow-size KS guide](../guide/flow-size-ks.md).
`aggregate --selection-run <run>` takes the selected native prefixes from another
run (two-stage Aguri or ranked /24) while Overall and flows stay those of `--run`;
per-prefix flow counts must match that run's native edges.
散布図は新方針（ポート構成の集計 → 通信分類 → ヒートマップ・100%積み上げ横棒・散布図ダッシュボード）で作り直す予定。

## Port composition (2026-12-07)

`mawi_global_analysis.port_composition aggregate` exports per-native-prefix and
Overall (protocol, service port, prefix_role) flow/packet/byte counts and shares
plus a per-prefix summary, reusing the KS aggregation through its new
`analyze_run(extra_columns=..., on_chunk=...)` hook (KS output unchanged on the
synthetic tests). `--ks-bundle` takes the run and selection run from a KS output
and stops on any total mismatch. The service-port rule lives in
`mawi_global_analysis.service_port`. A v1 run on 202604081400 (2026-12-08)
matched KS n for all three selections, but 39.5% of Overall flows fell to the
same-tier smaller-port fallback; schema v2 now decides same-tier flows by the
TCP SYN receiver or leaves them undetermined. The v2 run on 202604081400
(2026-12-08; volume 32, flow-count 18, Random n30) matched KS flow, packet and
byte totals for every prefix and Overall, with one identical Overall composition
across the three selections. Overall rule basis: tier 59.9%, syn_receiver 35.9%,
undetermined 3.6%, equal 0.5%, preferred 0.1%. No scientific conclusion is recorded here.

## Traffic classes and figures (2026-12-08)

`mawi_global_analysis.traffic_class` classifies a port-composition-v2 bundle with
the hand-curated table `configs/traffic-classes.yaml` (`classify`) and renders
per-method heatmaps and 100% stacked bars plus one scatter dashboard for up to
five selection methods (`render`). The scatter's two axes are chosen in the page
from D, top class share, x*, flows, packets and bytes (opens on D versus top class
share; count axes logarithmic). `classify` stops unless flows, packets and bytes of
Overall and every prefix equal the KS bundle (2026-12-10). Synthetic
tests only (`tests/test_traffic_class.py`); not yet run on 202604081400. See
[the traffic class guide](../guide/traffic-class.md).

## Verification and evidence

Tests cover schemas, cache identity, both membership scopes, scan logic and
compiled selectors on synthetic inputs. A real-capture run needs its own input,
configuration, output manifest and reviewed results.

The three known Notebook 06 test mismatches went away with the notebook on
2026-12-08. The [flow-length guide](../guide/prefix-flow-length-histograms.md)
documents the remaining `flow_length` analysis API.

## Web12 flow anatomy supplement

`mawi_global_analysis.web_flow_anatomy` reads the saved four-method Web12
Phase 2 selections and baseline canonical CSV. It checks identities and all
12 class totals, then exports exact all/ge2 statistics and web packet-duration
histograms separately. Selection, KS, adjustment and cache identities are unchanged.
Synthetic tests only. With `--pcap`, the inclusive bounds are the first and
last packet timestamps in file order from the SHA-256-verified baseline input
(post-MPLS decapsulation for CAIDA). The explicit JSON workflow retains its
half-open 900-second window. Neither mode estimates bounds from flow rows.
See [definitions and Linux commands](../guide/web-flow-anatomy.md).

## Web12 Phase 2 TCP exclusion supplement

`mawi_global_analysis.web12_exclusion` keeps the main Web12 analysis unfiltered
and reuses its saved Native Prefixes for the four required methods plus
`top24_byte` when available. It removes only IPv4 TCP flows satisfying
`packet_count - syn_count - rst_count == 0` from both Overall and each Prefix.
UDP and negative remainders stay. Every nonempty Prefix is evaluated. Empty
Prefixes retain counts and blank KS fields.

The supplement checks the unfiltered recount against all three saved Phase 2
CSVs and reconciles removed and retained flows per population and class.
It publishes separate renderable bundles, before/after tables, boundary
diagnostics and provenance. Only synthetic fixtures have been verified for
this condition. The Linux runs and interpretation remain pending.
See the [Web12 supplement guide](../guide/traffic-class.md#web12-の補助条件未確立-tcp-フローの除外).
