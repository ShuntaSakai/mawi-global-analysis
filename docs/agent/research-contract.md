# Research Contract

This document records research semantics that are implemented and tested in the
current repository. Change them only through an explicit research/design
decision, with corresponding configuration, implementation, test, cache, and
provenance updates where applicable.

## Flow observations

- TCP and UDP flows use a bidirectional, direction-independent 5-tuple key.
- Canonical `src_*` and `dst_*` fields retain the direction of the first
  observed packet. They do not establish initiator/responder, client/server,
  traffic direction, or intent.
- TCP initiation facts use `initial_syn_sender_*` and
  `initial_syn_receiver_*`. They are populated only after an observed plain
  SYN (`SYN=1`, `ACK=0`).
- `byte_count` is the original Ethernet-frame total and equals
  `frame_byte_count`: the sum of PCAP/PCAPNG record original lengths
  (`orig_len`), including link headers; FCS presence depends on the capture.
  MAWI removes payloads, so captured lengths are not used.
  For MPLS-derived analysis captures (`mpls-decap-v2`), the source record's
  original length is preserved including MPLS label bytes; only the stored
  frame and captured length are rewritten to expose the inner IP header.
  Regenerate v1-derived captures and dependent results from the original input.
- `ip_byte_count` sums the declared IP length (IPv4 Total Length, IPv6 40 +
  Payload Length). A TCP/UDP packet whose declared IP length is shorter than
  its IP header or exceeds the original frame after the Ethernet/VLAN/MPLS
  header is skipped and counted as `ip_length_exceeds_original_frame`.
  Frame and IP bytes match the protocol repository's `original_frame_bytes`
  and `ip_packet_bytes`.
- `transport_payload_byte_count` and `transport_payload_observed` still use
  captured transport payload, which MAWI payload removal usually makes zero.
- Flow schema `flows-v4` marks these byte definitions. `flows-v3` caches
  counted captured lengths and are not reused; results derived from them keep
  their packet and flow counts but not their byte totals.

## Prefix analysis

- Selectors take IPv4 TCP/UDP input. The PCAP path supplies one BPF filter
  `ip and (tcp or udp)` to Aguri3 and records the options in the Aguri cache
  fingerprint and invocation provenance. Direct Prime and Two-stage encode
  only IPv4 records with IP protocol 6 or 17.
- The corrected IPv4 experiment builds candidates from both Aguri
  `src_prefix` and `dst_prefix` fields, selects eligible prefixes of length
  `/24` or longer, and uses `src_ip in prefix OR dst_ip in prefix` membership.
- `src_match` and `dst_match` are retained as first-observed-direction facts;
  they must not be converted into endpoint roles.
- Native selected-prefix analysis and normalized `/24` analysis are distinct.
  A normalized `/24` recomputes membership over the full containing `/24`; it
  is not a relabelled narrower subnet.
- Shared Raw /24 statistics use canonical packet_count and byte_count. Each
  /24 and the flow_id-deduplicated selected union have exact integer totals;
  empty distributions have zero totals and null means. Schema 2 adds these
  fields without changing quantiles/rates/histograms. Exact frequency CSVs
  stream from SQLite with a provenance-bearing single-run summary; see
  [the statistics guide](../guide/normalized24-statistics.md).
## Agurim prime experimental condition

- Agurim prime is a separate Raw selection condition: one canonical bidirectional
  IPv4 TCP/UDP flow contributes one independent flow count to the existing RLS/HHH
  structure. Source/destination orientation remains first observed.
- HHH discounted residual counts are not exact native or normalized-prefix flow
  populations. Recompute membership and deduplicated distributions from canonical
  observations using the same corrected rules above; use every normalized /24.
- Compare canonical-input flow, byte and packet weights using the same CSV and
  threshold/options. Raw-PCAP versus canonical-input comparisons also change
  endpoint orientation, possible scope, and one/two-stage aggregation; do not
  attribute all differences to weighting.
- Preserve the original pinned submodule. The uncommitted local source fork is
  parent-managed as a patch; record the upstream commit, patch/fork identity,
  actual fork commit (null until published), executable checksum and converter
  identity. Keep its runs/caches separate from original Agurim. Operational and
  evidence details are in [the prime guide](../guide/agurim-prime.md).
- The phase-1 RLS weight comparator validates saved packet/byte/flow contracts
  at 1% with `-D -D`, identical canonical/binary/build identities and corrected
  Raw normalized-/24 settings. Mode-specific config hashes and prime fingerprints
  are verified within each run, not required to match across modes. Validation
  is read-only; it does not reconstruct all membership edges or compute
  distributions/coverage. Details: [comparison guide](../guide/rls-weight-comparison.md).
- Phase-3 generation starts only after that validation, reuses shared exact
  statistics, and compares disk-backed deduplicated flow-ID sets. Coverage uses
  the common canonical Overall denominator; KS is descriptive with exact integer
  frequency arithmetic, not a p-value. Exact CSVs are independent of bounded
  browser display samples. Simplified ECDF intervals are shown as bounds, not
  invented exact shape. A separate comparison manifest binds all generated
  artifacts and is published last. See [dashboard guide](../guide/rls-weight-comparison-dashboard.md).

## Scan-like classification and removal

- Use cautious terms such as *scan-like*, *probe-like*, and *observed
  pattern*. An observed TCP pattern alone is not proof of malicious intent.
- MAWI observation can be asymmetric. Missing responses are therefore weak
  negative evidence.
- Threshold-free scan-window observations are separate from thresholded
  labels. Source identity for SYN-initiated patterns is
  `initial_syn_sender_ip`, not canonical `src_ip`.
- Strict window classification uses pattern-specific positive evidence:
  repeated `syn_to_rst` with configured target diversity, or an observed
  `syn_synack_rst`. `syn_only_observed` is broad expansion evidence, not an
  independent source detector.
- Removal applies only to permitted observed patterns from sources identified
  in strict windows. It does not remove all traffic from an identified source.
  The implemented invariant is `strict_removed_flow_ids` a subset of
  `broad_removed_flow_ids`.

## Artifact boundaries and reproducibility

- Raw-PCAP-derived canonical observations are reusable dataset artifacts under
  `data/<dataset>/processed/`. Run-specific interpretation belongs under
  `results/<dataset>/<run-name>/`.
- `flows.csv` stores canonical observations and stable derived facts.
  Run-specific scan labels belong in `flow_labels.csv`, not in `flows.csv`.
  Prefix selection and membership are recorded separately.
- Cache identity must include every setting that changes the cached data. Flow
  generation changes, including the inactive timeout, change the flow cache;
  scan thresholds do not.
- Run and cache provenance record input checksums, relevant fingerprints,
  configuration content and hash, code identity, executed/reused stages, and
  generated artifacts. Do not bypass identity checks or silently overwrite a
  run whose identity differs.
- Aguri execution is provenance-bearing: the repository pins an Agurim
  lineage, and executable path, version, checksum, input, and options are
  recorded for cache identity.
- `prefixes.csv` records native CIDRs in `prefix` and the selection flag in
  `selected_for_analysis`. Membership preserves separate `native` and
  `normalized_24` scopes, with first-observed direction flags. Consumers use
  artifact paths and provenance from `run_manifest.json`. The selected native
  ledger can be supplied to `mawi-protocol-analysis` for an all-IPv4-protocol
  aggregation. This repository's filter applies at selection time.

## Evidence boundary

Passing fixtures, tests, or verified golden artifacts establishes
implementation verification only. It does not establish real-data validation
or a scientific conclusion. State those evidence levels separately in reports
and documentation.

## Native scope comparison extension

The optional native comparison keeps the successful RLS selection sets fixed and
uses saved `analysis_scope=native` edges without /24 expansion. Per-prefix and
union populations use canonical observations and flow_id deduplication. Both
saved membership scopes are checked for unique, correct and complete edges;
native union is verified to be a subset of normalized24 union by ID. Statistics
reuse the normalized24 quantile/total conventions. The new native HTML and scope
comparison are separate from the preserved normalized artifacts; an additive
native extension in the comparison manifest binds actual input paths/hashes,
exact outputs and checked invariants. See [the native guide](../guide/rls-native-comparison.md).

## Canonical two-stage Aguri experiment

The new Aguri3→Agurim condition uses the same bidirectional canonical records and
independent packet/byte/flow counters in both existing C RLS stages. Main defaults
are 1% and heuristics0 in both stages, no intervals/top-k. The legacy packet-based
quickmerge remains fixed across modes. Versioned residual transport retains exact
counters and label bits; protocol deficits are audit metadata, never added HHH
candidates, while the old no-label fallback is preserved. The weighted path uses
a deterministic ready/empty buffer handoff to prevent upstream scheduling from
changing first-stage blocks; legacy AGR behavior is retained separately. Evaluate
native membership from canonical data rather than HHH residuals. The dedicated
validator binds both commands, binary/build/patch/input/wire hashes and actual
records without relaxing the direct-prime comparator. See
[the two-stage guide](../guide/aguri-two-stage.md) for unavoidable old-wire and
scheduling differences, immutable contracts and evidence limits.

## Flow-, packet- and byte-ranked observed /24 selection

Use saved no-timeout `flows-v4` canonical IPv4 TCP/UDP flows. The population
is all distinct /24 networks seen at either endpoint. For each network, count
flows and sum their canonical packet and original-frame byte counts using
source OR destination membership. Count a flow once when both endpoints share
a /24 and once in each when they differ. All observed networks are eligible,
including single-flow networks. Apply no traffic minimum or scan removal.
Selections are independent and may overlap with each other and Aguri runs.

Rank by exact flow, packet or original-frame byte total, descending, breaking ties by
ascending numeric network address. Select exactly 30 per basis and stop below
30 candidates. The same protocol scope and algorithm apply on MAWI and CAIDA.
The three rankings can share one disk-backed aggregation and one membership pass,
with reconstruction before publishing each success manifest. Schema
`ranked-prefix-selection-run-v1` binds the canonical input, totals, ranking,
and both membership scopes.

Use the same canonical CSV and capture identity for ranked selection and KS
Overall. The byte ranking sums canonical `byte_count = frame_byte_count` (PCAP orig_len).
Flow size remains bidirectional packet count and class weights remain flow shares.
`both` selects flow and packet only. `all` adds byte. Native Aguri runs can differ in length, count,
and population size. The separate protocol-composition repository uses the
ledger and the same capture/window for all-IPv4-protocol aggregation. See
[the ranked selection guide](../guide/ranked-prefix-selection.md).

## Flow-size KS versus Overall (native prefixes)

The thesis comparison of Overall versus selected prefixes reads one saved
corrected baseline run. Flow size is canonical `packet_count`. Overall is every
canonical IPv4 TCP/UDP flow of the run; IPv6 is excluded. Each prefix is a
**native** `selected_for_analysis` CIDR without /24 normalization, populated by
IPv4 `src_ip OR dst_ip`, recomputed from canonical endpoints and required to
match the saved native edges (count and order-independent flow_id fingerprint).
KS is the exact descriptive `max |F_Overall - F_Prefix|` over the union support
with integer arithmetic; `x*` is the smallest arg max; no p-value is reported.
Rendering reads only the exported bundle, rechecks its hashes and recomputes
every KS before drawing. See [the flow-size KS guide](../guide/flow-size-ks.md).

## Port composition (native prefixes)

Per-prefix (protocol, service port) composition uses exactly the KS flows,
Overall and native `src_ip OR dst_ip` membership by driving the KS aggregation
in the same pass; per-prefix flow, packet and byte totals must equal the KS
population (and a given KS bundle, whose run and selection run must match).
One service port per flow is chosen only from its two ports by the configurable
rule in `configs/port-composition.yaml` (equal; exactly one preferred port when
neither port is in the first tier; lower tier; within one tier the receiver of an
observed plain TCP SYN, otherwise undetermined with no service port), recorded with
its text hash. `prefix_role` is internal, symmetric, undetermined, server or client
from that port and endpoint membership; it is a rule label, not an observed role.
TCP SYN facts use only `initial_syn_receiver_*`. Schema `port-composition-v2`
replaced the v1 same-tier smaller-port choice; v1 and v2 outputs are not comparable.

`port-composition-v3` binds the exact traffic-class table at inference time.
The rule is equal ports, observed plain TCP SYN receiver, exactly one named
port when both are at least 1024, lower tier, exactly one named port in either
endpoint, same named class, then undetermined. Named matches use the flow's
transport protocol. A same-class result exports `class_only` and leaves
`service_port` blank without assigning a client or server. V3 verifies saved
KS frequencies and original statistics when a KS bundle is supplied. The
legacy v2 rule and bundle consumers remain available.

## Traffic classes (native prefixes)

Traffic classes are labels from a hand-curated (protocol, service_port) table in
`configs/traffic-classes.yaml` (first listed class; otherwise other_wellknown up to
`wellknown_max`, other_registered, or undetermined without a service port or
`class_only`). IANA registrations are display metadata. Shares include
undetermined flows in the denominator. The dominant
class needs `dominant_min_share`, else `mixed`. `many_ports_syn` is a prefix-level
observed-pattern marker with configurable thresholds (distinct keys, top key share,
prefix-side SYN sender share, one-packet share); it states no intent and does not
change the class composition. Classification reads only a hash-verified
port-composition-v2 or v3 bundle and the KS bundle it was matched to. Phase 1 adds
`realtime`, `file_transfer`, and `database` as service candidates inferred from
the saved protocol and service port. Service candidates do not identify the
actual application protocol. Additional communication behavior analysis is a
separate future phase. See [the traffic class guide](../guide/traffic-class.md)
and [the port composition guide](../guide/port-composition.md).

The current 12-class table groups UDP/443 with TCP/80, 443, 8080 and 8443
under `web` to account for possible HTTP/3 traffic. This port label does not
establish HTTP/3 use. Keep historical 13-class bundles separate. Recount
Web packet-count frequencies before normalization, then weight Overall
class CDFs by each native prefix's flow shares for the adjusted KS.

Compare A (45 assignments, v2), B (52 assignments, v2), and C (52 assignments,
v3) against the same saved canonical population. B reuses the saved v2 port
layout. C reads the canonical CSV. Its optional Overall comparison applies
both rules to every canonical IPv4 TCP/UDP flow, with the same 52 assignments
on both sides. The transition counts use canonical flow, packet and byte
totals and must reconcile with the respective B and C class totals.
