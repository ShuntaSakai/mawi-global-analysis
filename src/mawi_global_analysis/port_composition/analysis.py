"""Per-native-prefix communication composition by (protocol, service port).

The flows, Overall and prefix membership are exactly those of the flow-size KS
aggregation: this module drives :func:`flow_size_ks.analysis.analyze_run`
through its ``on_chunk`` hook, so the same validation (manifest, cache identity,
saved native membership, optional ``selection_run``) applies and the per-prefix
totals equal the KS populations by construction (and are checked).

Per flow (see ``docs/guide/port-composition.md``):

* ``service_port`` and ``rule_basis`` come from :mod:`mawi_global_analysis.service_port`.
* ``service_port`` is blank (``undetermined``) when both ports are in the same
  tier and no TCP SYN receiver decides it (default rule).
* ``prefix_role`` of a member flow: ``internal`` if both endpoints are in the
  prefix; otherwise ``symmetric`` if both ports are equal, ``undetermined`` if
  the service port is, ``server`` if the prefix-side port is the service port,
  else ``client``. Overall has no role.
* A flow whose two endpoints are in the same prefix is counted once (as for KS).
* TCP auxiliary counts use only an observed plain SYN
  (``initial_syn_receiver_*``); canonical src/dst never implies a role.
"""
from __future__ import annotations

from collections.abc import Callable
import csv
from dataclasses import dataclass, field
from datetime import datetime, timezone
import gzip
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any

import numpy as np
import pandas as pd

from mawi_global_analysis.flow_length import _integers
from mawi_global_analysis.ranked_prefix_selection.ranking import (
    ALGORITHM as RANKED_ALGORITHM, SCHEMA as RANKED_SCHEMA, SELECTION_METHODS,
)
from mawi_global_analysis.flow_size_ks.analysis import (
    FREQUENCY_COLUMNS, STATS_COLUMNS, AnalysisResult, FlowBatch, OVERALL, _git_identity,
    _input_paths, _selection_manifest_missing, analyze_run, stats_rows,
)
from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.service_port import (
    BASES, LEGACY_BASES, MAX_PORT, NO_CLASS, NO_PORT, PROTOCOL_NAMES, SIDE_A, SIDE_B, SIDE_EQUAL,
    SIDE_NONE, V3_RULE, PortClassLookup, ServicePortRule, classify, load_rule, load_v3_rule,
)

SCHEMA = 'port-composition-v2'
V3_SCHEMA = 'port-composition-v3'
COMPOSITION_SCHEMAS = (SCHEMA, V3_SCHEMA)
ROLES = ('server', 'client', 'symmetric', 'internal', 'undetermined')
EXTRA_COLUMNS = ('src_port', 'dst_port', 'initial_syn_receiver_ip', 'initial_syn_receiver_port')
COUNTERS = ('flows', 'packets', 'bytes', *(f'basis_{b}_flows' for b in LEGACY_BASES),
            'tcp_syn_observed_flows', 'tcp_prefix_syn_receiver_flows',
            'tcp_service_side_syn_receiver_flows')
V3_COUNTERS = (*COUNTERS, 'basis_class_match_flows', 'basis_same_class_flows')
IDENTIFIERS = ('dataset', 'run', 'selection_run', 'selection_method', 'prefix')
COMPOSITION_COLUMNS = (*IDENTIFIERS, 'protocol', 'service_port', 'prefix_role',
                       'flows', 'packets', 'bytes', 'flow_share', 'packet_share', 'byte_share',
                       *COUNTERS[3:])
SUMMARY_COLUMNS = (*IDENTIFIERS, 'prefix_length', 'flows', 'packets', 'bytes', 'distinct_keys',
                   'top_flow_key', 'top_flow_share', 'top_packet_key', 'top_packet_share',
                   'top_byte_key', 'top_byte_share', 'tcp_flow_share', 'udp_flow_share',
                   *(f'{role}_flow_share' for role in ROLES), 'no_service_port_flow_share',
                   'ks_distance', 'x_star', 'ks_flow_count', 'ks_match')
DETAIL_COLUMNS = ('prefix', 'flow_id', 'protocol', 'prefix_port', 'peer_port', 'service_port',
                  'rule_basis', 'prefix_role', 'packets', 'bytes')
_METHOD = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]*')

Key = tuple[int, int, str] | tuple[int, int, str, str]  # v3 adds class_only (or '')


@dataclass
class Table:
    """Exact integer counters keyed by (protocol, service_port, prefix_role)."""

    cells: dict[Key, list[int]] = field(default_factory=dict)
    improved: bool = False

    @property
    def counters(self):
        return V3_COUNTERS if self.improved else COUNTERS

    def add(self, protocol: np.ndarray, port: np.ndarray, role: np.ndarray,
            values: dict[str, np.ndarray], class_only: np.ndarray) -> None:
        if not len(protocol):
            return
        keys = {'protocol': protocol, 'service_port': port, 'role': role}
        if self.improved:
            keys['class_only'] = class_only
        counters = self.counters
        frame = pd.DataFrame({**keys, **{name: values[name] for name in counters}})
        grouped = frame.groupby(list(keys), sort=False)[list(counters)].sum()
        for key, row in zip(grouped.index, grouped.to_numpy(np.int64).tolist()):
            cell = self.cells.setdefault(key, [0] * len(counters))
            for i, value in enumerate(row):
                cell[i] += value  # Python ints: totals never overflow

    def total(self, name: str) -> int:
        index = self.counters.index(name)
        return sum(cell[index] for cell in self.cells.values())


@dataclass
class CompositionResult:
    dataset_id: str
    run_name: str
    selection_run: str | None
    selection_method: str
    overall: Table
    prefixes: dict[str, Table]  # selected order
    ks: AnalysisResult
    rule: ServicePortRule
    rule_record: dict[str, Any]
    ks_bundle: dict[str, Any] | None
    audit: dict[str, int]
    class_rule_record: dict[str, Any] | None
    comparison: Any | None


@dataclass(frozen=True)
class BatchServicePorts:
    protocol: np.ndarray
    src_port: np.ndarray
    dst_port: np.ndarray
    has_syn: np.ndarray
    receiver_side: np.ndarray
    service: np.ndarray
    side: np.ndarray
    basis: np.ndarray
    class_only: np.ndarray


def classify_batch_service_ports(batch: FlowBatch, rule: ServicePortRule,
                                 class_lookup: PortClassLookup | None = None) -> BatchServicePorts:
    """Validate endpoint facts and select one service port per KS flow."""
    return classify_flow_service_ports(batch.frame, rule, class_lookup)


def classify_flow_service_ports(frame: pd.DataFrame, rule: ServicePortRule,
                                class_lookup: PortClassLookup | None = None) -> BatchServicePorts:
    """Infer service ports from canonical IPv4 TCP/UDP rows with validated protocols."""
    protocol = frame.protocol.astype(np.int64).to_numpy()  # validated 6/17 by analyze_run
    sport = _integers(frame.src_port, 'flows.src_port').to_numpy(np.int64)
    dport = _integers(frame.dst_port, 'flows.dst_port').to_numpy(np.int64)
    if (sport > MAX_PORT).any() or (dport > MAX_PORT).any():
        raise ValueError(f'flows: port must be in 0..{MAX_PORT}')

    has_syn = frame.initial_syn_receiver_ip.ne('').to_numpy()
    recv_side = np.full(len(frame), SIDE_NONE, dtype=np.int8)
    if has_syn.any():
        if (protocol[has_syn] != 6).any():
            raise ValueError('flows: initial_syn_receiver_* is set on a non-TCP flow')
        ip = frame.initial_syn_receiver_ip[has_syn]
        port = _integers(frame.initial_syn_receiver_port[has_syn],
                         'flows.initial_syn_receiver_port').to_numpy(np.int64)
        at_src = ip.eq(frame.src_ip[has_syn]).to_numpy() & (port == sport[has_syn])
        at_dst = ip.eq(frame.dst_ip[has_syn]).to_numpy() & (port == dport[has_syn])
        if not (at_src | at_dst).all():
            raise ValueError('flows: initial SYN receiver is not an endpoint of its flow')
        recv_side[has_syn] = np.where(at_src, SIDE_A, SIDE_B)
    service, side, basis = classify(sport, dport, rule, recv_side, protocol=protocol, class_lookup=class_lookup)
    class_only = (class_lookup.class_only(protocol, sport, basis) if class_lookup is not None
                  else np.full(len(frame), NO_CLASS, dtype=np.int8))
    return BatchServicePorts(protocol, sport, dport, has_syn, recv_side, service, side, basis, class_only)


class _Aggregator:
    def __init__(self, prefixes: list[str], rule: ServicePortRule, detail: Any | None,
                 lookup: PortClassLookup | None = None, comparison=None):
        self.rule = rule
        self.lookup = lookup
        self.comparison = comparison
        self.overall = Table(improved=lookup is not None)
        self.prefixes = {prefix: Table(improved=lookup is not None) for prefix in prefixes}
        self.detail = detail
        self.audit = {'tcp_syn_observed_flows': 0, 'internal_member_edges': 0}

    def __call__(self, batch: FlowBatch) -> None:
        frame = batch.frame
        ports = classify_batch_service_ports(batch, self.rule, self.lookup)
        protocol, sport, dport = ports.protocol, ports.src_port, ports.dst_port
        has_syn, recv_side = ports.has_syn, ports.receiver_side
        service, side, basis = ports.service, ports.side, ports.basis
        self.audit['tcp_syn_observed_flows'] += int(has_syn.sum())
        service_receiver = has_syn & ((side == SIDE_EQUAL) | (side == recv_side))

        packets, byte_counts = batch.packets, batch.byte_counts
        if self.comparison is not None:
            self.comparison.add(ports, packets, byte_counts)
        ones = np.ones(len(frame), dtype=np.int64)
        bases = BASES if self.lookup is not None else LEGACY_BASES
        basis_flags = {f'basis_{name}_flows': (basis == i).astype(np.int64) for i, name in enumerate(bases)}
        class_only = (np.array((*self.lookup.order, ''), dtype=object)[ports.class_only]
                      if self.lookup is not None else np.full(len(frame), '', dtype=object))

        def values(mask: np.ndarray, prefix_receiver: np.ndarray) -> dict[str, np.ndarray]:
            return {'flows': ones[mask], 'packets': packets[mask], 'bytes': byte_counts[mask],
                    **{name: flag[mask] for name, flag in basis_flags.items()},
                    'tcp_syn_observed_flows': has_syn[mask].astype(np.int64),
                    'tcp_prefix_syn_receiver_flows': prefix_receiver.astype(np.int64),
                    'tcp_service_side_syn_receiver_flows': service_receiver[mask].astype(np.int64)}

        everything = np.ones(len(frame), dtype=bool)
        self.overall.add(protocol, service, np.full(len(frame), '', dtype=object),
                         values(everything, np.zeros(len(frame), dtype=bool)), class_only)

        for prefix, table in self.prefixes.items():
            src_in, dst_in = batch.src_in[prefix], batch.dst_in[prefix]
            mask = src_in | dst_in
            if not mask.any():
                continue
            s_in, d_in, sd = src_in[mask], dst_in[mask], side[mask]
            prefix_side = np.where(s_in, SIDE_A, SIDE_B)
            internal = s_in & d_in
            role = np.select([internal, sd == SIDE_EQUAL, sd == SIDE_NONE, sd == prefix_side],
                             ['internal', 'symmetric', 'undetermined', 'server'], 'client').astype(object)
            self.audit['internal_member_edges'] += int(internal.sum())
            rs = recv_side[mask]
            prefix_receiver = ((rs == SIDE_A) & s_in) | ((rs == SIDE_B) & d_in)
            table.add(protocol[mask], service[mask], role, values(mask, prefix_receiver), class_only[mask])
            if self.detail is not None:
                sp, dp, svc = sport[mask], dport[mask], service[mask]
                # Internal: prefix_port is the service side when known, else canonical src.
                known = internal & (sd != SIDE_NONE)
                prefix_port = np.where(known, svc, np.where(internal, sp, np.where(s_in, sp, dp)))
                peer_port = np.where(known, np.where(sd == SIDE_A, dp, sp),
                                     np.where(internal, dp, np.where(s_in, dp, sp)))
                svc_text = ['' if v == NO_PORT else v for v in svc.tolist()]
                names = np.array(BASES, dtype=object)[basis[mask]]
                proto = np.where(protocol[mask] == 6, 'tcp', 'udp')
                columns = (
                    [prefix] * int(mask.sum()), frame.flow_id[mask], proto, prefix_port.tolist(),
                    peer_port.tolist(), svc_text, names, role, packets[mask].tolist(),
                    byte_counts[mask].tolist())
                if self.lookup is not None:
                    columns = (*columns, class_only[mask])
                self.detail.writerows(zip(*columns))


def read_ks_bundle(path: Path) -> dict[str, Any]:
    """Read and hash-verify a flow-size KS bundle's summary.json and prefix_stats.csv."""
    path = Path(path).expanduser()
    summary_path = path / 'summary.json'
    try:
        summary = json.loads(summary_path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as error:
        raise ValueError(f'KS bundle summary unreadable: {summary_path}: {error}') from error
    if summary.get('schema_version') != 'flow-size-ks-v1':
        raise ValueError(f'KS bundle schema must be flow-size-ks-v1: {summary_path}')
    record = (summary.get('files') or {}).get('prefix_stats.csv') or {}
    stats_path = path / 'prefix_stats.csv'
    if not stats_path.is_file() or sha256_file(stats_path) != record.get('sha256'):
        raise ValueError(f'KS bundle prefix_stats.csv missing or sha256 mismatch: {stats_path}')
    stats = pd.read_csv(stats_path, dtype=str, keep_default_na=False)
    provenance = summary.get('provenance') or {}
    selection = provenance.get('selection_run')
    if not isinstance(summary.get('run_name'), str) or not summary['run_name']:
        raise ValueError(f'KS bundle summary has no run_name: {summary_path}')
    return {
        'path': str(path.resolve()),
        'provenance': provenance,
        'summary_sha256': sha256_file(summary_path),
        'prefix_stats_sha256': record['sha256'],
        'frequencies_sha256': (summary.get('files', {}).get('frequencies.csv') or {}).get('sha256'),
        'dataset_id': summary.get('dataset_id'),
        'run_name': summary.get('run_name'),
        'selection_run': selection.get('run_name') if isinstance(selection, dict) else None,
        'selected_prefixes': list(summary.get('selected_prefixes') or []),
        'overall': summary.get('overall') or {},
        'stats': {row['prefix']: row for row in stats.to_dict('records')},
    }


def resolve_runs(ks_bundle: dict[str, Any] | None, dataset_id: str, run_name: str | None,
                 selection_run: str | None) -> tuple[str, str | None]:
    """Take run and selection run from the KS bundle; stop on any disagreement."""
    if ks_bundle is None:
        if not run_name:
            raise ValueError('--run is required without --ks-bundle')
        return run_name, selection_run
    if ks_bundle['dataset_id'] != dataset_id:
        raise ValueError(f'KS bundle dataset mismatch: {ks_bundle["dataset_id"]} != {dataset_id}')
    if run_name is not None and run_name != ks_bundle['run_name']:
        raise ValueError(f'KS bundle run mismatch: KS used --run {ks_bundle["run_name"]}, given {run_name}')
    if selection_run is not None and selection_run != ks_bundle['selection_run']:
        raise ValueError(f'KS bundle selection run mismatch: KS used --selection-run '
                         f'{ks_bundle["selection_run"]}, given {selection_run}')
    return ks_bundle['run_name'], ks_bundle['selection_run']


def _check_against_ks_bundle(ks_bundle: dict[str, Any], ks: AnalysisResult, *,
                             use_saved_selection: bool = False) -> dict[str, Any] | None:
    """Validate KS inputs and return the live selection if its manifest changed."""
    old, now = ks_bundle['provenance'], ks.provenance
    for key in ('source_run_manifest_sha256', 'source_input_sha256'):
        if old.get(key) != now.get(key):
            raise ValueError(f'KS bundle {key} differs from the current run (run changed since KS?)')
    old_sel, now_sel = old.get('selection_run') or {}, now.get('selection_run') or {}
    changed_selection = None
    if old_sel.get('manifest_sha256') != now_sel.get('manifest_sha256'):
        if not (use_saved_selection and old_sel and now_sel):
            raise ValueError('KS bundle selection_run.manifest_sha256 differs from the current selection run')
        _check_changed_selection_manifest(ks_bundle, ks, now_sel)
        changed_selection = now_sel
    elif old_sel.get('prefixes_sha256') != now_sel.get('prefixes_sha256'):
        raise ValueError('KS bundle selection_run.prefixes_sha256 differs from the current selection run')
    _check_ks_populations(ks_bundle, ks)
    return changed_selection


def _check_source_provenance(reference, other):
    for key in ('source_run_manifest_sha256', 'source_input_sha256', 'source_config_hash'):
        if not reference.get(key) or reference[key] != other.get(key):
            raise ValueError(f'input provenance mismatch: {key}')
    artifact_keys = ('recorded_sha256', 'row_count')
    for name in ('flows', 'prefixes', 'flow_prefix_membership'):
        left, right = (s['source_artifacts'][name] for s in (reference, other))
        if any(left[key] != right[key] for key in artifact_keys):
            raise ValueError(f'input provenance mismatch: {name}')
    if reference['source_artifacts']['flows']['recorded_sha256'] is None:
        left, right = (s['source_file_state']['flows'] for s in (reference, other))
        if left != right:
            raise ValueError('legacy canonical flows size or mtime differs from saved KS provenance')


def _check_ks_populations(ks_bundle: dict[str, Any], ks: AnalysisResult) -> None:
    prefixes = [item.prefix for item in ks.prefixes]
    if prefixes != ks_bundle['selected_prefixes']:
        raise ValueError('KS bundle selected prefixes differ from this aggregation')
    overall = ks_bundle['overall']
    got = (ks.overall.flow_count, ks.overall.packet_total, ks.overall.byte_total)
    expected = (overall.get('flow_count'), overall.get('packet_count_total'), overall.get('byte_count_total'))
    if got != expected:
        raise ValueError(f'KS bundle Overall totals differ: bundle={expected}, now={got}')
    for item in ks.prefixes:
        row = ks_bundle['stats'].get(item.prefix)
        pop = item.population
        now = (str(pop.flow_count), str(pop.packet_total), str(pop.byte_total))
        if row is None or (row['flow_count'], row['packet_count_total'], row['byte_count_total']) != now:
            raise ValueError(f'KS bundle totals differ for {item.prefix}: now flows/packets/bytes={now}')


def _check_ks_distributions(bundle: dict[str, Any], result: AnalysisResult) -> None:
    path = Path(bundle['path']) / 'frequencies.csv'
    if sha256_file(path) != bundle['frequencies_sha256']:
        raise ValueError(f'KS bundle frequencies.csv sha256 mismatch: {path}')
    populations = {OVERALL: result.overall, **{p.prefix: p.population for p in result.prefixes}}
    with path.open(encoding='utf-8', newline='') as stream:
        reader = csv.reader(stream)
        if tuple(next(reader, ())) != FREQUENCY_COLUMNS:
            raise ValueError(f'KS bundle frequencies.csv columns differ: {path}')
        seen = set()
        for prefix, size_text, count_text in reader:
            size, count = int(size_text), int(count_text)
            key = prefix, size
            if key in seen or prefix not in populations or populations[prefix].frequencies.get(size) != count:
                raise ValueError(f'KS bundle frequencies differ at {prefix}, packet_count={size}')
            seen.add(key)
        if len(seen) != sum(len(pop.frequencies) for pop in populations.values()):
            raise ValueError('KS bundle frequencies are incomplete')
    for row in stats_rows(result):
        if tuple(map(str, row)) != tuple(bundle['stats'][row[0]][c] for c in STATS_COLUMNS):
            raise ValueError(f'KS bundle original statistics differ at {row[0]}')


def _saved_selection_history(ks_bundle, composition_provenance=None):
    historical = ks_bundle['provenance']['selection_run']
    prefixes = ks_bundle['selected_prefixes']
    if historical.get('selected_prefixes') != prefixes:
        raise ValueError('historical selected Prefixes differ from the saved KS bundle')
    checks = ('membership_content_hash_verified', 'membership_flow_counts_match', 'membership_flow_ids_match')
    if any(historical.get(key) is not True for key in checks):
        raise ValueError('saved selection requires successful historical membership verification')
    for key in ('manifest_sha256', 'prefixes_sha256', 'flow_prefix_membership_sha256'):
        digest = historical.get(key)
        if not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise ValueError(f'saved selection is missing a valid historical {key}')
    count = historical.get('native_membership_rows')
    if type(count) is not int or count < 0:
        raise ValueError('historical native membership row count is missing or inconsistent')
    if composition_provenance is not None:
        composition = composition_provenance['selection_run']
        if composition.get('selected_prefixes') != prefixes:
            raise ValueError('historical selected Prefixes differ from the saved KS bundle')
        if composition.get('native_membership_rows') != count:
            raise ValueError('historical native membership row count is missing or inconsistent')
    return historical


def _check_changed_selection_manifest(bundle, result, current):
    historical = _saved_selection_history(bundle)
    if bundle['dataset_id'] != result.dataset_id or historical['run_name'] != current['run_name']:
        raise ValueError('saved selection dataset or run name differs from the current selection run')
    if RANKED_SCHEMA in (historical.get('schema_version'), current.get('schema_version')):
        fields = ('schema_version', 'selection', 'canonical_flows_sha256', 'capture_sha256')
        if any(historical.get(key) != current.get(key) for key in fields):
            raise ValueError('saved and current ranked selection identity differs')
    if current.get('membership_content_hash_verified') is not True:
        raise ValueError('a changed selection manifest requires content hash verification')
    for key in ('prefixes_sha256', 'flow_prefix_membership_sha256'):
        if historical[key] != current.get(key):
            raise ValueError(f'KS bundle selection_run.{key} differs from the current selection run')
    if historical['selected_prefixes'] != current.get('selected_prefixes'):
        raise ValueError('historical selected Prefixes differ from the current selection run')
    if any(current.get(key) is not True for key in ('membership_flow_counts_match', 'membership_flow_ids_match')):
        raise ValueError('a changed selection manifest requires successful current membership count and flow ID checks')
    if historical['native_membership_rows'] != current.get('native_membership_rows'):
        raise ValueError('historical native membership row count differs from the current selection run')


def _record_selection_reuse(result, historical, *, current=None):
    native_rows = sum(item.population.flow_count for item in result.prefixes)
    if native_rows != historical['native_membership_rows']:
        raise ValueError(f'recomputed native membership row count ({native_rows}) differs from saved KS')
    result.provenance['selection_run'] = historical
    reuse = {
        'prefix_source': 'saved_flow_size_ks_bundle',
        'original_manifest_missing': True,
        'native_membership_rows_recomputed': native_rows,
        'native_membership_rows_match_saved_ks': True,
        'per_prefix_flow_counts_match_saved_ks': True,
        'original_membership_content_hash_verified': False,
        'original_membership_flow_ids_compared': False,
    }
    if current is not None:
        reuse.update(
            reason='selection_manifest_sha256_mismatch_with_identical_ledgers',
            prefix_source='current_selection_run',
            original_manifest_missing=False,
            saved_manifest_sha256=historical['manifest_sha256'],
            current_manifest_sha256=current['manifest_sha256'],
            prefixes_sha256_match=True,
            flow_prefix_membership_sha256_match=True,
            original_membership_content_hash_verified=True,
            original_membership_flow_ids_compared=True,
        )
    result.provenance['selection_reuse'] = reuse


def _check_ranked_method(method: str, provenance: dict) -> None:
    selection = provenance.get('selection_run') or {}
    if selection.get('schema_version') == RANKED_SCHEMA:
        details = selection.get('selection') or {}
        if details.get('algorithm') != RANKED_ALGORITHM or SELECTION_METHODS.get(details.get('mode')) != method:
            raise ValueError('selection method differs from the ranked selection run mode')
    elif method in SELECTION_METHODS.values():
        raise ValueError(f'{method} requires a ranked /24 selection run')


def analyze(root: Path, dataset_id: str, run_name: str | None, *, selection_method: str,
            selection_run: str | None = None, rule_path: Path | None = None,
            class_rule_path: Path | None = None, compare_legacy: Path | None = None,
            ks_bundle: Path | None = None, chunksize: int = 500_000,
            verify_content_hashes: bool = True, detail_writer: Any | None = None,
            use_saved_selection: bool = False,
            progress: Callable[[str, int], None] | None = None) -> CompositionResult:
    if not isinstance(selection_method, str) or not _METHOD.fullmatch(selection_method):
        raise ValueError('selection method must match [A-Za-z0-9][A-Za-z0-9_.-]*')
    bundle = read_ks_bundle(ks_bundle) if ks_bundle is not None else None
    run_name, selection_run = resolve_runs(bundle, dataset_id, run_name, selection_run)
    if bundle is not None:
        _check_ranked_method(selection_method, bundle['provenance'])
    class_record, lookup, comparison = None, None, None
    if class_rule_path is not None:
        if rule_path is not None:
            raise ValueError('--class-rule selects v3 and cannot be combined with the legacy --rule')
        from mawi_global_analysis.traffic_class.analysis import load_class_record

        class_rule, class_record = load_class_record(class_rule_path)
        lookup = class_rule.port_lookup()
        rule, rule_record = V3_RULE, load_v3_rule()
        rule_record['preferred_ports_by_protocol'] = {
            name: list(lookup.preferred_ports(number)) for number, name in PROTOCOL_NAMES.items()}
        if compare_legacy is not None:
            if bundle is None:
                raise ValueError('--compare-legacy requires --ks-bundle')
            from .comparison import OverallComparison

            comparison = OverallComparison(compare_legacy, bundle, selection_method, class_rule)
    else:
        if compare_legacy is not None:
            raise ValueError('--compare-legacy requires --class-rule')
        rule, text, digest = load_rule(rule_path)
        rule_record = {'path': str(Path(rule_path).expanduser().resolve()) if rule_path is not None
                       else 'configs/port-composition.yaml (default)',
                       'text': text, 'sha256': digest, 'rule': rule.as_dict(),
                       'order': 'equal -> exactly one preferred (neither in first tier) -> lower tier -> '
                                'same tier: TCP SYN receiver, else same_tier.otherwise'}
    holder: dict[str, _Aggregator] = {}

    def on_chunk(batch: FlowBatch) -> None:
        if 'aggregator' not in holder:
            holder['aggregator'] = _Aggregator(list(batch.src_in), rule, detail_writer, lookup, comparison)
        holder['aggregator'](batch)

    historical = None
    if use_saved_selection and bundle is None:
        raise ValueError('--use-saved-selection requires --ks-bundle')
    root = Path(root).expanduser().resolve()
    if use_saved_selection and selection_run and _selection_manifest_missing(root, dataset_id, selection_run):
        historical = _saved_selection_history(bundle)
    ks = analyze_run(root, dataset_id, run_name, chunksize=chunksize,
                     verify_content_hashes=verify_content_hashes, progress=progress,
                     selection_run=selection_run, extra_columns=EXTRA_COLUMNS, on_chunk=on_chunk,
                     saved_selection_prefixes=tuple(bundle['selected_prefixes']) if historical is not None else None)
    aggregator = holder.get('aggregator') or _Aggregator([p.prefix for p in ks.prefixes], rule, None, lookup)
    # Same pass, same membership: totals must equal the KS populations exactly.
    pairs = [(OVERALL, aggregator.overall, ks.overall)] + \
            [(p.prefix, aggregator.prefixes[p.prefix], p.population) for p in ks.prefixes]
    for name, table, population in pairs:
        got = (table.total('flows'), table.total('packets'), table.total('bytes'))
        if got != (population.flow_count, population.packet_total, population.byte_total):
            raise RuntimeError(f'composition totals differ from the KS population: {name}')
    if bundle is not None:
        if historical is not None:
            if historical.get('schema_version') == RANKED_SCHEMA:
                digest = ks.provenance['source_artifacts']['flows']['recorded_sha256']
                if not ks.provenance['source_artifacts']['flows']['content_hash_verified']:
                    digest = sha256_file(_input_paths(root, dataset_id, run_name)['flows'])
                if (digest != historical.get('canonical_flows_sha256')
                        or ks.provenance['source_input_sha256'] != historical.get('capture_sha256')):
                    raise ValueError('saved ranked selection canonical input identity differs')
            _record_selection_reuse(ks, historical)
        changed_selection = _check_against_ks_bundle(bundle, ks, use_saved_selection=use_saved_selection)
        if lookup is not None or historical is not None or changed_selection is not None:
            _check_source_provenance(bundle['provenance'], ks.provenance)
            _check_ks_distributions(bundle, ks)
        if changed_selection is not None:
            _record_selection_reuse(ks, bundle['provenance']['selection_run'], current=changed_selection)
    _check_ranked_method(selection_method, ks.provenance)
    return CompositionResult(dataset_id, run_name, selection_run, selection_method, aggregator.overall,
                             aggregator.prefixes, ks, rule, rule_record, bundle, dict(aggregator.audit),
                             class_record, comparison)


# ---------------------------------------------------------------- export

def _share(part: int, total: int) -> str:
    return repr(part / total) if total else ''


def _ids(result: CompositionResult, prefix: str) -> tuple[str, ...]:
    return (result.dataset_id, result.run_name, result.selection_run or '', result.selection_method, prefix)


def _sorted_cells(table: Table):
    flows = COUNTERS.index('flows')
    return sorted(table.cells.items(), key=lambda kv: (-kv[1][flows], kv[0]))


def composition_rows(result: CompositionResult, prefix: str, table: Table):
    totals = [table.total(name) for name in ('flows', 'packets', 'bytes')]
    for key, cell in _sorted_cells(table):
        protocol, port, role = key[:3]
        tail = cell[3:len(COUNTERS)]
        if prefix == OVERALL:
            tail[COUNTERS.index('tcp_prefix_syn_receiver_flows') - 3] = ''
        if table.improved:
            tail.extend((key[3], *cell[len(COUNTERS):]))
        yield (*_ids(result, prefix), PROTOCOL_NAMES[protocol], '' if port == NO_PORT else port, role,
               cell[0], cell[1], cell[2], *(_share(v, t) for v, t in zip(cell[:3], totals)), *tail)


def _top(collapsed: dict[tuple[int, int], list[int]], index: int, total: int) -> tuple[str, str]:
    if not total or not collapsed:
        return '', ''
    (protocol, port), cell = min(collapsed.items(), key=lambda kv: (-kv[1][index], kv[0]))
    return f'{PROTOCOL_NAMES[protocol]}/{port}', _share(cell[index], total)


def summary_row(result: CompositionResult, prefix: str, table: Table):
    flows, packets, byte_total = (table.total(n) for n in ('flows', 'packets', 'bytes'))
    collapsed: dict[tuple[int, int], list[int]] = {}
    by_protocol, by_role, no_port = {6: 0, 17: 0}, dict.fromkeys(ROLES, 0), 0
    for key, cell in table.cells.items():
        protocol, port, role = key[:3]
        by_protocol[protocol] += cell[0]
        if role:
            by_role[role] += cell[0]
        if port == NO_PORT:  # class-only and undetermined contribute to the denominator
            no_port += cell[0]
            continue
        merged = collapsed.setdefault((protocol, port), [0, 0, 0])
        for i in range(3):
            merged[i] += cell[i]
    top = [*_top(collapsed, 0, flows), *_top(collapsed, 1, packets), *_top(collapsed, 2, byte_total)]
    overall = prefix == OVERALL
    length = '' if overall else ipaddress.ip_network(prefix).prefixlen
    roles = ['' if overall else _share(by_role[role], flows) for role in ROLES]
    ks_cells = ['', '', '', '']
    if not overall:
        item = next(p for p in result.ks.prefixes if p.prefix == prefix)
        ks_cells[2] = item.population.flow_count
        if item.ks is not None:
            ks_cells[0], ks_cells[1] = repr(item.ks.value), item.ks.x_star
        if result.ks_bundle is not None:
            ks_cells[3] = int(result.ks_bundle['stats'][prefix]['flow_count']) == flows
    return (*_ids(result, prefix), length, flows, packets, byte_total, len(collapsed), *top,
            _share(by_protocol[6], flows), _share(by_protocol[17], flows), *roles,
            _share(no_port, flows), *ks_cells)


def _overall_digest(result: CompositionResult) -> str:
    """SHA-256 of the Overall rows without identifiers: equal across selection methods."""
    stream = io.StringIO()
    writer = csv.writer(stream, lineterminator='\n')
    for row in composition_rows(result, OVERALL, result.overall):
        writer.writerow(row[len(IDENTIFIERS):])
    return hashlib.sha256(stream.getvalue().encode('utf-8')).hexdigest()


def code_identity() -> dict[str, Any]:
    package = Path(__file__).resolve().parent
    files = {path.name: sha256_file(path) for path in sorted(package.glob('*.py'))}
    for name in ('service_port.py', 'traffic_class/analysis.py', 'flow_size_ks/analysis.py',
                 'flow_length.py', 'flow_stage.py', 'membership.py',
                 'hashing.py', 'config.py'):
        files[f'../{name}'] = sha256_file(package.parent / name)
    return {'module_sha256': files, 'git': _git_identity(package.parents[2])}


def _write_csv(path: Path, columns, rows) -> int:
    count = 0
    with path.open('w', encoding='utf-8', newline='') as stream:
        writer = csv.writer(stream, lineterminator='\n')
        writer.writerow(columns)
        for row in rows:
            writer.writerow(row)
            count += 1
    return count


def run_bundle(root: Path, dataset_id: str, run_name: str | None, output_dir: Path, *,
               selection_method: str, selection_run: str | None = None, rule_path: Path | None = None,
               class_rule_path: Path | None = None, compare_legacy: Path | None = None,
               ks_bundle: Path | None = None, flow_detail: bool = False, chunksize: int = 500_000,
               verify_content_hashes: bool = True, use_saved_selection: bool = False,
               progress: Callable[[str, int], None] | None = None) -> tuple[Path, CompositionResult]:
    """Aggregate and publish a new directory atomically; never overwrite."""
    output = Path(output_dir).expanduser()
    if output.exists() or output.is_symlink():
        raise FileExistsError(f'output already exists and will not be overwritten: {output}')
    output = output.resolve()
    if not output.parent.is_dir():
        raise FileNotFoundError(f'output parent directory does not exist: {output.parent}')
    with tempfile.TemporaryDirectory(prefix='.port-composition-', dir=output.parent) as temporary:
        work = Path(temporary) / 'bundle'
        work.mkdir()
        files: dict[str, dict[str, Any]] = {}
        improved = class_rule_path is not None
        options = dict(selection_method=selection_method, selection_run=selection_run, rule_path=rule_path,
                       class_rule_path=class_rule_path, compare_legacy=compare_legacy,
                       ks_bundle=ks_bundle, chunksize=chunksize,
                       verify_content_hashes=verify_content_hashes,
                       use_saved_selection=use_saved_selection, progress=progress)
        if flow_detail:
            detail_path = work / 'flow_detail.csv.gz'
            with detail_path.open('wb') as raw, \
                    gzip.GzipFile(filename='', mode='wb', fileobj=raw, mtime=0) as packed, \
                    io.TextIOWrapper(packed, encoding='utf-8', newline='') as text:
                writer = csv.writer(text, lineterminator='\n')
                writer.writerow((*DETAIL_COLUMNS, 'class_only') if improved else DETAIL_COLUMNS)
                result = analyze(root, dataset_id, run_name, detail_writer=writer, **options)
            files['flow_detail.csv.gz'] = {
                'sha256': sha256_file(detail_path),
                'row_count': sum(table.total('flows') for table in result.prefixes.values())}
        else:
            result = analyze(root, dataset_id, run_name, **options)
        tables = [(OVERALL, result.overall), *result.prefixes.items()]
        columns = ((*COMPOSITION_COLUMNS, 'class_only', *V3_COUNTERS[len(COUNTERS):])
                   if improved else COMPOSITION_COLUMNS)
        count = _write_csv(work / 'composition.csv', columns,
                           (row for prefix, table in tables for row in composition_rows(result, prefix, table)))
        files['composition.csv'] = {'sha256': sha256_file(work / 'composition.csv'), 'row_count': count}
        count = _write_csv(work / 'prefix_summary.csv', SUMMARY_COLUMNS,
                           (summary_row(result, prefix, table) for prefix, table in tables))
        files['prefix_summary.csv'] = {'sha256': sha256_file(work / 'prefix_summary.csv'), 'row_count': count}
        ks = result.ks
        reuse = ks.provenance.get('selection_reuse')
        input_hashes_match = True
        if reuse is not None:
            input_hashes_match = None if reuse['original_manifest_missing'] else False
        summary = {
            'schema_version': V3_SCHEMA if improved else SCHEMA,
            'created_at': datetime.now(timezone.utc).isoformat(timespec='seconds'),
            'dataset_id': result.dataset_id,
            'run_name': result.run_name,
            'selection_run': result.selection_run,
            'selection_method': result.selection_method,
            'evidence_note': 'Exact aggregation of saved run artifacts. Passing synthetic tests is not real-data validation.',
            'definitions': {
                'flows': 'canonical bidirectional IPv4 TCP/UDP flows, identical to flow-size KS',
                'packets': 'canonical packet_count', 'bytes': 'canonical byte_count (frame orig_len total)',
                'membership': 'native prefix, IPv4 src_ip OR dst_ip; a flow with both endpoints inside counts once',
                'service_port': ('blank for class_only and undetermined' if improved else
                                 'blank when undetermined (same tier, no deciding TCP SYN receiver)'),
                'prefix_role': 'internal (both endpoints in prefix) > symmetric (equal ports) > '
                               'undetermined (no service port) > server (prefix-side port is service '
                               'port) > client',
                'top_keys': 'most frequent determined (protocol, service_port); shares use all flows',
                'tcp_syn': 'from initial_syn_receiver_* (observed plain SYN only)',
                'shares': 'divided by the prefix (or Overall) total; integer sums equal the totals',
            },
            'service_port_rule': result.rule_record,
            'overall': {'flow_count': ks.overall.flow_count, 'packet_count_total': ks.overall.packet_total,
                        'byte_count_total': ks.overall.byte_total,
                        'composition_sha256': _overall_digest(result)},
            'selected_prefixes': list(result.prefixes),
            'ks_consistency': {
                'same_pass_totals_match': True,
                'ks_bundle': None if result.ks_bundle is None else {
                    key: result.ks_bundle[key] for key in
                    ('path', 'summary_sha256', 'prefix_stats_sha256', 'run_name', 'selection_run')}
                | {'totals_match': True, 'run_and_selection_match': True,
                   'input_hashes_match': input_hashes_match},
            },
            'audit': {**ks.audit, **result.audit},
            'provenance': ks.provenance,
            'code': code_identity(),
            'files': files,
        }
        if improved:
            summary['class_rule'] = result.class_rule_record
            if result.ks_bundle is not None:
                summary['ks_consistency']['ks_bundle']['frequencies_sha256'] = result.ks_bundle['frequencies_sha256']
                summary['ks_consistency']['ks_bundle']['frequencies_and_statistics_match'] = True
        if result.comparison is not None:
            summary['comparison'] = result.comparison.export(work, result.overall, files)
        (work / 'summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2) + '\n',
                                           encoding='utf-8')
        os.rename(work, output)
    return output, result
