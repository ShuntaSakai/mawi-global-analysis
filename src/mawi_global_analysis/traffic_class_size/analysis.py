"""Recount saved canonical flows using the two rules bound to Phase 1."""
from __future__ import annotations

import csv
from datetime import datetime, timezone
from fractions import Fraction
import hashlib
import json
from pathlib import Path

import numpy as np
from yaml import YAMLError

from mawi_global_analysis import service_port
from mawi_global_analysis.ranked_prefix_selection.ranking import SCHEMA as RANKED_SCHEMA
from mawi_global_analysis.flow_size_ks.analysis import (
    FREQUENCY_COLUMNS, OVERALL, STATS_COLUMNS, FlowBatch, Population, _file_state, _git_identity,
    _input_paths, _selection_manifest_missing, analyze_run,
)
from mawi_global_analysis.flow_size_ks.metrics import ks_exact
from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.port_composition.analysis import (
    EXTRA_COLUMNS, V3_SCHEMA, _check_against_ks_bundle, _check_ks_populations, _check_source_provenance,
    _record_selection_reuse, _saved_selection_history, _write_csv, classify_batch_service_ports, read_ks_bundle,
)
from mawi_global_analysis.traffic_class import analysis as classes

from .metrics import DISTANCES, compare, median, mixture_frequencies, pooled

SCHEMA = 'traffic-class-size-v1'
FREQUENCIES = (*classes.IDENTIFIERS, 'traffic_class', 'packet_count', 'frequency')
CLASS_STATS = (*classes.IDENTIFIERS, 'traffic_class', 'flows', 'packets', 'bytes', 'flow_share', 'mean',
               'median', 'single_packet_flows', 'single_packet_share', 'le3_packet_flows',
               'le3_packet_share', 'ks_distance', 'x_star')
PREFIX_STATS = (*classes.IDENTIFIERS, 'prefix_length', 'flows', 'packets', 'mean', 'single_packet_share',
                'le3_packet_share', *(f'd_{metric}' for metric in DISTANCES), 'delta_d',
                *(f'x_{metric}' for metric in DISTANCES), *(f'exact_{metric}' for metric in DISTANCES))


def saved_rule(record, parse, label):
    text = record.get('text')
    if not isinstance(text, str) or hashlib.sha256(text.encode('utf-8')).hexdigest() != record.get('sha256'):
        raise ValueError(f'{label} rule text sha256 mismatch')
    try:
        return parse(text)
    except YAMLError as error:
        raise ValueError(f'{label} rule is invalid YAML') from error


def saved_class_rule(record):
    rule = saved_rule(record, classes.parse_rule, 'traffic class')
    # Reject pre-Phase 1 tables while accepting both saved and merged Web tables.
    required = {'realtime', 'file_transfer', 'database'}
    if list(rule.order) != record.get('order') or not required.issubset(rule.order):
        raise ValueError('expected the saved Phase 1 table with realtime, file_transfer and database in recorded order')
    return rule


def _check_provenance(reference, other):
    _check_source_provenance(reference, other)
    left, right = (s.get('selection_run') or {} for s in (reference, other))
    for key in ('run_name', 'manifest_sha256', 'prefixes_sha256', 'flow_prefix_membership_sha256'):
        if left.get(key) != right.get(key):
            raise ValueError(f'input provenance mismatch: selection_run.{key}')


def read_rows(path, columns):
    with path.open(encoding='utf-8', newline='') as stream:
        reader = csv.DictReader(stream)
        if tuple(reader.fieldnames or ()) != columns:
            raise ValueError(f'{path.name}: unexpected columns')
        for row in reader:
            if None in row or None in row.values():
                raise ValueError(f'{path.name}: malformed row {reader.line_num}')
            yield row


def _expected_frequencies(path, prefixes, expected_rows):
    tables = {prefix: {} for prefix in prefixes}
    for row in read_rows(path, FREQUENCY_COLUMNS):
        prefix, size, count = row['distribution'], int(row['packet_count']), int(row['frequency'])
        if prefix not in tables or size in tables[prefix] or min(size, count) <= 0:
            raise ValueError(f'KS frequencies.csv: invalid or duplicate frequency {row}')
        tables[prefix][size] = count
    if sum(map(len, tables.values())) != expected_rows:
        raise ValueError('KS frequencies.csv: row count differs from the summary')
    return tables


class _ClassAggregator:
    def __init__(self, prefixes, rule, port_rule, improved):
        self.tables = {prefix: {name: Population() for name in rule.order} for prefix in prefixes}
        self.port_rule = port_rule
        self.lookup = rule.port_lookup()
        self.improved = improved

    def __call__(self, batch: FlowBatch) -> None:
        ports = classify_batch_service_ports(batch, self.port_rule, self.lookup if self.improved else None)
        labels = self.lookup.class_ids(ports.protocol, ports.service, ports.class_only)
        # Group once per class, then intersect its indices with the native OR
        # masks. This avoids scanning all rows once per (prefix, class) pair.
        for label, name in enumerate(self.tables[OVERALL]):
            indices = np.flatnonzero(labels == label)
            if not len(indices):
                continue
            self.tables[OVERALL][name].add(batch.packets[indices], batch.byte_counts[indices])
            for prefix, src in batch.src_in.items():
                members = indices[src[indices] | batch.dst_in[prefix][indices]]
                self.tables[prefix][name].add(batch.packets[members], batch.byte_counts[members])


def _share(count, total):
    return count / total if total else None


def _short(frequencies):
    return frequencies.get(1, 0), sum(frequencies.get(size, 0) for size in (1, 2, 3))


def _class_stats(ids, tables):
    overall = tables[OVERALL]
    for prefix, table in tables.items():
        total = sum(pop.flow_count for pop in table.values())
        for name, pop in table.items():
            n, freq = pop.flow_count, pop.frequencies
            single, short = _short(freq)
            distance = ks_exact(overall[name].frequencies, freq) if n else None
            yield (*ids, prefix, name, n, pop.packet_total, pop.byte_total, _share(n, total),
                   _share(pop.packet_total, n), median(freq, n) if n else None,
                   single, _share(single, n), short, _share(short, n),
                   distance.value if distance else None, distance.x_star if distance else None)


def _prefix_stats(ids, ks, saved, tables):
    overall = {name: pop.frequencies for name, pop in tables[OVERALL].items()}
    for item in ks.prefixes:
        row = saved[item.prefix]
        if item.prefix_length != int(row['prefix_length']):
            raise ValueError(f'{item.prefix}: Prefix length differs from saved KS')
        pop = item.population
        n = pop.flow_count
        single, short = _short(pop.frequencies)
        values = (None,) * 10
        if n:
            table = {name: p.frequencies for name, p in tables[item.prefix].items()}
            original, adjusted, composition = compare(overall, table)
            if (original != item.ks or original.distance != Fraction(int(row['ks_numerator']),
                                                                     int(row['ks_denominator']))
                    or original.x_star != int(row['x_star']) or original.value != float(row['ks_distance'])):
                raise ValueError(f'{item.prefix}: D_original or x* differs from saved KS')
            metrics = (original, adjusted, composition)
            values = (*(d.value for d in metrics), float(original.distance - adjusted.distance),
                      *(d.x_star for d in metrics), *(str(d.distance) for d in metrics))
        elif any(row[key] for key in ('ks_distance', 'ks_numerator', 'ks_denominator', 'x_star')):
            raise ValueError(f'{item.prefix}: saved KS exists for an empty Prefix')
        yield (*ids, item.prefix, item.prefix_length, n, pop.packet_total,
               _share(pop.packet_total, n), _share(single, n), _share(short, n), *values)


def _validate_populations(ids, tables, ks, saved, class_rows):
    expected = {}
    wanted = {(prefix, name) for prefix, table in tables.items() for name in table}
    for row in class_rows.to_dict('records'):
        key = row['prefix'], row['traffic_class']
        if key not in wanted or key in expected or tuple(row[c] for c in classes.IDENTIFIERS[:4]) != tuple(
                '' if part is None else part for part in ids):
            raise ValueError(f'class_composition.csv: invalid identifier or duplicate row {key}')
        expected[key] = tuple(int(row[c]) for c in ('flows', 'packets', 'bytes'))
    if wanted != expected.keys():
        raise ValueError('class_composition.csv: missing Prefix/class rows')
    populations = {OVERALL: ks.overall, **{item.prefix: item.population for item in ks.prefixes}}
    for prefix, table in tables.items():
        classes_by_size = {name: p.frequencies for name, p in table.items()}
        total_by_size = pooled(classes_by_size)
        if saved[prefix] != total_by_size or populations[prefix].frequencies != total_by_size:
            raise ValueError(f'{prefix}: packet_count frequencies differ from KS')
        for name, pop in table.items():
            counts = sum(pop.frequencies.values()), sum(s * f for s, f in pop.frequencies.items()), pop.byte_total
            if counts != expected[prefix, name] or counts[:2] != (pop.flow_count, pop.packet_total):
                raise ValueError(f'{prefix} / {name}: class flows, packets or bytes differ from Phase 1')
        # For each aggregate, the observed weights n_c give integer masses
        # identical to the saved counts at every support point.
        if mixture_frequencies(classes_by_size, {name: p.flow_count for name, p in table.items()}) != saved[prefix]:
            raise ValueError(f'{prefix}: class CDFs do not reconstruct the saved CDF')


def code_identity():
    package = Path(__file__).resolve().parent
    dependencies = ('flow_size_ks/analysis.py', 'flow_size_ks/metrics.py', 'port_composition/analysis.py',
                    'traffic_class/analysis.py', 'service_port.py', 'flow_length.py', 'flow_stage.py', 'membership.py',
                    'hashing.py', 'config.py')
    paths = [*sorted(package.glob('*.py')), *(package.parent / name for name in dependencies)]
    return {'module_sha256': {str(path.relative_to(package.parent)): sha256_file(path) for path in paths},
            'git': _git_identity(package.parents[2])}


def run_bundle(root, ks_dir, composition_dir, traffic_class_dir, output, *, chunksize=500_000, progress=None,
               use_saved_selection=False):
    """Verify source identities and publish an immutable Phase 2 aggregate."""
    def build(work):
        ks_input = read_ks_bundle(ks_dir)
        comp = classes.load_composition(composition_dir)
        tc = classes.load_bundle(traffic_class_dir)
        cs, ts = comp['summary'], tc['summary']
        inputs = {
            name: {'path': str(bundle['path']), 'summary_sha256': bundle['summary_sha256']}
            for name, bundle in (('flow_size_ks', ks_input), ('port_composition', comp), ('traffic_class', tc))
        }
        for name in ('flow_size_ks', 'port_composition'):
            if inputs[name]['summary_sha256'] != ts['inputs'][name]['summary_sha256']:
                raise ValueError(f'{name} summary SHA-256 differs from the Phase 1 input')
        if cs['ks_consistency']['ks_bundle']['summary_sha256'] != ks_input['summary_sha256']:
            raise ValueError('flow_size_ks summary SHA-256 differs from the port-composition input')
        identity = ('dataset_id', 'run_name', 'selection_run')
        fields = (*identity, 'selection_method', 'selected_prefixes')
        if any(cs[k] != ts[k] for k in fields) or any(cs[k] != ks_input[k] for k in (*identity, fields[-1])):
            raise ValueError('KS, port-composition and Phase 1 bundle identities or selected Prefixes differ')
        _check_provenance(ks_input['provenance'], cs['provenance'])

        rule = saved_class_rule(ts['class_rule'])
        improved = cs['schema_version'] == V3_SCHEMA
        if improved:
            if ts['class_rule']['sha256'] != cs['class_rule']['sha256']:
                raise ValueError('Phase 1 class table differs from the table bound to the v3 composition')
            port_rule = service_port.V3_RULE
        else:
            port_rule = saved_rule(cs['service_port_rule'], service_port.parse_rule, 'service port')
            if cs['service_port_rule']['rule'] != port_rule.as_dict():
                raise ValueError('parsed service port rule differs from its summary metadata')
        prefixes = [OVERALL, *ks_input['selected_prefixes']]
        ks_path = Path(ks_input['path'])
        ks_summary = json.loads((ks_path / 'summary.json').read_text(encoding='utf-8'))
        expected = _expected_frequencies(classes._verified(ks_path, ks_summary, 'frequencies.csv'), prefixes,
                                         ks_summary['files']['frequencies.csv']['row_count'])
        prefix_rows = [row['prefix'] for row in read_rows(ks_path / 'prefix_stats.csv', STATS_COLUMNS)]
        if prefix_rows != prefixes[1:] or len(prefix_rows) != ks_summary['files']['prefix_stats.csv']['row_count']:
            raise ValueError('KS prefix_stats.csv does not match the selected Prefixes')
        aggregator = _ClassAggregator(prefixes, rule, port_rule, improved)
        dataset, run, selection, method = (ts[key] for key in fields[:4])
        root_path = Path(root).expanduser().resolve()
        historical_selection = None
        if use_saved_selection and selection and _selection_manifest_missing(root_path, dataset, selection):
            historical_selection = _saved_selection_history(ks_input, cs['provenance'])
        legacy_flow_path = None
        legacy_flow_state = None
        old_provenance = ks_input['provenance']
        if old_provenance['source_artifacts']['flows']['recorded_sha256'] is None:
            legacy_flow_path = _input_paths(root_path, dataset, run).get('flows')
            if legacy_flow_path is not None and legacy_flow_path.is_file():
                legacy_flow_state = _file_state({'flows': legacy_flow_path})['flows']
                saved_state = old_provenance['source_file_state']['flows']
                if legacy_flow_state != (saved_state['size'], saved_state['mtime_ns']):
                    raise ValueError('legacy canonical flows size or mtime differs from saved KS provenance')
        ks = analyze_run(root_path, dataset, run, chunksize=chunksize, selection_run=selection,
                         extra_columns=EXTRA_COLUMNS, on_chunk=aggregator, progress=progress,
                         saved_selection_prefixes=tuple(prefixes[1:]) if historical_selection is not None else None)
        if historical_selection is None:
            changed_selection = _check_against_ks_bundle(ks_input, ks, use_saved_selection=use_saved_selection)
            if changed_selection is not None:
                # The live ledgers have been checked against KS. Keep the saved
                # selection identity used by the Phase 1 input bundles.
                _record_selection_reuse(ks, old_provenance['selection_run'], current=changed_selection)
            _check_provenance(old_provenance, ks.provenance)
        else:
            _check_source_provenance(old_provenance, ks.provenance)
            _check_ks_populations(ks_input, ks)
            _record_selection_reuse(ks, historical_selection)
        ids = dataset, run, selection, method
        tables = aggregator.tables
        _validate_populations(ids, tables, ks, expected, tc['classes'])
        flows = ks.provenance['source_artifacts']['flows']
        flow_sha256 = flows['recorded_sha256']
        if legacy_flow_path is not None:
            # Legacy manifests do not bind the CSV bytes. Record the observed
            # bytes for cross-method equality, with the legacy status intact.
            if legacy_flow_state != _file_state({'flows': legacy_flow_path})['flows']:
                raise ValueError('canonical flows changed before hashing')
            flow_sha256 = sha256_file(legacy_flow_path)
            if legacy_flow_state != _file_state({'flows': legacy_flow_path})['flows']:
                raise ValueError('canonical flows changed during hashing')
        if historical_selection is not None and historical_selection.get('schema_version') == RANKED_SCHEMA:
            if (historical_selection.get('canonical_flows_sha256') != flow_sha256
                    or historical_selection.get('capture_sha256') != ks.provenance['source_input_sha256']):
                raise ValueError('saved ranked selection canonical input identity differs')
        outputs = (
            ('class_frequencies.csv', FREQUENCIES,
             ((*ids, prefix, name, size, count) for prefix, table in tables.items()
              for name, pop in table.items() for size, count in sorted(pop.frequencies.items()))),
            ('class_size_stats.csv', CLASS_STATS, _class_stats(ids, tables)),
            ('composition_adjusted_ks.csv', PREFIX_STATS, _prefix_stats(ids, ks, ks_input['stats'], tables)),
        )
        files = {}
        for name, columns, rows in outputs:
            count = _write_csv(work / name, columns, rows)
            files[name] = {'sha256': sha256_file(work / name), 'row_count': count}
        summary = {
            'schema_version': SCHEMA,
            'created_at': datetime.now(timezone.utc).isoformat(timespec='seconds'),
            **{key: ts[key] for key in fields},
            'provenance': ks.provenance, 'canonical_flows_sha256': flow_sha256,
            'inputs': inputs, 'class_rule': ts['class_rule'], 'service_port_rule': cs['service_port_rule'],
            'port_composition_schema': cs['schema_version'],
            'definitions': {
                'flows': 'Every saved canonical bidirectional IPv4 TCP/UDP flow in Overall exactly once.',
                'membership': 'Native Prefix, IPv4 src_ip OR dst_ip. Both endpoints in one Prefix count once. '
                              'A flow may belong to multiple selected Prefixes.',
                'flow_size': 'packet_count', 'bytes': 'canonical byte_count',
                'class_share': 'Class flows divided by population flows, including undetermined.',
                'short_flow_shares': 'Size == 1 and size <= 3 divided by flows of the reported class or Prefix.',
                'median': 'Sample median, averaging the two central order statistics for an even flow count.',
                'cdf': 'Right-continuous cumulative mass; adjusted CDF uses Overall class CDFs and Prefix flow shares.',
                'ks': 'Descriptive maximum absolute difference on the union support of each pair. '
                      'Exact rational distances; x is the first maximum, including zero distance. '
                      'Empty distributions have undefined CDF and comparisons.',
                'delta_d': 'D_original minus D_adjusted. Distances are nonadditive and descriptive.',
            },
            'validation': {'input_summary_and_rule_hashes': True,
                           'canonical_hash_matches_saved_manifest': flows['content_hash_verified'],
                           'legacy_canonical_size_mtime_match': True if legacy_flow_path is not None else None,
                           'ks_packet_count_frequencies': True,
                           'phase1_class_flows_packets_bytes': True, 'ks_original_distance_and_x': True,
                           'cdf_reconstruction': True, 'adjusted_cdf_monotone_normalized': True,
                           'cross_method_overall': 'checked at render time'},
            'code': code_identity(), 'files': files,
        }
        (work / 'summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2) + '\n',
                                           encoding='utf-8')
    return classes._publish(output, '.traffic-class-size-', build)
