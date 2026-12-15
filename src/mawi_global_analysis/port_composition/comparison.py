"""Count the Overall B-to-C transitions during the v3 composition pass."""
from __future__ import annotations

from collections import defaultdict

import pandas as pd

from mawi_global_analysis import service_port
from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.traffic_class.analysis import load_composition, rule_text

from .analysis import COUNTERS, OVERALL, SCHEMA, _check_source_provenance, _write_csv

COUNTS = COUNTERS[:3]
CSV_NAME = 'service_port_changes.csv'
CHANGE_FIELDS = ('before_class', 'after_class', 'before_basis', 'after_basis', 'service_port_changed')
ZERO = (0, 0, 0)


def _add(a, b):
    return tuple(x + y for x, y in zip(a, b))


def _counts(values):
    return dict(zip(COUNTS, values))


def _ratio(numerators, denominators):
    return {name: n / d if d else None for name, n, d in zip(COUNTS, numerators, denominators)}


def _group(frame, fields, totals):
    grouped = frame.groupby(list(fields), sort=False)[list(COUNTS)].sum()
    for key, values in zip(grouped.index, grouped.itertuples(index=False, name=None)):
        totals[key] = _add(totals.get(key, ZERO), values)


class OverallComparison:
    def __init__(self, legacy_dir, ks, method, class_rule):
        legacy = load_composition(legacy_dir)
        summary = legacy['summary']
        if summary['schema_version'] != SCHEMA:
            raise ValueError('--compare-legacy requires a port-composition-v2 bundle')
        fields = ('dataset_id', 'run_name', 'selection_run', 'selected_prefixes')
        legacy_ks = (summary.get('ks_consistency') or {}).get('ks_bundle') or {}
        if (any(summary[key] != ks[key] for key in fields) or summary['selection_method'] != method
                or legacy_ks.get('summary_sha256') != ks['summary_sha256']):
            raise ValueError('legacy composition must match the saved KS bundle and selection method')
        _check_source_provenance(ks['provenance'], summary['provenance'])
        record = summary['service_port_rule']
        self.legacy_rule = service_port.parse_rule(rule_text(record, 'legacy service port'))
        if self.legacy_rule.as_dict() != record.get('rule'):
            raise ValueError('legacy service port rule differs from its summary metadata')
        self.legacy_input = {'path': str(legacy['path']), 'summary_sha256': legacy['summary_sha256'],
                             'service_port_rule': record, 'schema_version': SCHEMA}
        self.class_rule = class_rule
        self.lookup = class_rule.port_lookup()
        frame = legacy['composition']
        overall = frame[frame.prefix == OVERALL]
        numbers = {name: number for number, name in service_port.PROTOCOL_NAMES.items()}
        self.expected_ports = {}
        self.expected_basis = {name: 0 for name in service_port.LEGACY_BASES}
        for row in overall.to_dict('records'):
            if row['protocol'] not in numbers or row['prefix_role'] != '':
                raise ValueError('invalid Overall row in legacy port composition')
            key = numbers[row['protocol']], int(row['service_port']) if row['service_port'] else service_port.NO_PORT
            values = tuple(int(row[name]) for name in COUNTS)
            if key in self.expected_ports or min(values) < 0:
                raise ValueError('duplicate or negative Overall row in legacy port composition')
            self.expected_ports[key] = values
            for name in self.expected_basis:
                self.expected_basis[name] += int(row[f'basis_{name}_flows'])
        self.old_ports = {}
        self.transitions = {}

    def add(self, ports, packets, byte_counts):
        old, _, old_basis = service_port.classify(ports.src_port, ports.dst_port, self.legacy_rule,
                                                 ports.receiver_side)
        before = self.lookup.class_ids(ports.protocol, old, service_port.NO_CLASS)
        after = self.lookup.class_ids(ports.protocol, ports.service, ports.class_only)
        frame = pd.DataFrame(dict(protocol=ports.protocol, old_port=old, before_class=before, after_class=after,
                                  before_basis=old_basis, after_basis=ports.basis,
                                  service_port_changed=old != ports.service, flows=1,
                                  packets=packets, bytes=byte_counts))
        _group(frame, ('protocol', 'old_port'), self.old_ports)
        _group(frame, CHANGE_FIELDS, self.transitions)

    def export(self, work, overall, files):
        order = self.lookup.order
        class_counts = {name: dict.fromkeys(order, ZERO) for name in ('before', 'after')}
        old_bases = dict.fromkeys(service_port.LEGACY_BASES, ZERO)
        new_bases = dict.fromkeys(service_port.V3_ORDER, ZERO)
        moved_to = dict.fromkeys(order, ZERO)
        resolved_to = dict.fromkeys(order, ZERO)
        moves = defaultdict(lambda: ZERO)
        port_change, class_change, any_change = ZERO, ZERO, ZERO
        rows = []
        for (before, after, old, new, changed), values in sorted(self.transitions.items()):
            b, c = order[before], order[after]
            old_basis, new_basis = service_port.BASES[old], service_port.BASES[new]
            rows.append((b, c, old_basis, new_basis, int(changed), *values))
            class_counts['before'][b] = _add(class_counts['before'][b], values)
            class_counts['after'][c] = _add(class_counts['after'][c], values)
            old_bases[old_basis] = _add(old_bases[old_basis], values)
            new_bases[new_basis] = _add(new_bases[new_basis], values)
            if changed:
                port_change = _add(port_change, values)
            if b != c:
                class_change = _add(class_change, values)
                moved_to[c] = _add(moved_to[c], values)
                if b == 'undetermined':
                    resolved_to[c] = _add(resolved_to[c], values)
            if changed or b != c:
                any_change = _add(any_change, values)
            moves[b, c] = _add(moves[b, c], values)

        if self.old_ports != self.expected_ports or {k: v[0] for k, v in old_bases.items()} != self.expected_basis:
            raise ValueError('recomputed legacy ports or rule bases differ from the saved v2 Overall composition')
        self._check_classes(class_counts, overall, new_bases)
        total = tuple(overall.total(metric) for metric in COUNTS)
        old_unknown = class_counts['before']['undetermined']
        new_unknown = class_counts['after']['undetermined']
        reduction = tuple(b - c for b, c in zip(old_unknown, new_unknown))
        path = work / CSV_NAME
        count = _write_csv(path, (*CHANGE_FIELDS, *COUNTS), rows)
        files[CSV_NAME] = {'row_count': count, 'sha256': sha256_file(path)}
        return {
            'scope': OVERALL, 'before': 'B', 'after': 'C', 'input': self.legacy_input, 'csv': CSV_NAME,
            'overall': _counts(total), 'undetermined': {'before': _counts(old_unknown), 'after': _counts(new_unknown),
                'reduction': _counts(reduction), 'reduction_rate': _ratio(reduction, old_unknown),
                'before_overall_share': _ratio(old_unknown, total), 'after_overall_share': _ratio(new_unknown, total)},
            'service_port_changed': _counts(port_change), 'class_changed': _counts(class_change),
            'port_or_class_changed': _counts(any_change), 'overall_share': {
                'service_port_changed': _ratio(port_change, total), 'class_changed': _ratio(class_change, total),
                'port_or_class_changed': _ratio(any_change, total)},
            'class_totals': {side: {name: _counts(values) for name, values in classes.items()}
                             for side, classes in class_counts.items()},
            'class_transitions': [{'before_class': b, 'after_class': c, **_counts(moves[b, c])}
                                  for b in order for c in order],
            'moved_to_class': {name: _counts(values) for name, values in moved_to.items()},
            'undetermined_to_class': {name: _counts(values) for name, values in resolved_to.items()},
            'by_rule_basis': {side: {name: _counts(values) for name, values in bases.items()}
                              for side, bases in (('before', old_bases), ('after', new_bases))},
        }

    def _check_classes(self, class_counts, overall, new_bases):
        before = dict.fromkeys(self.lookup.order, ZERO)
        after = dict.fromkeys(self.lookup.order, ZERO)
        for (protocol, port), counts in self.expected_ports.items():
            name = self.class_rule.classify(service_port.PROTOCOL_NAMES[protocol],
                                            None if port == service_port.NO_PORT else port)
            before[name] = _add(before[name], counts)
        for (protocol, port, _, class_only), counts in overall.cells.items():
            name = class_only or self.class_rule.classify(service_port.PROTOCOL_NAMES[protocol],
                                                          None if port == service_port.NO_PORT else port)
            after[name] = _add(after[name], counts[:3])
        if class_counts != {'before': before, 'after': after}:
            raise ValueError('transition margins differ from the B and C class compositions')
        if any(values[0] != overall.total(f'basis_{name}_flows') for name, values in new_bases.items()):
            raise ValueError('recomputed v3 rule bases differ from the Overall composition')
