"""Traffic classes per native prefix from a port-composition bundle.

Reads a ``port-composition-v2`` or ``port-composition-v3`` bundle and the flow-size KS bundle it was
matched against (both hash-verified). Never reads flows or PCAPs.

* Each determined (protocol, service_port) maps to the first class of the
  hand-curated table (``configs/traffic-classes.yaml``) that lists it, else to
  ``other_wellknown`` / ``other_registered``; a flow without a service port is
  assigned its saved ``class_only`` label or ``undetermined``.
* A prefix's dominant class is the most frequent class (flows) when its share
  reaches ``dominant_min_share``, else ``mixed``.
* ``many_ports_syn`` is a prefix-level marker of an observed pattern (SYN sent
  from the prefix side to many different ports, mostly one-packet flows). It
  makes no claim about intent and does not change the class composition.
"""
from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import tempfile
from typing import Any

import numpy as np
import pandas as pd
import yaml

from mawi_global_analysis.flow_size_ks.analysis import OVERALL, _git_identity
from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.port_composition.analysis import (
    COMPOSITION_SCHEMAS, SCHEMA as COMPOSITION_SCHEMA, V3_SCHEMA, read_ks_bundle,
)
from mawi_global_analysis.service_port import MAX_PORT, NO_CLASS, PortClassLookup, parse_v3_rule

SCHEMA = 'traffic-class-v1'
FALLBACK = ('other_wellknown', 'other_registered', 'undetermined')
RESERVED = (*FALLBACK, 'mixed')
PROTOCOLS = ('tcp', 'udp')
DEFAULT_CONFIG_PATH = Path(__file__).resolve().parents[3] / 'configs' / 'traffic-classes.yaml'
IDENTIFIERS = ('dataset', 'run', 'selection_run', 'selection_method', 'prefix')
CLASS_COLUMNS = (*IDENTIFIERS, 'traffic_class', 'flows', 'packets', 'bytes',
                 'flow_share', 'packet_share', 'byte_share', 'server_flows', 'client_flows')
THRESHOLDS = ('min_distinct_keys', 'max_top_key_share', 'min_prefix_syn_sender_share',
              'min_single_packet_share')


@dataclass(frozen=True)
class ClassRule:
    classes: tuple[tuple[str, dict[str, frozenset[int]]], ...]
    wellknown_max: int
    dominant_min_share: float
    many_ports_syn: dict[str, float]

    @property
    def order(self) -> tuple[str, ...]:
        return (*(name for name, _ in self.classes), *FALLBACK)

    def classify(self, protocol: str, port: int | None) -> str:
        if port is None:
            return 'undetermined'
        for name, ports in self.classes:
            if port in ports.get(protocol, ()):
                return name
        return 'other_wellknown' if port <= self.wellknown_max else 'other_registered'

    def port_lookup(self) -> PortClassLookup:
        named = np.full((len(PROTOCOLS), MAX_PORT + 1), NO_CLASS, dtype=np.int32)
        for class_id, (_, ports) in enumerate(self.classes):
            for protocol_id, protocol in enumerate(PROTOCOLS):
                named[protocol_id, list(ports[protocol])] = class_id
        return PortClassLookup(self.order, named, self.wellknown_max)


def _number(value: Any, label: str, *, integer: bool = False, low: float = 0, high: float = 1) -> Any:
    kind_ok = type(value) is int if integer else (type(value) in (int, float))
    if not kind_ok or not low <= value <= high:
        raise ValueError(f'{label} must be {"an integer" if integer else "a number"} in {low}..{high}')
    return value


def parse_rule(text: str) -> ClassRule:
    data = yaml.safe_load(text)
    keys = {'classes', 'wellknown_max', 'dominant_min_share', 'many_ports_syn'}
    if not isinstance(data, dict) or set(data) != keys:
        raise ValueError(f'traffic class config needs exactly: {sorted(keys)}')
    if not isinstance(data['classes'], list) or not data['classes']:
        raise ValueError('classes must be a non-empty list')
    classes, seen, names = [], {}, set()
    for entry in data['classes']:
        if not isinstance(entry, dict) or 'name' not in entry or not set(entry) - {'name'} \
                or not set(entry) - {'name'} <= set(PROTOCOLS):
            raise ValueError(f'each class needs a name and tcp and/or udp port lists: {entry!r}')
        name = entry['name']
        if not isinstance(name, str) or not name.isidentifier() or name in RESERVED or name in names:
            raise ValueError(f'invalid or duplicate class name: {name!r}')
        names.add(name)
        ports = {}
        for protocol in PROTOCOLS:
            values = entry.get(protocol, [])
            if not isinstance(values, list):
                raise ValueError(f'{name}.{protocol} must be a list')
            for port in values:
                _number(port, f'{name}.{protocol} port', integer=True, high=65535)
                if (protocol, port) in seen:
                    raise ValueError(f'{protocol}/{port} is listed in both {seen[(protocol, port)]} and {name}')
                seen[(protocol, port)] = name
            ports[protocol] = frozenset(values)
        classes.append((name, ports))
    syn = data['many_ports_syn']
    if not isinstance(syn, dict) or set(syn) != set(THRESHOLDS):
        raise ValueError(f'many_ports_syn needs exactly: {list(THRESHOLDS)}')
    thresholds = {'min_distinct_keys': _number(syn['min_distinct_keys'], 'min_distinct_keys',
                                               integer=True, high=10**9)}
    for key in THRESHOLDS[1:]:
        thresholds[key] = _number(syn[key], key)
    return ClassRule(tuple(classes), _number(data['wellknown_max'], 'wellknown_max', integer=True, high=65535),
                     _number(data['dominant_min_share'], 'dominant_min_share'), thresholds)


def load_rule(path: Path | None = None) -> tuple[ClassRule, str, str, str]:
    """Return ``(rule, exact text, sha256, path label)``."""
    resolved = Path(path).expanduser().resolve() if path is not None else DEFAULT_CONFIG_PATH
    text = resolved.read_bytes().decode('utf-8')
    label = str(resolved) if path is not None else 'configs/traffic-classes.yaml (default)'
    return parse_rule(text), text, hashlib.sha256(text.encode('utf-8')).hexdigest(), label


def load_class_record(path: Path | None = None) -> tuple[ClassRule, dict[str, Any]]:
    rule, text, digest, label = load_rule(path)
    return rule, {'path': label, 'text': text, 'sha256': digest, 'order': list(rule.order),
                  'dominant_min_share': rule.dominant_min_share, 'many_ports_syn': rule.many_ports_syn}


def rule_text(record: dict, label: str) -> str:
    content = record.get('text')
    if not isinstance(content, str) or hashlib.sha256(content.encode('utf-8')).hexdigest() != record.get('sha256'):
        raise ValueError(f'{label}: saved rule text sha256 mismatch')
    return content


def composition_class(rule: ClassRule, protocol: str, port: int | None, class_only: str = '') -> str:
    if class_only:
        if port is not None or not any(name == class_only and ports.get(protocol) for name, ports in rule.classes):
            raise ValueError(f'invalid class_only label {class_only!r} for {protocol}/{port}')
        return class_only
    return rule.classify(protocol, port)


# ---------------------------------------------------------------- inputs

def _verified(path: Path, summary: dict[str, Any], name: str) -> Path:
    record = (summary.get('files') or {}).get(name) or {}
    target = path / name
    if not target.is_file() or sha256_file(target) != record.get('sha256'):
        raise ValueError(f'{name} missing or sha256 mismatch: {target}')
    return target


def load_composition(path: Path) -> dict[str, Any]:
    path = Path(path).expanduser().resolve()
    try:
        summary = json.loads((path / 'summary.json').read_text(encoding='utf-8'))
    except (OSError, ValueError) as error:
        raise ValueError(f'port-composition summary unreadable: {path}: {error}') from error
    schema = summary.get('schema_version')
    if schema not in COMPOSITION_SCHEMAS:
        raise ValueError(f'port-composition bundle must be one of {COMPOSITION_SCHEMAS}: {path}')
    composition = pd.read_csv(_verified(path, summary, 'composition.csv'), dtype=str, keep_default_na=False)
    prefix_summary = pd.read_csv(_verified(path, summary, 'prefix_summary.csv'), dtype=str,
                                 keep_default_na=False)
    bundle = {'path': path, 'summary': summary, 'summary_sha256': sha256_file(path / 'summary.json'),
              'composition': composition, 'prefix_summary': prefix_summary}
    if schema == V3_SCHEMA:
        class_record = summary.get('class_rule') or {}
        rule_record = summary.get('service_port_rule') or {}
        if parse_v3_rule(rule_text(rule_record, 'service port')) != rule_record.get('rule'):
            raise ValueError('parsed v3 service port rule differs from its summary metadata')
        bound = parse_rule(rule_text(class_record, 'traffic class'))
        if class_record.get('order') != list(bound.order):
            raise ValueError('saved traffic class order differs from its rule text')
        required = {'class_only', 'basis_same_class_flows', 'flows', 'service_port', 'prefix_role'}
        if required - set(composition.columns):
            raise ValueError('v3 composition is missing class_only or its supporting columns')
        class_only = composition.class_only.ne('')
        basis = composition.basis_same_class_flows
        if ((class_only & (composition.service_port.ne('') | (basis != composition.flows)
                           | ~composition.prefix_role.isin(('', 'internal', 'undetermined'))))
                | (~class_only & basis.ne('0'))).any():
            raise ValueError('v3 composition has inconsistent class_only rows')
        bundle['bound_class_rule'] = bound
    return bundle


def load_ks(path: Path, composition: dict[str, Any]) -> dict[str, Any]:
    bundle = read_ks_bundle(path)
    recorded = (composition['summary'].get('ks_consistency') or {}).get('ks_bundle')
    if not recorded:
        raise ValueError('port-composition bundle was not matched to a KS bundle (--ks-bundle)')
    if recorded.get('summary_sha256') != bundle['summary_sha256']:
        raise ValueError('KS bundle is not the one the port-composition bundle was matched to '
                         '(summary.json sha256 differs)')
    root = Path(bundle['path'])
    summary = json.loads((root / 'summary.json').read_text(encoding='utf-8'))
    frequencies = pd.read_csv(_verified(root, summary, 'frequencies.csv'))
    return {**bundle, 'frequencies': frequencies}


# ---------------------------------------------------------------- classification

def _share(part: int, total: int) -> str:
    return repr(part / total) if total else ''


KS_TOTALS = {'flows': 'flow_count', 'packets': 'packet_count_total', 'bytes': 'byte_count_total'}


def _check_ks_totals(prefix: str, total: dict[str, int], ks_row: dict[str, Any] | None) -> None:
    """Stop unless flows, packets and bytes equal the KS bundle's totals for this population.

    ``ks_row`` is a ``prefix_stats.csv`` row (strings) or the KS ``summary.json`` Overall
    record. The dashboard plots these counts next to D, so they must describe the very
    population D was computed from.
    """
    if not ks_row:
        raise ValueError(f'{prefix}: not in the KS bundle')
    expected = {name: int(ks_row.get(column) or 0) for name, column in KS_TOTALS.items()}
    if any(ks_row.get(column) in (None, '') for column in KS_TOTALS.values()) or expected != total:
        raise ValueError(f'{prefix}: composition flows/packets/bytes {tuple(total.values())} differ from '
                         f'the KS bundle {tuple(expected.values())}')


@dataclass
class ClassResult:
    composition: dict[str, Any]
    ks: dict[str, Any]
    rule: ClassRule
    rule_record: dict[str, Any]
    class_rows: list[tuple]
    prefix_rows: list[dict[str, Any]]


def classify(composition_dir: Path, ks_dir: Path, rule_path: Path | None = None) -> ClassResult:
    composition = load_composition(composition_dir)
    ks = load_ks(ks_dir, composition)
    if 'bound_class_rule' in composition:
        rule, rule_record = composition['bound_class_rule'], composition['summary']['class_rule']
        if rule_path is not None and load_class_record(rule_path)[1]['sha256'] != rule_record['sha256']:
            raise ValueError('traffic class table differs from the table bound to the v3 composition')
    else:
        rule, rule_record = load_class_record(rule_path)
    frame = composition['composition']
    ids = frame.iloc[0][list(IDENTIFIERS[:4])].tolist() if len(frame) else ['', '', '', '']
    summary_rows = composition['prefix_summary'].set_index('prefix')
    prefixes = [OVERALL, *composition['summary']['selected_prefixes']]
    if list(summary_rows.index) != prefixes:
        raise ValueError('prefix_summary.csv does not list Overall and the selected prefixes in order')

    counters = ('flows', 'packets', 'bytes')
    frame = frame.assign(**{c: frame[c].astype('int64') for c in (*counters, 'tcp_syn_observed_flows')})
    labels = frame['class_only'] if 'bound_class_rule' in composition else ('',) * len(frame)
    frame['traffic_class'] = [composition_class(rule, protocol, int(port) if port else None, label)
                              for protocol, port, label in zip(frame.protocol, frame.service_port, labels)]
    for role in ('server', 'client'):
        frame[f'{role}_flows'] = frame.flows.where(frame.prefix_role == role, 0)

    freq = ks['frequencies']
    single = freq[freq.packet_count == 1].groupby('distribution').frequency.sum()
    totals = freq.groupby('distribution').frequency.sum()

    class_rows, prefix_rows = [], []
    for prefix in prefixes:
        rows = frame[frame.prefix == prefix]
        sums = rows.groupby('traffic_class')[[*counters, 'server_flows', 'client_flows']].sum()
        total = {c: int(rows[c].sum()) for c in counters}
        info = summary_rows.loc[prefix]
        if total['flows'] != int(info.flows):
            raise ValueError(f'{prefix}: composition rows do not sum to the prefix total')
        by_class = {}
        for name in rule.order:
            values = [int(sums.at[name, c]) if name in sums.index else 0
                      for c in (*counters, 'server_flows', 'client_flows')]
            by_class[name] = values[0]
            class_rows.append((*ids, prefix, name, *values[:3],
                               *(_share(v, total[c]) for v, c in zip(values[:3], counters)), *values[3:]))
        top = max(rule.order, key=lambda name: (by_class[name], -rule.order.index(name))) \
            if total['flows'] else ''
        top_share = by_class[top] / total['flows'] if total['flows'] else None
        dominant = '' if not total['flows'] else (top if top_share >= rule.dominant_min_share else 'mixed')

        overall = prefix == OVERALL
        ks_flows = int(totals.get(prefix, 0))
        if ks_flows != total['flows']:
            raise ValueError(f'{prefix}: KS frequencies total {ks_flows} differs from composition {total["flows"]}')
        _check_ks_totals(prefix, total, ks['overall'] if overall else ks['stats'].get(prefix))
        single_share = int(single.get(prefix, 0)) / total['flows'] if total['flows'] else None
        syn_sender_share, flag = None, None
        if not overall:
            syn = int(rows.tcp_syn_observed_flows.sum())
            received = int(rows.tcp_prefix_syn_receiver_flows.astype('int64').sum())
            syn_sender_share = (syn - received) / syn if syn else None
            top_key_share = float(info.top_flow_share) if info.top_flow_share else None
            t = rule.many_ports_syn
            flag = bool(int(info.distinct_keys) >= t['min_distinct_keys']
                        and top_key_share is not None and top_key_share < t['max_top_key_share']
                        and syn_sender_share is not None and syn_sender_share >= t['min_prefix_syn_sender_share']
                        and single_share is not None and single_share >= t['min_single_packet_share'])
        ks_row = ks['stats'].get(prefix, {})
        prefix_rows.append({
            **dict(zip(IDENTIFIERS, (*ids, prefix))),
            'prefix_length': '' if overall else ipaddress.ip_network(prefix).prefixlen,
            'flows': total['flows'], 'packets': total['packets'], 'bytes': total['bytes'],
            'dominant_class': dominant, 'top_class': top,
            'top_class_flow_share': '' if top_share is None else repr(top_share),
            **{f'{name}_flow_share': _share(by_class[name], total['flows']) for name in rule.order},
            'distinct_keys': info.distinct_keys, 'top_key': info.top_flow_key,
            'top_key_flow_share': info.top_flow_share,
            'server_flow_share': info.server_flow_share, 'client_flow_share': info.client_flow_share,
            'prefix_syn_sender_share': '' if syn_sender_share is None else repr(syn_sender_share),
            'single_packet_share': '' if single_share is None else repr(single_share),
            'many_ports_syn': '' if flag is None else flag,
            'ks_distance': ks_row.get('ks_distance', ''), 'x_star': ks_row.get('x_star', ''),
            'ks_flow_count': ks_row.get('flow_count', ''),
        })
    return ClassResult(composition, ks, rule, rule_record, class_rows, prefix_rows)


def code_identity() -> dict[str, Any]:
    package = Path(__file__).resolve().parent
    files = {path.name: sha256_file(path) for path in sorted(package.glob('*.py'))}
    for name in ('port_composition/analysis.py', 'flow_size_ks/analysis.py', 'hashing.py'):
        files[f'../{name}'] = sha256_file(package.parent / name)
    return {'module_sha256': files, 'git': _git_identity(package.parents[2])}


def _publish(output_dir: Path, prefix: str, build) -> Path:
    output = Path(output_dir).expanduser()
    if output.exists() or output.is_symlink():
        raise FileExistsError(f'output already exists and will not be overwritten: {output}')
    output = output.resolve()
    if not output.parent.is_dir():
        raise FileNotFoundError(f'output parent directory does not exist: {output.parent}')
    with tempfile.TemporaryDirectory(prefix=prefix, dir=output.parent) as temporary:
        work = Path(temporary) / 'bundle'
        work.mkdir()
        build(work)
        os.rename(work, output)
    return output


def _write_csv(path: Path, columns, rows) -> None:
    with path.open('w', encoding='utf-8', newline='') as stream:
        writer = csv.writer(stream, lineterminator='\n')
        writer.writerow(columns)
        writer.writerows(rows)


def prefix_columns(rule: ClassRule) -> tuple[str, ...]:
    return (*IDENTIFIERS, 'prefix_length', 'flows', 'packets', 'bytes', 'dominant_class', 'top_class',
            'top_class_flow_share', *(f'{name}_flow_share' for name in rule.order), 'distinct_keys',
            'top_key', 'top_key_flow_share', 'server_flow_share', 'client_flow_share',
            'prefix_syn_sender_share', 'single_packet_share', 'many_ports_syn',
            'ks_distance', 'x_star', 'ks_flow_count')


def export(result: ClassResult, output_dir: Path) -> Path:
    def build(work: Path) -> None:
        columns = prefix_columns(result.rule)
        _write_csv(work / 'class_composition.csv', CLASS_COLUMNS, result.class_rows)
        _write_csv(work / 'prefix_classes.csv', columns, ([row[c] for c in columns] for row in result.prefix_rows))
        comp = result.composition
        summary = {
            'schema_version': SCHEMA,
            'created_at': datetime.now(timezone.utc).isoformat(timespec='seconds'),
            'dataset_id': comp['summary']['dataset_id'], 'run_name': comp['summary']['run_name'],
            'selection_run': comp['summary']['selection_run'],
            'selection_method': comp['summary']['selection_method'],
            'evidence_note': 'Derived from saved bundles only. Classes are port-table labels; '
                             'many_ports_syn is an observed pattern, not a statement about intent.',
            'definitions': {
                'traffic_class': 'class_only when supplied; else first listed class naming (protocol, service_port); '
                                 'other_wellknown (<= wellknown_max) / other_registered for unlisted ports, '
                                 'undetermined for a blank port and class',
                'dominant_class': 'most frequent class by flows if its share >= dominant_min_share, else mixed; '
                                  'ties by class order',
                'many_ports_syn': 'all of: distinct_keys >= min_distinct_keys, top key flow share < '
                                  'max_top_key_share, share of observed plain SYNs sent from the prefix side >= '
                                  'min_prefix_syn_sender_share, one-packet flow share >= min_single_packet_share',
                'shares': 'divided by the prefix (or Overall) total, undetermined included',
            },
            'class_rule': result.rule_record,
            'service_port_rule': comp['summary'].get('service_port_rule'),
            'port_composition_schema': comp['summary']['schema_version'],
            'inputs': {
                'port_composition': {'path': str(comp['path']), 'summary_sha256': comp['summary_sha256']},
                'flow_size_ks': {'path': result.ks['path'], 'summary_sha256': result.ks['summary_sha256']},
            },
            # classify() stops otherwise: Overall and every prefix match prefix_stats.csv / summary.json.
            'ks_consistency': {'flows_packets_bytes_match': True},
            'selected_prefixes': comp['summary']['selected_prefixes'],
            'code': code_identity(),
            'files': {name: {'sha256': sha256_file(work / name), 'row_count': count}
                      for name, count in (('class_composition.csv', len(result.class_rows)),
                                          ('prefix_classes.csv', len(result.prefix_rows)))},
        }
        (work / 'summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2) + '\n',
                                           encoding='utf-8')
    return _publish(output_dir, '.traffic-class-', build)


def load_bundle(path: Path) -> dict[str, Any]:
    """Read a traffic-class bundle with hash checks (for rendering)."""
    path = Path(path).expanduser().resolve()
    try:
        summary = json.loads((path / 'summary.json').read_text(encoding='utf-8'))
    except (OSError, ValueError) as error:
        raise ValueError(f'traffic-class summary unreadable: {path}: {error}. '
                         f'Relative paths are read from {Path.cwd()}') from error
    if summary.get('schema_version') != SCHEMA:
        raise ValueError(f'traffic-class bundle must be {SCHEMA}: {path}')
    classes = pd.read_csv(_verified(path, summary, 'class_composition.csv'), dtype=str, keep_default_na=False)
    prefixes = pd.read_csv(_verified(path, summary, 'prefix_classes.csv'), dtype=str, keep_default_na=False)
    return {'path': path, 'summary': summary, 'summary_sha256': sha256_file(path / 'summary.json'),
            'classes': classes, 'prefixes': prefixes, 'order': summary['class_rule']['order']}
