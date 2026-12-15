"""Audit the endpoint ports of saved Overall flows whose service port is unknown."""
from __future__ import annotations

from collections.abc import Iterable
from contextlib import closing
import csv
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sqlite3

import numpy as np
import pandas as pd
from yaml import YAMLError

from mawi_global_analysis import service_port
from mawi_global_analysis.flow_length import _integers
from mawi_global_analysis.flow_size_ks.analysis import FLOW_USE, OVERALL
from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.port_composition.analysis import (
    EXTRA_COLUMNS, PROTOCOL_NAMES, _write_csv, classify_flow_service_ports,
)

from . import analysis as classes
from .iana_registry import load_registry
from .port_details import (
    COUNTS, _add, _canonical_identity, _counts, _expected_counts, _identity, _overall_provenance, _read_manifest,
    _read_ports, _rule_text, browser_integer,
)

SCHEMA = 'traffic-class-undetermined-v1'
CATEGORIES = ('one_known', 'same_class', 'different_classes', 'well_known', 'other')
SUMMARY_CSV = 'undetermined_summary.csv'
PAIRS_CSV = 'undetermined_port_pairs.csv'
TOP_CSV = 'undetermined_top20.csv'
IANA_CSV = 'tcp_only_iana.csv'
SUMMARY_COLUMNS = ('category', 'protocol', *COUNTS)
PAIR_COLUMNS = ('protocol', 'port_a', 'port_b', 'class_a', 'class_b', 'category',
                'other_protocol_class_a', 'other_protocol_class_b', 'iana_names_a', 'iana_names_b', *COUNTS)
TOP_COLUMNS = ('rank_by', 'rank', *PAIR_COLUMNS)
TOP_LIMIT = 20
ZERO = (0, 0, 0)
PORT_3389 = ('udp', 3389)
FLOW_COLUMNS = (*FLOW_USE, *EXTRA_COLUMNS)


def _total(rows: Iterable[tuple[int, int, int]]) -> tuple[int, int, int]:
    result = ZERO
    for row in rows:
        result = _add(result, row)
    return result


def _assignments(rule: classes.ClassRule) -> dict[tuple[str, int], str]:
    return {(protocol, port): name for name, protocols in rule.classes
            for protocol, ports in protocols.items() for port in ports}


def _only_udp_3389(before: classes.ClassRule, after: classes.ClassRule) -> None:
    expected = tuple((name, ports | {'udp': ports['udp'] | {3389}}) if name == 'remote' else (name, ports)
                     for name, ports in before.classes)
    if (len(before.order) != 13 or before.classify(*PORT_3389) != 'other_registered'
            or after.classify(*PORT_3389) != 'remote' or replace(before, classes=expected) != after):
        raise ValueError('class table must contain 13 classes and add only udp/3389 to remote')


def _verify_class_bundle(bundle, composition_digest, ks_digest, identity, overall_cells):
    summary = bundle['summary']
    inputs = summary['inputs']
    if (_identity(summary) != identity or inputs['port_composition']['summary_sha256'] != composition_digest
            or inputs['flow_size_ks']['summary_sha256'] != ks_digest
            or summary['ks_consistency']['flows_packets_bytes_match'] is not True):
        raise ValueError('class bundle does not match the saved port composition and KS input')
    rule_record = summary['class_rule']
    rule = classes.parse_rule(_rule_text(rule_record, 'traffic class'))
    if list(rule.order) != rule_record['order']:
        raise ValueError('saved class order differs from the table')
    class_rows = bundle['classes'].loc[lambda frame: frame.prefix == OVERALL]
    totals_rows = bundle['prefixes'].loc[lambda frame: frame.prefix == OVERALL]
    actual = _expected_counts(class_rows, identity, [OVERALL], bundle['path'], rule.order)
    total = _expected_counts(totals_rows, identity, [OVERALL], bundle['path'])[OVERALL]
    expected = dict.fromkeys(rule.order, ZERO)
    for key, count in overall_cells.items():
        name = rule.classify(*key)
        expected[name] = _add(expected[name], count)
    if _total(expected.values()) != total or any(actual[OVERALL, name] != count for name, count in expected.items()):
        raise ValueError('saved Overall class totals differ from saved port composition')
    return rule, actual[OVERALL, 'undetermined']


def _source_state(path: Path) -> dict:
    stat = path.stat()
    return {'size': stat.st_size, 'mtime_ns': stat.st_mtime_ns}


def _collect_pairs(db, path, chunksize, port_rule, expected_rows, overall):
    # Validated nonnegative totals bound all chunk/group sums to signed 64-bit.
    if max(overall) > np.iinfo(np.int64).max:
        raise ValueError('saved Overall totals exceed the canonical aggregate integer range')
    db.execute('''CREATE TABLE pairs (protocol INTEGER, port_a INTEGER, port_b INTEGER,
               flows INTEGER, packets INTEGER, bytes INTEGER,
               PRIMARY KEY(protocol, port_a, port_b)) WITHOUT ROWID''')
    insert = '''INSERT INTO pairs VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(protocol, port_a, port_b) DO UPDATE SET
                flows = flows + excluded.flows, packets = packets + excluded.packets,
                bytes = bytes + excluded.bytes'''
    canonical_rows = 0
    total = ZERO
    with pd.read_csv(path, dtype=str, keep_default_na=False, usecols=list(FLOW_COLUMNS),
                     chunksize=chunksize) as chunks:
        for frame in chunks:
            canonical_rows += len(frame)
            version = _integers(frame.ip_version, 'flows.ip_version')
            protocol = _integers(frame.protocol, 'flows.protocol')
            if not version.isin((4, 6)).all() or not protocol.isin(PROTOCOL_NAMES).all():
                raise ValueError('canonical flows must use IPv4/IPv6 and TCP/UDP')
            ipv4 = frame.loc[version == 4]
            packets = _integers(ipv4.packet_count, 'flows.packet_count', 1).to_numpy()
            byte_counts = _integers(ipv4.byte_count, 'flows.byte_count').to_numpy()
            total = _add(total, (len(ipv4), int(packets.sum(dtype=object)), int(byte_counts.sum(dtype=object))))
            if any(value > expected for value, expected in zip(total, overall)):
                raise ValueError('canonical IPv4 totals exceed the saved Overall counts')
            ports = classify_flow_service_ports(ipv4, port_rule)
            unknown = ports.service == service_port.NO_PORT
            if not unknown.any():
                continue
            a, b = ports.src_port[unknown], ports.dst_port[unknown]
            rows = pd.DataFrame({'protocol': ports.protocol[unknown], 'port_a': np.minimum(a, b),
                                 'port_b': np.maximum(a, b), 'flows': 1, 'packets': packets[unknown],
                                 'bytes': byte_counts[unknown]})
            grouped = rows.groupby(['protocol', 'port_a', 'port_b'], sort=False)[list(COUNTS)].sum()
            with db:
                db.executemany(insert, grouped.reset_index().itertuples(index=False, name=None))
    if canonical_rows != expected_rows or total != overall:
        raise ValueError('canonical row count or IPv4 totals differ from the saved Overall')


def _category(a, b, class_a, class_b):
    if class_a and class_b:
        return 'same_class' if class_a == class_b else 'different_classes'
    if class_a or class_b:
        return 'one_known'
    return 'well_known' if min(a, b) <= 1023 else 'other'


def _export_pairs(db, work, rule, registry):
    assignments = _assignments(rule)
    endpoints = {}
    references = {}
    categories = dict.fromkeys(((key, p) for key in CATEGORIES for p in classes.PROTOCOLS), ZERO)

    def endpoint(protocol, port):
        key = protocol, port
        if key not in endpoints:
            opposite = 'tcp' if protocol == 'udp' else 'udp'
            name = assignments.get(key, '')
            other_name = assignments.get((opposite, port), '') if not name else ''
            registration = registry.lookup(protocol, port)
            iana = '; '.join(sorted({service for service, _ in registration.records if service}))
            endpoints[key] = name, other_name, iana
            if not name and (other_name or iana):
                references[key] = [protocol, port, other_name, iana]
        return endpoints[key]

    def row(protocol, a, b, counts):
        name_a, other_a, iana_a = endpoint(protocol, a)
        name_b, other_b, iana_b = endpoint(protocol, b)
        key = _category(a, b, name_a, name_b)
        return (protocol, a, b, name_a, name_b, key, other_a, other_b, iana_a, iana_b, *counts)

    def pair_rows():
        for number, a, b, *counts in db.execute('SELECT * FROM pairs ORDER BY protocol, port_a, port_b'):
            protocol = PROTOCOL_NAMES[number]
            record = row(protocol, a, b, counts)
            key = record[5], protocol
            categories[key] = _add(categories[key], tuple(counts))
            yield record

    def top_rows():
        for number, protocol in PROTOCOL_NAMES.items():
            for metric in COUNTS:
                ranked = db.execute(f'''SELECT port_a, port_b, flows, packets, bytes FROM pairs
                                       WHERE protocol = ? ORDER BY {metric} DESC, port_a, port_b LIMIT ?''',
                                    (number, TOP_LIMIT))
                for rank, (a, b, *counts) in enumerate(ranked, 1):
                    yield metric, rank, *row(protocol, a, b, counts)

    _write_csv(work / PAIRS_CSV, PAIR_COLUMNS, pair_rows())
    _write_csv(work / TOP_CSV, TOP_COLUMNS, top_rows())
    _write_csv(work / SUMMARY_CSV, SUMMARY_COLUMNS, ((*key, *counts) for key, counts in categories.items()))
    return categories, [references[key] for key in sorted(references)]


def _export_iana(work, before, registry):
    assignments = _assignments(before)

    def rows():
        for (protocol, port), name in sorted(assignments.items()):
            if protocol != 'tcp' or ('udp', port) in assignments:
                continue
            tcp, udp = (registry.lookup(p, port) for p in ('tcp', 'udp'))
            tcp_names, udp_names = ({name for name, _ in registration.records if name}
                                    for registration in (tcp, udp))
            shared = tcp_names & udp_names if tcp.status == udp.status == 'assigned' else set()
            yield port, name, '; '.join(sorted(tcp_names)), '; '.join(sorted(udp_names)), udp.status, bool(shared)

    _write_csv(work / IANA_CSV,
               ('port', 'tcp_class', 'tcp_service_names', 'udp_service_names', 'udp_status', 'same_service'), rows())


def run_audit(before_dir, after_dir, composition_dir, registry_path, output, *,
              root=Path('.'), flows=None, chunksize=500_000):
    """Compare the saved class bundles and audit only their shared Overall population."""
    if type(chunksize) is not int or chunksize < 1:
        raise ValueError('chunksize must be a positive integer')

    def build(work):
        composition = Path(composition_dir).expanduser().resolve()
        summary, digest = _read_manifest(composition)
        if summary['schema_version'] != classes.COMPOSITION_SCHEMA:
            raise ValueError('audit-undetermined requires a legacy v2 composition')
        identity = _identity(summary)
        source = _overall_provenance(summary, composition)
        ks_match = summary['ks_consistency']['ks_bundle']
        if not ks_match or ks_match.get('totals_match') is not True:
            raise ValueError('Overall audit requires a KS-matched port-composition bundle')
        path = classes._verified(composition, summary, 'composition.csv')
        cells = _read_ports(path, identity, [OVERALL, *summary['selected_prefixes']], overall_only=True)[OVERALL]
        before, after = (classes.load_bundle(path) for path in (before_dir, after_dir))
        before_rule, before_unknown = _verify_class_bundle(before, digest, ks_match['summary_sha256'], identity, cells)
        after_rule, after_unknown = _verify_class_bundle(after, digest, ks_match['summary_sha256'], identity, cells)
        _only_udp_3389(before_rule, after_rule)
        overall = _total(cells.values())
        expected = {protocol: cells.get((protocol, None), ZERO) for protocol in classes.PROTOCOLS}
        if before_unknown != after_unknown or before_unknown != _total(expected.values()):
            raise ValueError('saved undetermined totals differ before and after the class change')
        port_rule = service_port.parse_rule(source['service_port_rule'])
        if port_rule.as_dict() != summary['service_port_rule']['rule']:
            raise ValueError('saved service-port rule differs from its metadata')

        provenance = summary['provenance']
        artifact = provenance['source_artifacts']['flows']
        fingerprint = _canonical_identity(provenance)
        if flows is None:
            flows_path = Path(root).expanduser() / Path(artifact['path']).expanduser()
        else:
            flows_path = Path(flows).expanduser()
        canonical = flows_path.resolve()
        if not canonical.is_file():
            raise FileNotFoundError(f'canonical flows CSV not found: {canonical}')
        state = _source_state(canonical)
        checksum = fingerprint['recorded_sha256']
        if checksum is None and state != fingerprint['legacy_file_state']:
            raise ValueError('canonical CSV size or mtime differs from the saved port-composition provenance')
        registry = load_registry(registry_path)
        with closing(sqlite3.connect(work.parent / 'pairs.sqlite')) as db:
            try:
                _collect_pairs(db, canonical, chunksize, port_rule, artifact['row_count'], overall)
                categories, references = _export_pairs(db, work, after_rule, registry)
            except sqlite3.Error as error:
                raise ValueError(f'could not aggregate the canonical port pairs: {error}') from error
        observed_hash = sha256_file(canonical)
        if (checksum is not None and observed_hash != checksum) or _source_state(canonical) != state:
            raise ValueError('canonical CSV changed or its SHA-256 differs from the saved input')
        for protocol, counts in expected.items():
            if _total(categories[category, protocol] for category in CATEGORIES) != counts:
                raise ValueError(f'{protocol}: audited undetermined counts differ from saved port composition')
        _export_iana(work, before_rule, registry)
        moved = cells.get(PORT_3389, ZERO)
        record = {
            'schema_version': SCHEMA, 'scope': OVERALL, 'dataset_id': identity[0], 'run_name': identity[1],
            'inputs': {'before': before['summary_sha256'], 'after': after['summary_sha256'],
                       'composition': digest, 'ks': ks_match['summary_sha256'],
                       'canonical_flows': {'path': str(canonical), 'sha256': observed_hash,
                                           'recorded_sha256': checksum, 'size_and_mtime': state,
                                           'row_count': artifact['row_count']}, 'iana_registry': registry.provenance},
            'source': {key: value for key, value in source.items() if key != 'service_port_rule'},
            'service_port_rule_sha256': summary['service_port_rule']['sha256'],
            'class_rule_sha256': after['summary']['class_rule']['sha256'],
            'overall': dict(zip(COUNTS, overall)),
            'undetermined': {p: dict(zip(COUNTS, counts)) for p, counts in expected.items()},
            'reclassification': {'protocol': 'udp', 'service_port': 3389, 'from': 'other_registered',
                                 'to': 'remote', **dict(zip(COUNTS, moved))},
            'checks': {'only_udp_3389_added': True, 'classes_sum_to_overall': True,
                       'undetermined_unchanged': True, 'audit_matches_saved_by_protocol': True},
            'reference_ports': references,
            'files': {name: {'sha256': sha256_file(work / name)}
                      for name in (SUMMARY_CSV, PAIRS_CSV, TOP_CSV, IANA_CSV)},
            'code': classes.code_identity() | {'service_port_module_sha256': sha256_file(Path(service_port.__file__))},
        }
        (work / 'summary.json').write_text(json.dumps(record, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')

    try:
        return classes._publish(output, '.traffic-class-undetermined-', build)
    except (KeyError, csv.Error, YAMLError) as error:
        raise ValueError(f'invalid saved input for the Overall audit: {error}') from error


def _csv_records(path, fields):
    with path.open(newline='', encoding='utf-8') as stream:
        reader = csv.DictReader(stream, strict=True)
        if tuple(reader.fieldnames or ()) != fields:
            raise ValueError(f'{path}: unexpected columns')
        for row in reader:
            if None in row or None in row.values():
                raise ValueError(f'{path}: malformed row {reader.line_num}')
            yield row


def dashboard_audit(path, dataset, run, class_digest, source, overall_cells):
    """Verify audit identity and the small tables embedded in the dashboard."""
    root = Path(path).expanduser().resolve()
    raw = (root / 'summary.json').read_bytes()
    record = json.loads(raw)
    if (record.get('schema_version'), record.get('scope'), record.get('dataset_id'), record.get('run_name'),
            record.get('class_rule_sha256')) != (SCHEMA, OVERALL, dataset, run, class_digest):
        raise ValueError('undetermined audit does not match the dashboard dataset, run or class table')
    for key in ('source_run_manifest_sha256', 'source_input_sha256'):
        if record['source'].get(key) != source[key]:
            raise ValueError(f'undetermined audit provenance differs: {key}')
    port_digest = hashlib.sha256(source['service_port_rule'].encode('utf-8')).hexdigest()
    if record.get('service_port_rule_sha256') != port_digest:
        raise ValueError('undetermined audit service-port rule differs')
    canonical = record['inputs']['canonical_flows']
    checksum = canonical['recorded_sha256']
    if source['canonical_flows'] != {'row_count': canonical['row_count'], 'recorded_sha256': checksum,
                                     'legacy_file_state': canonical['size_and_mtime'] if checksum is None else None}:
        raise ValueError('undetermined audit canonical flow provenance differs')
    counts = _total(overall_cells.values())
    expected = {p: overall_cells.get((p, None), ZERO) for p in classes.PROTOCOLS}
    if record.get('overall') != dict(zip(COUNTS, counts)) or record.get('undetermined') != {
            p: dict(zip(COUNTS, values)) for p, values in expected.items()}:
        raise ValueError('undetermined audit totals differ from port details')

    categories = {}
    for row in _csv_records(classes._verified(root, record, SUMMARY_CSV), SUMMARY_COLUMNS):
        key = row['category'], row['protocol']
        if key[0] not in CATEGORIES or key[1] not in classes.PROTOCOLS or key in categories:
            raise ValueError('invalid or duplicate undetermined audit category')
        categories[key] = _counts(row)
    for protocol, values in expected.items():
        rows = [categories[key, protocol] for key in CATEGORIES if (key, protocol) in categories]
        if len(rows) != len(CATEGORIES) or _total(rows) != values:
            raise ValueError('undetermined audit categories do not match saved protocol totals')

    ranked = {name: {protocol: [] for protocol in classes.PROTOCOLS} for name in COUNTS}
    for row in _csv_records(classes._verified(root, record, TOP_CSV), TOP_COLUMNS):
        protocol, metric = row['protocol'], row['rank_by']
        if protocol not in expected or metric not in ranked or row['category'] not in CATEGORIES:
            raise ValueError('invalid undetermined audit ranking identifier')
        values, a, b = _counts(row), int(row['port_a']), int(row['port_b'])
        entries = ranked[metric][protocol]
        category_limit = categories[row['category'], protocol]
        if (not 0 <= a <= b <= service_port.MAX_PORT or not values[0]
                or not int(row['rank']) == len(entries) + 1 <= TOP_LIMIT
                or any(value > limit for value, limit in zip(values, category_limit))):
            raise ValueError('invalid undetermined audit rank, ports or counts')
        entries.append([protocol, a, b, row['class_a'], row['class_b'], row['category'],
                        row['iana_names_a'], row['iana_names_b'], *map(browser_integer, values)])
    classes._verified(root, record, PAIRS_CSV)
    return ({'categories': [[*key, *map(browser_integer, categories[key])] for key in categories],
             'ranked': ranked, 'reference_ports': record['reference_ports'],
             'iana_registry': record['inputs']['iana_registry']},
            {'path': str(root), 'summary_sha256': hashlib.sha256(raw).hexdigest()})
