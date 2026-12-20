"""Recount Web12 Phase 2 with fixed Native Prefixes and an auxiliary TCP exclusion."""
from __future__ import annotations

import argparse
from datetime import UTC, datetime
from fractions import Fraction
from hashlib import sha256
from ipaddress import IPv4Network
from itertools import zip_longest
import json
from pathlib import Path

import numpy as np
import pandas as pd

from mawi_global_analysis import service_port, web_flow_anatomy as web
from mawi_global_analysis.flow_size_ks.analysis import (
    OVERALL, Population, _file_state, _input_paths, _ipv4_to_int, _native_prefixes,
)
from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.port_composition import analysis as ports
from mawi_global_analysis.ranked_prefix_selection import ranking
from mawi_global_analysis.traffic_class import analysis as classes
from mawi_global_analysis.traffic_class_size import analysis as phase, report
from mawi_global_analysis.traffic_class_size.metrics import compare, pooled

VERSION = 'unestablished-excluded-v1'
OUTPUT = f'{web.WEB12}-{VERSION}'
EDGE_SECONDS = 10
KS_FIELDS = ('d_original', 'x_original', 'd_adjusted', 'x_adjusted')
EDGES = ('excluded_start_10s', 'excluded_end_10s', 'excluded_rst_only_both_10s',
         'kept_tcp_single_no_syn_rst', 'negative_remainder')
DEFINITION = ('Each canonical bidirectional IPv4 TCP/UDP flow once, excluding only TCP with '
              'packet_count - syn_count - rst_count == 0. SYN includes SYN-ACK. '
              'Keep negative remainders and all UDP. No minimum Prefix population.')


def references(base, dataset, pin, capture, order):
    """Prefer rebuilt methods in the byte extension. Never reconstruct a selection."""
    original, extended = base / web.WEB12, base / (web.WEB12 + '-byte')
    bundles, sets = {}, {}
    for method in (*web.METHODS, 'top24_byte'):
        folder = extended / method / 'sizes'
        if not (folder.exists() or folder.is_symlink()):
            folder = original / method / 'sizes'
        if method == 'top24_byte' and not (folder.exists() or folder.is_symlink()):
            continue
        bundle = report._load(folder)
        s = bundle.summary
        classes._verified(folder, s, 'class_frequencies.csv')
        if (report._definition_identity(bundle) != (dataset, web.RUN, pin['manifest'], pin['canonical'],
                                                   web.CLASS_HASH, web.SERVICE_HASH)
                or bundle.method != method or bundle.port_composition_schema != ports.V3_SCHEMA
                or s['provenance']['source_input_sha256'] != capture or bundle.order != list(order)
                or s['definitions']['flow_size'] != 'packet_count'):
            raise ValueError(f'{method}: Web12 run, canonical input or rule mismatch')
        selected = _native_prefixes(bundle.prefixes)
        ports._check_ranked_method(method, s['provenance'])
        if method != 'volume':
            history = ports._saved_selection_history(s)
            if history['native_membership_rows'] != sum(int(r['flows']) for r in bundle.prefixes.values()):
                raise ValueError(f'{method}: inconsistent saved membership count')
            if method.startswith('top24_'):
                details = history['selection']
                addresses = (int(IPv4Network(p).network_address) for p in selected)
                if (history['canonical_flows_sha256'] != pin['canonical'] or history['capture_sha256'] != capture
                        or details['prefixes'] != selected or not all(p.endswith('/24') for p in selected)
                        or len(selected) != ranking.SELECTION_COUNT or details['count'] != len(selected)
                        or details['sha256'] != ranking.selection_hash(details['mode'], addresses)):
                    raise ValueError(f'{method}: inconsistent saved ranked selection')
        elif s['selection_run'] is not None:
            raise ValueError('volume requires the baseline selection')
        bundles[method], sets[method] = bundle, selected
    if web.prefix_hash({m: sets[m] for m in web.METHODS}) != pin['prefixes']:
        raise ValueError('Web12 native prefix sets differ from Phase 2')
    return bundles, sets


def exclusion_masks(frame, packets, window):
    syn, rst = (frame[key].to_numpy(np.int64) for key in ('syn_count', 'rst_count'))
    if ((syn < 0) | (rst < 0) | (syn > packets) | (rst > packets)).any():
        raise ValueError('invalid canonical TCP flag counts')
    start, end = frame.start_time.to_numpy(float), frame.end_time.to_numpy(float)
    within_end = end <= window['end'] if window['end_inclusive'] else end < window['end']
    valid = (np.isfinite(start) & np.isfinite(end) & (start >= window['start']) & within_end & (end >= start))
    if not valid.all():
        raise ValueError('invalid flow timestamps for capture window')
    early, late = start <= window['start'] + EDGE_SECONDS, end >= window['end'] - EDGE_SECONDS
    tcp = frame.protocol.eq('6').to_numpy()
    remainder = packets - syn - rst
    excluded = tcp & (remainder == 0)
    return excluded, (excluded & early, excluded & late, excluded & early & late & (rst == packets),
                      tcp & (packets == 1) & (syn == 0) & (rst == 0), tcp & (remainder < 0))


def recount(flows, chunksize, rule, sets, window):
    """Classify once, then count the unfiltered control and retained rows independently."""
    networks = {p: IPv4Network(p) for prefixes in sets.values() for p in prefixes}
    lookup = rule.port_lookup()
    prefixes = [OVERALL, *networks]
    order = rule.order
    before, after = ({p: {name: Population() for name in order} for p in prefixes} for _ in range(2))
    removed = {p: np.zeros(len(order), dtype=np.int64) for p in prefixes}
    edges = np.zeros((len(order), len(EDGES)), dtype=np.int64)
    columns = ['ip_version', 'protocol', 'src_ip', 'dst_ip', *ports.EXTRA_COLUMNS, 'packet_count',
               'byte_count', 'syn_count', 'rst_count', 'start_time', 'end_time']
    with pd.read_csv(flows, usecols=columns, chunksize=chunksize, dtype=str, keep_default_na=False) as reader:
        for chunk in reader:
            if not chunk.ip_version.isin(['4', '6']).all() or not chunk.protocol.isin(['6', '17']).all():
                raise ValueError('unexpected canonical IP version or protocol')
            frame = chunk.loc[chunk.ip_version == '4'].reset_index(drop=True)
            if frame.empty:
                continue
            packets, byte_counts = frame.packet_count.to_numpy(np.int64), frame.byte_count.to_numpy(np.int64)
            if ((packets <= 0) | (byte_counts <= 0)).any():
                raise ValueError('invalid canonical packet or byte count')
            excluded, masks = exclusion_masks(frame, packets, window)
            chosen = ports.classify_flow_service_ports(frame, service_port.V3_RULE, lookup)
            labels = lookup.class_ids(chosen.protocol, chosen.service, chosen.class_only)
            for i, mask in enumerate(masks):
                edges[:, i] += np.bincount(labels[mask], minlength=len(order))

            def add(prefix, indices):
                codes = labels[indices]
                removed[prefix] += np.bincount(codes[excluded[indices]], minlength=len(order))
                for code in np.unique(codes):
                    name = order[code]
                    members = indices[codes == code]
                    kept = members[~excluded[members]]
                    before[prefix][name].add(packets[members], byte_counts[members])
                    after[prefix][name].add(packets[kept], byte_counts[kept])

            add(OVERALL, np.arange(len(frame)))
            src = _ipv4_to_int(frame.src_ip, 'src_ip')
            dst = _ipv4_to_int(frame.dst_ip, 'dst_ip')
            for prefix, net in networks.items():
                low, high = int(net.network_address), int(net.broadcast_address)
                members = np.flatnonzero(((low <= src) & (src <= high)) | ((low <= dst) & (dst <= high)))
                if len(members):
                    add(prefix, members)
            if chunk.index.stop // 5_000_000 != chunk.index.start // 5_000_000:
                print(f'Canonical rows read: {chunk.index.stop:,}', flush=True)
    return before, after, removed, edges


def check_balance(before, after, removed):
    for prefix, table in before.items():
        retained = after[prefix]
        for i, (name, pop) in enumerate(table.items()):
            if pop.flow_count != retained[name].flow_count + int(removed[prefix][i]):
                raise ValueError(f'{prefix} {name}: class flow balance mismatch')
        total = sum(pop.flow_count for pop in table.values())
        kept = sum(pop.flow_count for pop in retained.values())
        if total != kept + int(removed[prefix].sum()):
            raise ValueError(f'{prefix}: flow balance mismatch')


def prefix_stats(tables):
    """Phase 2 CSV fields without requiring a separate filtered flow-size KS run."""
    overall = {name: p.frequencies for name, p in tables[OVERALL].items()}
    for prefix, table in tables.items():
        if prefix == OVERALL:
            continue
        observed = {name: p.frequencies for name, p in table.items()}
        total = sum(p.flow_count for p in table.values())
        packets = sum(p.packet_total for p in table.values())
        single, short = phase._short(pooled(observed))
        metrics = (None,) * 10
        if total:
            distances = compare(overall, observed)
            metrics = (*(d.value for d in distances), float(distances[0].distance - distances[1].distance),
                       *(d.x_star for d in distances), *(str(d.distance) for d in distances))
        yield (prefix, IPv4Network(prefix).prefixlen, total, packets, phase._share(packets, total),
               phase._share(single, total), phase._share(short, total), *metrics)


def phase_rows(bundle, populations):
    s = bundle.summary
    ids = (s['dataset_id'], s['run_name'], s['selection_run'], bundle.method)
    tables = {p: populations[p] for p in (OVERALL, *bundle.prefixes)}
    yield 'class_frequencies.csv', phase.FREQUENCIES, (
        (*ids, p, name, size, count) for p, table in tables.items() for name, pop in table.items()
        for size, count in sorted(pop.frequencies.items()))
    yield 'class_size_stats.csv', phase.CLASS_STATS, phase._class_stats(ids, tables)
    yield 'composition_adjusted_ks.csv', phase.PREFIX_STATS, ((*ids, *row) for row in prefix_stats(tables))


def verify_control(bundle, before):
    # Include zero classes, exact distance fractions, x*, and every frequency bin.
    for filename, columns, rows in phase_rows(bundle, before):
        saved = report._checked_rows(bundle.path, bundle.summary, filename, columns)
        for number, (actual, old) in enumerate(zip_longest(rows, saved), 1):
            if actual is None or old is None or tuple('' if v is None else str(v) for v in actual) != tuple(old.values()):
                raise ValueError(f'{bundle.method}: unfiltered Phase 2 mismatch in {filename} row {number}')


def write_csv(path, columns, rows):
    count = ports._write_csv(path, columns, rows)
    return dict(sha256=sha256_file(path), row_count=count)


def save_summary(folder, data):
    path = folder / 'summary.json'
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, allow_nan=False) + '\n', encoding='utf-8')


def write_method(work, bundle, after, common, source):
    folder = work / bundle.method / 'sizes'
    folder.mkdir(parents=True)
    files = {name: write_csv(folder / name, cols, rows) for name, cols, rows in phase_rows(bundle, after)}
    s = bundle.summary
    identity = {k: s[k] for k in ('selection_run', 'selection_method', 'selected_prefixes',
                                  'port_composition_schema', 'class_rule', 'service_port_rule')}
    provenance = {**s['provenance'], 'overall_definition': DEFINITION,
                  'membership_rule': 'Native src_ip OR dst_ip, recomputed from canonical endpoints. '
                                     'Ledger checks are historical, from the unfiltered Phase 2 input.',
                  'selection': 'Fixed Native Prefixes from saved Web12 Phase 2.'}
    provenance.pop('selection_reuse', None)
    summary = dict(**common, **identity, schema_version=phase.SCHEMA, provenance=provenance,
                   inputs={'unfiltered_phase2': source}, definitions={**s['definitions'], 'flows': DEFINITION},
                   files=files)
    save_summary(folder, summary)
    return report._load(folder)


def comparisons(bundles, filtered, before, after, removed, edges):
    counts, by_class, distances = [], [], []
    targets = [('', OVERALL), *((m, p) for m, b in bundles.items() for p in b.prefixes)]
    for method, p in targets:
        old, new = before[p], after[p]
        for i, name in enumerate(old):
            by_class.append((method, p, name, old[name].flow_count, new[name].flow_count, int(removed[p][i])))
        n, k = (sum(pop.flow_count for pop in t.values()) for t in (old, new))
        packets, kept = (sum(pop.packet_total for pop in t.values()) for t in (old, new))
        single = [sum(pop.frequencies.get(1, 0) for pop in t.values()) for t in (old, new)]
        excluded = int(removed[p].sum())
        counts.append((method, p, n, k, excluded, packets, kept, packets-kept, phase._share(excluded, n),
                       phase._share(packets-kept, packets), phase._share(single[0], n), phase._share(single[1], k),
                       k == 0))
        if method:
            left, right = bundles[method].prefixes[p], filtered[method].prefixes[p]
            values = [row[key] for row in (left, right) for key in KS_FIELDS]
            drops = [float(Fraction(left[key]) - Fraction(right[key])) if k else None
                     for key in ('exact_original', 'exact_adjusted')]
            distances.append((method, p, n, k, *values, *drops))
    yield 'exclusion_summary.csv', ('selection_method', 'prefix', 'flows_before', 'flows_after', 'flows_excluded',
                                    'packets_before', 'packets_after', 'packets_excluded', 'flow_exclusion_rate',
                                    'packet_exclusion_rate', 'single_packet_share_before', 'single_packet_share_after',
                                    'empty_after'), counts
    yield 'exclusion_by_class.csv', ('selection_method', 'prefix', 'traffic_class', 'flows_before', 'flows_after',
                                     'flows_excluded'), by_class
    yield 'before_after_ks.csv', ('selection_method', 'prefix', 'flows_before', 'flows_after',
                                  *(f'{field}_{when}' for when in ('before', 'after') for field in KS_FIELDS),
                                  'decrease_original', 'decrease_adjusted'), distances
    yield 'edge_cases.csv', ('traffic_class', *EDGES), [
        ('all', *edges.sum(axis=0)), *((name, *row) for name, row in zip(before[OVERALL], edges, strict=True))]


def read_anatomy_window(base, capture):
    path = base / web.VERSION / 'summary.json'
    raw = path.read_bytes()
    summary = json.loads(raw)
    if (summary.get('schema_version') != web.VERSION or summary.get('dataset_id') != base.name
            or summary.get('run_name') != web.RUN):
        raise ValueError(f'web-flow-anatomy summary identity mismatch: {path}')
    window = summary.get('capture_window')
    if not isinstance(window, dict) or not capture or window.get('capture_sha256') != capture:
        raise ValueError('web-flow-anatomy capture_sha256 differs from baseline input')
    start, end = window.get('start'), window.get('end')
    if (not isinstance(window.get('end_inclusive'), bool)
            or not all(type(t) in (int, float) and np.isfinite(t) for t in (start, end)) or start >= end):
        raise ValueError('invalid web-flow-anatomy capture window')
    return window, dict(path=str(path), sha256=sha256(raw).hexdigest())


def run(root, dataset, *, window_path=None, pcap=None, anatomy_window=False, chunksize=250_000):
    base = root / 'results' / dataset
    pin = web.PINS[dataset]

    def build(work):
        if sum((window_path is not None, pcap is not None, anatomy_window)) > 1:
            raise ValueError('choose one capture window source')
        if chunksize < 1:
            raise ValueError('chunksize must be positive')
        code = phase.code_identity()
        if not code['git']['commit'] or not isinstance(code['git']['working_tree_dirty'], bool):
            raise ValueError('Git commit and working tree status are required for Web12 provenance')
        for path in map(Path, (__file__, web.__file__, web.flow.__file__, ranking.__file__)):
            code['module_sha256'][str(path.relative_to(Path(__file__).parent))] = sha256_file(path)
        paths = _input_paths(root, dataset, web.RUN)
        manifest = paths['run_manifest'].read_bytes()
        if sha256(manifest).hexdigest() != pin['manifest']:
            raise ValueError('Web12 baseline manifest mismatch')
        baseline = json.loads(manifest)['input']
        capture, flows = baseline['sha256'], paths['flows']
        if anatomy_window:
            window, anatomy_summary = read_anatomy_window(base, capture)
        elif pcap is None:
            window = web.capture_window(window_path or flows.with_name('capture_window.json'), capture)
        rule, _, digest, _ = classes.load_rule(web.CONFIGS / 'traffic-classes.yaml')
        if digest != web.CLASS_HASH or sha256_file(web.CONFIGS / 'port-composition-v3.yaml') != web.SERVICE_HASH:
            raise ValueError('Web12 rule hash mismatch')
        bundles, sets = references(base, dataset, pin, capture, rule.order)
        print('Checking canonical SHA-256:', flows, flush=True)
        state = _file_state({'flows': flows})
        if sha256_file(flows) != pin['canonical']:
            raise ValueError('canonical flows SHA-256 differs from Web12')
        if pcap is not None:
            path = Path(baseline['path'] if pcap == 'auto' else pcap).expanduser()
            window = web.pcap_window(root / path, capture)
        before, after, removed, edges = recount(flows, chunksize, rule, sets, window)
        if state != _file_state({'flows': flows}):
            raise ValueError('canonical flows changed during analysis')
        check_balance(before, after, removed)
        sources = {}
        for method, bundle in bundles.items():
            verify_control(bundle, before)
            print(f'{method}: unfiltered Web12 Phase 2 matched', flush=True)
            sources[method] = dict(path=str(bundle.path), summary_sha256=bundle.summary_sha256,
                                   files=bundle.summary['files'], unfiltered_match=True,
                                   selection_reuse=bundle.summary['provenance'].get('selection_reuse'))
        common = dict(condition=VERSION, dataset_id=dataset, run_name=web.RUN, code=code,
                      created_at=datetime.now(UTC).isoformat(timespec='seconds'), capture_window=window,
                      canonical_flows_sha256=pin['canonical'], flows_path=str(flows),
                      source_run_manifest_sha256=pin['manifest'], prefix_sets_sha256=web.prefix_hash(sets),
                      class_rule_sha256=digest, service_rule_sha256=web.SERVICE_HASH,
                      validation=dict(unfiltered_phase2_match=True, flow_balance=True,
                                      matched=['class_frequencies.csv', 'class_size_stats.csv',
                                               'composition_adjusted_ks.csv']))
        if anatomy_window:
            common['anatomy_summary'] = anatomy_summary
        filtered = {m: write_method(work, b, after, common, sources[m]) for m, b in bundles.items()}
        files = {name: write_csv(work / name, columns, rows) for name, columns, rows in
                 comparisons(bundles, filtered, before, after, removed, edges)}
        for m, result in filtered.items():
            files[f'{m}/sizes/summary.json'] = dict(sha256=result.summary_sha256)
        definitions = dict(flows=DEFINITION, membership='Native src_ip OR dst_ip. Count once per matching CIDR.',
                           edge_seconds=EDGE_SECONDS, edges='Inclusive thresholds. RST-only: rst_count == packet_count.',
                           kept_tcp_single_no_syn_rst='TCP with one packet and neither SYN nor RST, ACK not required.',
                           negative_remainder='TCP packet_count - syn_count - rst_count < 0',
                           exclusion_rate='Excluded / before, by flows and packets. Undefined values are blank.',
                           decrease='D before minus D after, descriptive and nonadditive.')
        save_summary(work, dict(**common, schema_version=VERSION, native_prefixes=sets,
                                phase2=sources, definitions=definitions, files=files))

    return classes._publish(base / OUTPUT, '.web12-exclusion-', build)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dataset', choices=web.PINS)
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--pcap', nargs='?', const='auto', metavar='PATH',
                        help='first and last timestamps from the baseline PCAP (path defaults to run input)')
    source.add_argument('--capture-window', type=Path, help='canonical capture window JSON')
    source.add_argument('--anatomy-window', action='store_true',
                        help='reuse capture_window from the saved web-flow-anatomy-v1 summary')
    parser.add_argument('--chunksize', type=int, default=250_000)
    args = parser.parse_args(argv)
    print(run(Path.cwd(), args.dataset, window_path=args.capture_window, pcap=args.pcap,
              anatomy_window=args.anatomy_window, chunksize=args.chunksize))


if __name__ == '__main__':
    main()
