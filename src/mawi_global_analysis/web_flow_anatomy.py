"""Read-only Web12 supplement. No selection, KS or adjustment stage is run."""
from __future__ import annotations

import argparse
import csv
from datetime import datetime
from hashlib import sha256
from ipaddress import IPv4Network
import json
from pathlib import Path
from shutil import disk_usage
from tempfile import TemporaryDirectory

import numpy as np
import pandas as pd
import yaml

from mawi_global_analysis import flow, service_port
from mawi_global_analysis.flow_size_ks.analysis import (
    OVERALL, _file_state, _input_paths, _ipv4_to_int, _native_prefixes,
)
from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.port_composition.analysis import (
    EXTRA_COLUMNS, V3_SCHEMA, classify_flow_service_ports,
)
from mawi_global_analysis.traffic_class.analysis import _publish, load_rule
from mawi_global_analysis.traffic_class_size.analysis import code_identity
from mawi_global_analysis.traffic_class_size.report import _load

VERSION = 'web-flow-anatomy-v1'
RUN = 'agurim-ipv4-tcp-udp-v4'
WEB12 = 'top24-service-port-v3-web12'
METHODS = ('volume', 'flow_count', 'top24_flow', 'top24_packet')
CLASS_HASH = '31ebaae15e589d6037ccfb3a4b3586aaf3c645ce3ee3fc89139f348fb64b22cd'
SERVICE_HASH = '64422c90dff8eb90e4e40c466e4b9996cb065f9291b9cea10c77b462ce0b73f8'
# Frozen from phase2-data in the two original four-method Web12 dashboards.
PINS = {
    '202604081400': dict(
        canonical='cdb8fcba4b58de31f086f054c65f3a0eafc05203e2210c10ad7b7bbf38a9ee15',
        manifest='13421f68e082359ac3e079312b7400f1620cfd1456724ca46cbc67acc68cf73e',
        prefixes='3fe3014463ee83e4947b891c3fbc82700f24082e60600ac1c37499f6826c2976'),
    'caida-20240718-1900-15m': dict(
        canonical='5843658e32df4ad922f15ae41d0c2aec7b22777d6ad3c1aff473870a47643938',
        manifest='cd7054e4f70056dfb92f2e06de0c72043d8b1b6bbd713d7e1b0334a0f84a8dd7',
        prefixes='cc5e7dd025160436e43f14076ba49042c5ad2df7b14f906f1f42d60fa1616154'),
}
CONFIGS = Path(__file__).resolve().parents[2] / 'configs'
RECORD = np.dtype([('packets', 'i8'), ('bytes', 'i8'), ('duration', 'f8'),
                   ('src_bytes', 'i8'), ('spanning', '?')])
QUANTILES = dict(q1=.25, median=.5, q3=.75, p90=.90, p99=.99)


def prefix_hash(sets):
    payload = {method: sorted(prefixes) for method, prefixes in sets.items()}
    return sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


def capture_window(path, capture):
    if not path.is_file():
        raise FileNotFoundError(f'canonical capture window record missing: {path}')
    raw = path.read_bytes()
    record = json.loads(raw)
    if not capture or record.get('output_sha256') != capture:
        raise ValueError('capture window output_sha256 differs from baseline input')
    bounds = []
    for key in ('window_start', 'window_end'):
        stamp = record.get(key)
        if not stamp or (dt := datetime.fromisoformat(stamp)).utcoffset() is None:
            raise ValueError(f'missing or unzoned capture window bound: {key}')
        bounds.append(dt.timestamp())
    if bounds[1] - bounds[0] != 900:
        raise ValueError('expected a 15-minute capture window')
    return dict(path=str(path), sha256=sha256(raw).hexdigest(), capture_sha256=capture,
                source='capture_window_json', end_inclusive=False, start=bounds[0], end=bounds[1])


def pcap_window(path, capture):
    """Use file order, before any flow filters. The last record is inside the window."""
    before = _file_state({'pcap': path})
    print(f'Checking baseline capture SHA-256: {path}', flush=True)
    if sha256_file(path) != capture:
        raise ValueError('PCAP SHA-256 differs from baseline input')
    print('Reading first and last capture records', flush=True)
    first = last = None
    count = 0
    for count, (stamp, _, _, _) in enumerate(flow.iter_capture_packet_records(path), 1):
        if count == 1:
            first = stamp
        last = stamp
        if count % 100_000_000 == 0:
            print(f'PCAP records read: {count:,}', flush=True)
    if before != _file_state({'pcap': path}):
        raise ValueError('PCAP changed during window scan')
    if not count:
        raise ValueError('empty PCAP')
    if not first < last:
        raise ValueError('invalid first/last PCAP timestamp bounds')
    return dict(source='pcap_first_last', path=str(path), capture_sha256=capture,
                records=count, start=first, end=last, end_inclusive=True)


def references(base, dataset, pin, capture, rule):
    sets, expected, sources = {}, {}, {}
    for method in METHODS:
        bundle = _load(base / WEB12 / method / 'sizes')
        s = bundle.summary
        if (s['dataset_id'] != dataset or s['run_name'] != RUN or bundle.method != method
                or bundle.port_composition_schema != V3_SCHEMA
                or s['canonical_flows_sha256'] != pin['canonical']
                or s['provenance']['source_run_manifest_sha256'] != pin['manifest']
                or s['provenance']['source_input_sha256'] != capture
                or s['class_rule']['sha256'] != CLASS_HASH
                or s['service_port_rule']['sha256'] != SERVICE_HASH
                or bundle.order != list(rule.order)):
            raise ValueError(f'{method}: Web12 canonical input or rule mismatch')
        sets[method] = _native_prefixes(bundle.prefixes)
        sources[method] = dict(path=str(bundle.path), summary_sha256=bundle.summary_sha256,
                               stats_sha256=s['files']['class_size_stats.csv']['sha256'])
        for key, row in bundle.classes.items():
            counts = tuple(int(row[field]) for field in ('flows', 'packets', 'bytes'))
            if expected.setdefault(key, counts) != counts:
                raise ValueError(f'{method} {key}: Web12 flows/packets/bytes disagree across methods')
    if prefix_hash(sets) != pin['prefixes']:
        raise ValueError('Web12 native prefix sets differ from Phase 2')
    return sets, expected, sources


def stream(flows, chunksize, lookup, files, window, edge):
    """One binary record per IPv4 flow in Overall and each distinct matching CIDR."""
    networks = {p: IPv4Network(p) for p, code in files if p != OVERALL and code == 0}
    columns = ['ip_version', 'protocol', 'src_ip', 'dst_ip', *EXTRA_COLUMNS,
               'packet_count', 'byte_count', 'bytes_from_src', 'start_time', 'end_time']
    with pd.read_csv(flows, usecols=columns, chunksize=chunksize, dtype=str,
                     keep_default_na=False) as reader:
        for chunk in reader:
            if not chunk.ip_version.isin(['4', '6']).all() or not chunk.protocol.isin(['6', '17']).all():
                raise ValueError('unexpected canonical IP version or protocol')
            frame = chunk.loc[chunk.ip_version == '4'].reset_index(drop=True)
            if frame.empty:
                continue
            ports = classify_flow_service_ports(frame, service_port.V3_RULE, lookup)
            labels = lookup.class_ids(ports.protocol, ports.service, ports.class_only)
            start = frame.start_time.to_numpy(float)
            end = frame.end_time.to_numpy(float)
            within_end = end <= window['end'] if window['end_inclusive'] else end < window['end']
            valid = (np.isfinite(start) & np.isfinite(end) & (start >= window['start'])
                     & within_end & (end >= start))
            if not valid.all():
                i = np.flatnonzero(~valid)[0]
                raise ValueError(f'invalid timestamps for capture window: start={start[i]}, end={end[i]}')
            data = np.empty(len(frame), dtype=RECORD)
            data['packets'] = frame.packet_count
            data['bytes'] = frame.byte_count
            data['src_bytes'] = frame.bytes_from_src
            data['duration'] = end - start
            data['spanning'] = (start <= window['start'] + edge) & (end >= window['end'] - edge)
            if ((data['packets'] < 1) | (data['bytes'] < 1) | (data['src_bytes'] < 0)
                    | (data['src_bytes'] > data['bytes'])).any():
                raise ValueError('invalid canonical counts')
            src = _ipv4_to_int(frame.src_ip, 'src_ip')
            dst = _ipv4_to_int(frame.dst_ip, 'dst_ip')

            def append(prefix, indices):
                codes = labels[indices]
                for code in np.unique(codes):
                    with files[prefix, code].open('ab') as target:
                        data[indices[codes == code]].tofile(target)

            append(OVERALL, np.arange(len(frame)))
            for prefix, net in networks.items():
                low, high = int(net.network_address), int(net.broadcast_address)
                members = np.flatnonzero(((low <= src) & (src <= high)) | ((low <= dst) & (dst <= high)))
                if len(members):
                    append(prefix, members)


def statistics(data, long_seconds):
    p, b, d = data['packets'], data['bytes'], data['duration']
    positive = d > 0
    result = dict(n_flows=len(p), n_packets=int(p.sum()), n_bytes=int(b.sum()),
                  n_duration_positive=int(positive.sum()), n_duration_zero=int((d == 0).sum()))

    def quantiles(name, values):
        qs = np.quantile(values, list(QUANTILES.values()), method='linear') if len(values) else [None] * len(QUANTILES)
        result.update({f'{name}_{key}': value for key, value in zip(QUANTILES, qs)})

    quantiles('packet_count', p)
    quantiles('byte_count', b)
    quantiles('duration', d)
    quantiles('bytes_per_packet', b / p)
    quantiles('packets_per_second', p[positive] / d[positive])
    quantiles('src_byte_share', data['src_bytes'] / b)
    for name, mask in [('spanning', data['spanning']), ('long', d >= long_seconds)]:
        for key, numerator in [('flow', mask.sum()), ('packet', p[mask].sum()), ('byte', b[mask].sum())]:
            total = result[f'n_{key}s']
            result[f'{name}_{key}_share'] = int(numerator) / total if total else None
    return result


def joint(data, config):
    packets, seconds = config['packet_bins'], config['duration_bins']
    pi = np.searchsorted(packets, data['packets'], side='right') - 1
    di = np.searchsorted(seconds, data['duration'], side='right')
    di[data['duration'] == 0] = 0
    counts = np.zeros((len(packets), len(seconds)+1), dtype=np.int64)
    np.add.at(counts, (pi, di), 1)
    for i, lower in enumerate(packets):
        for j, bound in enumerate(['zero', *seconds]):
            yield dict(packet_bin=lower, duration_bin=bound, n_flows=int(counts[i, j]))


def summarize(files, order, sets, expected, config):
    rows, histogram, checked = [], [], []
    for (prefix, code), path in files.items():
        name = order[code]
        methods = [''] if prefix == OVERALL else [m for m in sets if prefix in sets[m]]
        data = np.memmap(path, dtype=RECORD, mode='r') if path.exists() else np.empty(0, dtype=RECORD)
        for subset in ('all', 'ge2'):
            sample = data if subset == 'all' else data[data['packets'] >= 2]
            stats = statistics(sample, config['long_seconds'])
            if subset == 'all':
                actual = tuple(stats[k] for k in ('n_flows', 'n_packets', 'n_bytes'))
                if actual != expected[prefix, name]:
                    raise ValueError(f'{prefix} {name}: flows/packets/bytes {actual} != Web12 {expected[prefix, name]}')
                checked.append(dict(prefix=prefix, traffic_class=name, flows=actual[0]))
            for method in methods:
                ids = {'scope': 'prefix' if method else 'overall', 'method': method,
                       'prefix': prefix if method else '', 'class': name, 'subset': subset}
                rows.append({**ids, **stats})
                if name == 'web':
                    histogram.extend({**ids, **cell} for cell in joint(sample, config))
    return rows, histogram, checked


def run(root, dataset, *, window_path=None, pcap=None, chunksize=250_000):
    pin = PINS[dataset]
    base = root / 'results' / dataset

    def build(work):
        paths = _input_paths(root, dataset, RUN)
        manifest = paths['run_manifest'].read_bytes()
        if sha256(manifest).hexdigest() != pin['manifest']:
            raise ValueError('Web12 baseline manifest mismatch')
        baseline = json.loads(manifest)['input']
        capture = baseline['sha256']
        flows = paths['flows']
        if pcap is None:
            window = capture_window(window_path or flows.with_name('capture_window.json'), capture)
        else:
            if window_path is not None:
                raise ValueError('choose one capture window source')
            path = root / Path(baseline['path'] if pcap == 'auto' else pcap).expanduser()
            if not path.is_file():
                raise FileNotFoundError(f'baseline PCAP missing: {path}. Specify --pcap PATH')
        rule, _, digest, _ = load_rule(CONFIGS / 'traffic-classes.yaml')
        if digest != CLASS_HASH or sha256_file(CONFIGS / 'port-composition-v3.yaml') != SERVICE_HASH:
            raise ValueError('Web12 rule hash mismatch')
        config_bytes = (CONFIGS / f'{VERSION}.yaml').read_bytes()
        config = yaml.safe_load(config_bytes)
        for key, first in [('packet_bins', 1), ('duration_bins', 0)]:
            edges = config[key]
            if not edges or edges[0] != first or not np.isfinite(edges).all() or not (np.diff(edges) > 0).all():
                raise ValueError(f'invalid {key}')
        if not (0 <= config['edge_seconds'] < 450 and 0 < config['long_seconds'] <= 900):
            raise ValueError('invalid time thresholds')
        sets, expected, sources = references(base, dataset, pin, capture, rule)
        scratch_bytes = RECORD.itemsize * sum(counts[0] for counts in expected.values())
        print(f'Web12 temporary records: {scratch_bytes / 2**30:.2f} GiB', flush=True)
        if disk_usage(work).free < scratch_bytes:
            raise OSError('insufficient disk space for temporary Web12 records')
        before = _file_state({'flows': flows})
        if sha256_file(flows) != pin['canonical']:
            raise ValueError('canonical flows SHA-256 differs from Web12')
        if pcap is not None:
            window = pcap_window(path, capture)
        prefixes = list(dict.fromkeys(p for p, _ in expected))
        with TemporaryDirectory(dir=work.parent) as scratch:
            files = {(p, c): Path(scratch) / f'{i}-{c}' for i, p in enumerate(prefixes)
                     for c in range(len(rule.order))}
            stream(flows, chunksize, rule.port_lookup(), files, window, config['edge_seconds'])
            if before != _file_state({'flows': flows}):
                raise ValueError('canonical flows changed during analysis')
            rows, histogram, checked = summarize(files, rule.order, sets, expected, config)
        outputs = {}
        for filename, table in [('summary.csv', rows), ('joint_packets_duration.csv', histogram)]:
            target = work / filename
            with target.open('w', newline='', encoding='utf-8') as handle:
                writer = csv.DictWriter(handle, fieldnames=list(table[0]), lineterminator='\n')
                writer.writeheader()
                writer.writerows(table)
            outputs[filename] = dict(sha256=sha256_file(target), row_count=len(table))
        code = code_identity()
        if pcap is not None:
            code['module_sha256']['flow.py'] = sha256_file(Path(flow.__file__))
        code['module_sha256'][Path(__file__).name] = sha256_file(Path(__file__))
        summary = dict(schema_version=VERSION, dataset_id=dataset, run_name=RUN, code=code,
                       canonical_flows_sha256=pin['canonical'], flows_path=str(flows),
                       source_run_manifest_sha256=pin['manifest'], capture_window=window,
                       phase2=sources, native_prefixes=sets, prefix_sets_sha256=pin['prefixes'],
                       class_rule_sha256=digest, service_rule_sha256=SERVICE_HASH,
                       scratch_bytes=scratch_bytes, config=config, config_sha256=sha256(config_bytes).hexdigest(),
                       quantiles=QUANTILES, quantile_method='linear', files=outputs,
                       validation=dict(matched=True, fields=['flows', 'packets', 'bytes'],
                                       class_flow_counts=checked))
        (work / 'summary.json').write_text(json.dumps(summary, indent=2, allow_nan=False)+'\n')

    return _publish(base / VERSION, '.web-flow-anatomy-', build)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dataset', choices=PINS)
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--pcap', nargs='?', const='auto', metavar='PATH',
                        help='use first/last packet timestamps from baseline PCAP (default path from run)')
    source.add_argument('--capture-window', type=Path, help='capture window JSON bound to the run input')
    parser.add_argument('--chunksize', type=int, default=250_000)
    args = parser.parse_args()
    print(run(Path.cwd(), args.dataset, window_path=args.capture_window, pcap=args.pcap, chunksize=args.chunksize))
