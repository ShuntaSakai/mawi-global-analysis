"""Synthetic canonical rows and saved Web12 Phase 2 identities."""
import csv
import gzip
import struct
import json
from pathlib import Path

import pytest

from mawi_global_analysis import web_flow_anatomy as anatomy
from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.traffic_class_size import analysis as phase

ROOT = Path(__file__).resolve().parents[1]
PREFIX = '192.0.2.0/25'


def read(path):
    with path.open() as stream:
        return list(csv.DictReader(stream))


def capture_bytes(stamps):
    header = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    return header + b''.join(struct.pack('<IIII', sec, usec, 14, 60) + bytes(14)
                             for sec, usec in stamps)


@pytest.fixture
def case(tmp_path, monkeypatch):
    base = tmp_path / 'results' / 'fixture'
    run = base / anatomy.RUN
    run.mkdir(parents=True)
    flows = tmp_path / 'flows.csv'
    flows.write_text(
        'ip_version,protocol,src_ip,dst_ip,src_port,dst_port,initial_syn_receiver_ip,'
        'initial_syn_receiver_port,start_time,end_time,packet_count,byte_count,bytes_from_src\n'
        '4,6,192.0.2.1,192.0.2.2,443,443,,,10,890,8,800,600\n'
        '4,17,8.8.8.8,192.0.2.3,50000,443,,,11,851,2,400,100\n'
        '4,6,192.0.2.4,8.8.8.8,80,60000,,,20,20,1,60,60\n'
        '4,6,192.0.2.129,8.8.8.8,80,60000,,,30,30,4,200,100\n'
        '4,17,192.0.2.1,8.8.8.8,53,50000,,,1,1,1,90,90\n'
        '6,6,::1,::2,80,80,,,0,899,9,900,900\n')
    pcap = tmp_path / 'input.pcap.gz'
    pcap.write_bytes(gzip.compress(capture_bytes([(1, 0), (250, 0), (890, 0)])))
    digest = sha256_file(pcap)
    manifest = run / 'run_manifest.json'
    manifest.write_text(json.dumps({'input': {'sha256': digest, 'path': pcap.name},
                                    'artifacts': {'flows': {'path': 'flows.csv'}}}))
    window = tmp_path / 'capture_window.json'
    window.write_text(json.dumps(dict(output_sha256=digest, window_start='1970-01-01T00:00:00Z',
                                      window_end='1970-01-01T00:15:00Z')))
    sets = {m: [PREFIX] for m in anatomy.METHODS}
    pin = dict(canonical=sha256_file(flows), manifest=sha256_file(manifest),
               prefixes=anatomy.prefix_hash(sets))
    monkeypatch.setitem(anatomy.PINS, 'fixture', pin)
    rule, record = phase.classes.load_class_record()
    service = (ROOT / 'configs/port-composition-v3.yaml').read_text()
    for method in sets:
        folder = base / anatomy.WEB12 / method / 'sizes'
        folder.mkdir(parents=True)
        info = dict(schema_version=phase.SCHEMA, dataset_id='fixture', run_name=anatomy.RUN,
                    selection_run=None, selection_method=method, selected_prefixes=[PREFIX],
                    port_composition_schema=phase.V3_SCHEMA, class_rule=record,
                    service_port_rule=dict(text=service, sha256=anatomy.SERVICE_HASH),
                    canonical_flows_sha256=pin['canonical'], files={},
                    provenance=dict(source_run_manifest_sha256=pin['manifest'], source_input_sha256=digest))
        ids = ['fixture', anatomy.RUN, '', method]
        rows = []
        for prefix, totals in [(phase.OVERALL, (4, 15, 1460)), (PREFIX, (3, 11, 1260))]:
            for name in rule.order:
                counts = {'web': totals, 'dns': (1, 1, 90)}
                rows.append([*ids, prefix, name, *counts.get(name, (0, 0, 0))])
        for filename, columns, values in [('class_size_stats.csv', phase.CLASS_STATS, rows),
                                          ('composition_adjusted_ks.csv', phase.PREFIX_STATS, [[*ids, PREFIX]])]:
            path = folder / filename
            phase._write_csv(path, columns, [row + ['']*(len(columns)-len(row)) for row in values])
            info['files'][filename] = dict(sha256=sha256_file(path), row_count=len(values))
        (folder / 'summary.json').write_text(json.dumps(info))
    return tmp_path, base / anatomy.VERSION


def test_anatomy(case):
    root, out = case
    anatomy.run(root, 'fixture', chunksize=2)
    rows = read(out / 'summary.csv')
    assert len(rows) == 5*12*2
    web = {(r['method'], r['subset']): r for r in rows if r['class'] == 'web'}
    assert web['', 'all']['n_flows'] == '4'
    assert web['', 'ge2']['n_duration_zero'] == '1'
    r = web['volume', 'all']
    assert (r['n_flows'], r['n_packets'], r['n_bytes']) == ('3', '11', '1260')
    assert float(r['spanning_flow_share']) == 1/3
    assert float(r['spanning_packet_share']) == 8/11
    assert float(r['long_byte_share']) == 1200/1260
    assert float(r['packet_count_q1']) == 1.5
    assert float(r['packet_count_p99']) == pytest.approx(7.88)
    assert float(r['packets_per_second_median']) == pytest.approx((8/880 + 2/840)/2)
    assert r['n_duration_positive'] == '2'
    g = web['top24_packet', 'ge2']
    assert g['n_flows'] == '2'
    assert float(g['bytes_per_packet_median']) == 150
    assert float(g['src_byte_share_median']) == 0.5
    bins = read(out / 'joint_packets_duration.csv')
    cells = {(b['packet_bin'], b['duration_bin']): int(b['n_flows']) for b in bins
             if b['method'] == 'volume' and b['subset'] == 'all' and int(b['n_flows'])}
    assert cells == {('1', 'zero'): 1, ('2', '840'): 1, ('8', '880'): 1}
    dns = next(r for r in rows if r['class'] == 'dns' and r['subset'] == 'all')
    assert dns['n_flows'] == '1' and dns['packets_per_second_median'] == ''
    assert all(r['duration_q3'] == '' for r in rows if r['n_flows'] == '0')
    assert json.loads((out / 'summary.json').read_text())['validation']['matched']
    with pytest.raises(FileExistsError):
        anatomy.run(root, 'fixture')


@pytest.mark.parametrize('failure', ['window', 'capture', 'canonical', 'counts', 'prefixes', 'csv', 'bounds'])
def test_stops(case, failure):
    root, out = case
    window = root / 'capture_window.json'
    if failure == 'window':
        window.unlink()
    elif failure == 'capture':
        window.write_text(window.read_text().replace(sha256_file(root / 'input.pcap.gz'), 'b'*64))
    elif failure == 'csv':
        with (root / 'flows.csv').open('a') as stream:
            stream.write('\n')
    elif failure == 'bounds':
        window.write_text(window.read_text().replace('00:15:00', '00:14:59'))
    elif failure == 'counts':
        path = out.parent / anatomy.WEB12 / 'volume/sizes/class_size_stats.csv'
        path.write_text(path.read_text().replace('web,3,', 'web,2,'))
        summary = path.parent / 'summary.json'
        data = json.loads(summary.read_text())
        data['files'][path.name]['sha256'] = sha256_file(path)
        summary.write_text(json.dumps(data))
    else:
        anatomy.PINS['fixture'][failure] = '0'*64
    with pytest.raises((ValueError, FileNotFoundError), match='window|canonical|flows|prefix'):
        anatomy.run(root, 'fixture')
    assert not out.exists()


def test_pcap_window(case):
    root, out = case
    (root / 'capture_window.json').unlink()
    anatomy.run(root, 'fixture', pcap='auto', chunksize=2)
    window = json.loads((out / 'summary.json').read_text())['capture_window']
    assert (window['start'], window['end'], window['records']) == (1, 890, 3)
    assert window['capture_sha256'] == sha256_file(root / 'input.pcap.gz')
    assert window['source'] == 'pcap_first_last'
    assert window['end_inclusive'] is True


def test_record_order_and_fractional_seconds(tmp_path):
    path = tmp_path / 'raw.pcap'
    path.write_bytes(capture_bytes([(2, 500000), (1, 0), (902, 0), (901, 250000)]))
    window = anatomy.pcap_window(path, sha256_file(path))
    assert (window['start'], window['end']) == (2.5, 901.25)


@pytest.mark.parametrize('failure', ['hash', 'empty', 'reversed', 'truncated'])
def test_bad_pcap(tmp_path, failure):
    path = tmp_path / 'input.pcap'
    raw = capture_bytes([] if failure == 'empty' else [(10, 0), (9, 0)])
    path.write_bytes(raw[:-1] if failure == 'truncated' else raw)
    digest = '0'*64 if failure == 'hash' else sha256_file(path)
    with pytest.raises((ValueError, anatomy.flow.PcapParseError), match={
        'hash': 'SHA-256', 'empty': 'empty', 'reversed': 'bounds', 'truncated': 'truncated',
    }[failure]):
        anatomy.pcap_window(path, digest)
