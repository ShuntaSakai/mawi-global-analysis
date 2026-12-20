"""Synthetic canonical flows and real Phase 2 writers, never production inputs."""
import json
from shutil import copytree

import pandas as pd
import pytest

from mawi_global_analysis import web_flow_anatomy as web, web12_exclusion as exclusion
from mawi_global_analysis.config import FlowConfig
from mawi_global_analysis.flow_size_ks import analysis as ks
from mawi_global_analysis.hashing import flow_fingerprint, sha256_file
from mawi_global_analysis.port_composition import analysis as pc
from mawi_global_analysis.ranked_prefix_selection.run import DEFAULT_RUNS, run_ranked_selections
from mawi_global_analysis.traffic_class import analysis as tc
from mawi_global_analysis.traffic_class_size import analysis as size, report
from test_port_composition import A, B, _save_run, _selection_run
from test_traffic_class_size import rows
from test_web_flow_anatomy import capture_bytes

C = '203.0.113.0/24'
DATASET = 'fixture'


@pytest.fixture(scope='module')
def saved(tmp_path_factory):
    root = tmp_path_factory.mktemp('saved')
    a, b, c, peer = '192.0.2.1', '198.51.100.1', '203.0.113.1', '8.8.8.8'
    # source, destination, port, protocol, packets, SYN, SYN-ACK, RST, start, end
    observations = [
        (a, '192.0.2.2', 443, 6, 2, 0, 0, 2, 10, 890),  # internal, RST-only on both boundaries
        (a, peer, 443, 6, 1, 1, 0, 0, 11, 11),
        (peer, a, 443, 6, 1, 1, 1, 0, 899, 899),
        (a, b, 53, 6, 2, 1, 0, 1, 1, 2),
        (a, peer, 443, 6, 3, 2, 1, 1, 10, 890),
        (b, peer, 443, 6, 4, 2, 1, 0, 1, 899),  # one survivor in B
        (c, peer, 443, 17, 2, 0, 0, 0, 10, 890),
        (peer, c, 53, 6, 1, 0, 0, 0, 10, 10),  # possible ACK
        (peer, c, 443, 6, 1, 1, 0, 1, 899, 899),  # negative remainder, kept
        ('::1', '::2', 443, 6, 1, 1, 0, 0, 0, 0),
    ]
    observations.extend((f'10.0.{i}.1', peer, 53, 17, 1, 0, 0, 0, 1, 1) for i in range(26))
    specs = [(src, 55000+i, dst, port, proto, n, (dst, port) if syn > sa else None)
             for i, (src, dst, port, proto, n, syn, sa, *_) in enumerate(observations)]
    _, manifest, tables = _save_run(root, DATASET, specs, (A, B, C))
    flows, frame = tables['flows']
    for i, obs in enumerate(observations):
        frame.loc[i, ['syn_count', 'syn_ack_count', 'rst_count', 'start_time', 'end_time']] = obs[5:]
    frame.to_csv(flows, index=False)
    fm = flows.with_name('flow_manifest.json')
    pcap = root / 'input.pcap'
    pcap.write_bytes(capture_bytes([(1, 0), (899, 0)]))
    digest = sha256_file(pcap)
    record = json.loads(fm.read_text())
    fingerprint = flow_fingerprint(digest, FlowConfig.model_validate(record['flow_config']))
    record.update(input_sha256=digest, fingerprint=fingerprint, skipped_packet_counts={})
    fm.write_text(json.dumps(record))
    run = json.loads(manifest.read_text())
    run['input'] = dict(sha256=digest, path=pcap.name)
    run['cache']['flows']['fingerprint'] = fingerprint
    manifest.write_text(json.dumps(run))
    flows.with_name('capture_window.json').write_text(json.dumps(dict(
        output_sha256=digest, window_start='1970-01-01T00:00:00Z', window_end='1970-01-01T00:15:00Z')))
    _selection_run(root, 'two-stage', (C, B), dataset=DATASET, flow_specs=specs)
    run_ranked_selections(root, DATASET, DEFAULT_RUNS, flows)
    sets = {}
    for method, selection in [('volume', None), ('flow_count', 'two-stage'),
                              *((f'top24_{m}', name) for m, name in DEFAULT_RUNS.items())]:
        bundle = ks.export_results(ks.analyze_run(root, DATASET, 'baseline', selection_run=selection),
                                   root / f'ks-{method}')
        comp, _ = pc.run_bundle(root, DATASET, None, root / f'pc-{method}', selection_method=method,
                                ks_bundle=bundle, class_rule_path=web.CONFIGS / 'traffic-classes.yaml')
        classes = tc.export(tc.classify(comp, bundle), root / f'tc-{method}')
        folder = manifest.parent.parent / (web.WEB12 + ('-byte' if method == 'top24_byte' else '')) / method
        folder.mkdir(parents=True)
        path = size.run_bundle(root, bundle, comp, classes, folder / 'sizes')
        if method in web.METHODS:
            sets[method] = list(report._load(path).prefixes)
    return root, dict(manifest=sha256_file(manifest), canonical=sha256_file(flows), prefixes=web.prefix_hash(sets))


@pytest.fixture
def case(saved, tmp_path, monkeypatch):
    root, pin = saved
    monkeypatch.setitem(web.PINS, DATASET, pin.copy())
    monkeypatch.setattr(web, 'RUN', 'baseline')
    copytree(root, tmp_path, dirs_exist_ok=True)
    return tmp_path, tmp_path / 'results' / DATASET


def test_exact_flag_predicate(case):
    root, _ = case
    path = ks._input_paths(root, DATASET, 'baseline')['flows']
    frame = pd.read_csv(path, dtype=str).iloc[:9]
    excluded, _ = exclusion.exclusion_masks(frame, frame.packet_count.to_numpy(int),
                                            dict(start=0, end=900, end_inclusive=False))
    assert excluded.tolist() == [True]*5 + [False]*4


def test_pcap_and_historical_checks(case):
    root, base = case
    folder = base/web.WEB12/'flow_count/sizes'
    path = folder/'summary.json'
    data = json.loads(path.read_text())
    data['provenance']['selection_reuse'] = {'original_manifest_missing': True}
    path.write_text(json.dumps(data))
    out = exclusion.run(root, DATASET, pcap='auto')
    summary = json.loads((out/'flow_count/sizes/summary.json').read_text())
    assert summary['capture_window']['source'] == 'pcap_first_last'
    assert 'selection_reuse' not in summary['provenance']
    assert summary['inputs']['unfiltered_phase2']['selection_reuse']['original_manifest_missing']
    # The 11s SYN is now on the boundary and the final packet at 899s is included.
    assert rows(out/'edge_cases.csv')[0]['excluded_start_10s'] == '4'


def test_anatomy_window(case, monkeypatch):
    root, base = case
    path = web.run(root, DATASET, pcap='auto') / 'summary.json'
    saved = json.loads(path.read_text())
    window = saved['capture_window']
    (root / 'input.pcap').rename(root / 'offline.pcap')
    monkeypatch.chdir(root)
    args = [DATASET, '--anatomy-window']
    for option in (['--pcap'], ['--capture-window', 'window.json']):
        with pytest.raises(SystemExit) as error:
            exclusion.main([*args, *option])
        assert error.value.code == 2

    def replace_window(**changes):
        path.write_text(json.dumps({**saved, 'capture_window': {**window, **changes}}))

    replace_window(capture_sha256='0' * 64)
    with pytest.raises(ValueError, match='capture_sha256'):
        exclusion.main(args)
    # A flow ends at 899s, exactly the recorded end of the observation.
    replace_window(end_inclusive=False)
    with pytest.raises(ValueError, match='timestamps'):
        exclusion.main(args)
    assert not (base / exclusion.OUTPUT).exists()
    replace_window(end_inclusive=True)
    exclusion.main(args)
    result = json.loads((base / exclusion.OUTPUT / 'summary.json').read_text())
    assert result['capture_window'] == window
    assert result['anatomy_summary']['sha256'] == sha256_file(path)


@pytest.mark.parametrize('failure', ['git', 'frequencies'])
def test_check_before_pcap(case, monkeypatch, failure):
    root, base = case
    if failure == 'git':
        monkeypatch.setattr(size, '_git_identity', lambda _: dict(commit=None, working_tree_dirty=None))
    else:
        path = base/web.WEB12/'volume/sizes/class_frequencies.csv'
        path.write_text('broken')
    monkeypatch.setattr(web, 'pcap_window', lambda *_: pytest.fail('PCAP opened before preflight'))
    with pytest.raises(ValueError, match='Git|sha256'):
        exclusion.run(root, DATASET, pcap='auto')
    assert not (base/exclusion.OUTPUT).exists()


@pytest.mark.parametrize('byte', [False, True])
def test_fixed_selection_and_recount(case, byte):
    root, base = case
    methods = list(web.METHODS)
    if byte:
        methods.append('top24_byte')
        (base/web.WEB12/'volume').rename(base/(web.WEB12+'-byte')/'volume')
    else:
        (base/(web.WEB12+'-byte')).rename(base/'unused')
    out = exclusion.run(root, DATASET, chunksize=2 if byte else 100)
    summary = json.loads((out/'summary.json').read_text())
    assert list(summary['native_prefixes']) == methods
    assert summary['prefix_sets_sha256'] == web.prefix_hash(summary['native_prefixes'])
    assert summary['validation']['unfiltered_phase2_match'] and summary['validation']['flow_balance']
    assert len(summary['code']['git']['commit']) == 40
    assert isinstance(summary['code']['git']['working_tree_dirty'], bool)
    counts = {(r['selection_method'], r['prefix']): r for r in rows(out/'exclusion_summary.csv')}
    overall = counts['', ks.OVERALL]
    assert (overall['flows_before'], overall['flows_after'], overall['flows_excluded']) == ('35', '30', '5')
    assert (overall['packets_before'], overall['packets_after']) == ('43', '34')
    assert float(overall['single_packet_share_before']) == 30/35
    assert float(overall['single_packet_share_after']) == 28/30
    empty = counts['volume', A]
    assert (empty['flows_before'], empty['flows_after'], empty['single_packet_share_after']) == ('5', '0', '')
    assert empty['empty_after'] == 'True' and float(empty['flow_exclusion_rate']) == 1
    by_class = {(r['selection_method'], r['prefix'], r['traffic_class']): r
                for r in rows(out/'exclusion_by_class.csv')}
    assert len(by_class) == 12 * len(counts)
    assert by_class['', ks.OVERALL, 'web']['flows_excluded'] == '4'
    assert by_class['volume', C, 'web']['flows_after'] == '2'
    assert by_class['volume', B, 'dns']['flows_excluded'] == '1'
    for r in [*counts.values(), *by_class.values()]:
        assert int(r['flows_before']) == int(r['flows_after']) + int(r['flows_excluded'])
    distances = {(r['selection_method'], r['prefix']): r for r in rows(out/'before_after_ks.csv')}
    assert len(distances) == len(counts)-1
    for metric in ('d_original', 'x_original', 'd_adjusted', 'x_adjusted'):
        assert distances['volume', A][metric+'_before'] and not distances['volume', A][metric+'_after']
    one = distances['flow_count', B]
    assert one['flows_after'] == '1' and float(one['d_original_after']) == 29/30
    assert float(one['d_adjusted_after']) == 2/3 and one['x_adjusted_after'] == '2'
    edges = {r['traffic_class']: r for r in rows(out/'edge_cases.csv')}
    assert len(edges) == 13
    assert list(edges['all'].values())[1:] == ['3', '3', '1', '1', '1']
    assert list(edges['dns'].values())[1:] == ['1', '0', '0', '1', '0']
    assert list(edges['web'].values())[1:] == ['2', '3', '1', '0', '1']
    paths = [out/m/'sizes' for m in methods]
    assert (report.render_report(paths, root/'report')/'index.html').is_file()
    with pytest.raises(FileExistsError):
        exclusion.run(root, DATASET)


@pytest.mark.parametrize('failure', ['canonical', 'prefixes', 'class_frequencies.csv', 'class_size_stats.csv',
                                    'composition_adjusted_ks.csv', 'window', 'service'])
def test_refuse_inconsistent_inputs(case, failure):
    root, base = case
    folder = base/(web.WEB12+'-byte')/'top24_byte/sizes'
    summary = folder/'summary.json'
    data = json.loads(summary.read_text())
    if failure == 'canonical':
        with ks._input_paths(root, DATASET, 'baseline')['flows'].open('a') as stream:
            stream.write('\n')
    elif failure == 'prefixes':
        web.PINS[DATASET]['prefixes'] = '0'*64
    elif failure == 'window':
        path = ks._input_paths(root, DATASET, 'baseline')['flows'].with_name('capture_window.json')
        path.write_text(path.read_text().replace('00:00:00Z', '00:00:05Z').replace('00:15:00Z', '00:15:05Z'))
    elif failure == 'service':
        data['service_port_rule']['sha256'] = '0'*64
    else:
        path = folder/failure
        values = rows(path)
        column = {'class_frequencies.csv': 'frequency', 'class_size_stats.csv': 'flows',
                  'composition_adjusted_ks.csv': 'exact_adjusted'}[failure]
        values[0][column] = '999'
        pc._write_csv(path, list(values[0]), [list(row.values()) for row in values])
        data['files'][failure]['sha256'] = sha256_file(path)
    summary.write_text(json.dumps(data))
    with pytest.raises(ValueError):
        exclusion.run(root, DATASET)
    assert not (base/exclusion.OUTPUT).exists()
