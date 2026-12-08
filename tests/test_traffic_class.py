"""Synthetic saved artifacts only: these tests do not validate real MAWI or CAIDA data."""
from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import pytest

from mawi_global_analysis.flow_size_ks import analysis as ks_analysis
from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.port_composition import analysis as pc_analysis
from mawi_global_analysis.traffic_class import analysis
from mawi_global_analysis.traffic_class.cli import main

from test_port_composition import A, B, SEL, _selection_run, saved  # noqa: F401  (fixture)

ROOT = Path(__file__).resolve().parents[1]


def _bundles(saved, tmp_path, name='main', selection_run=None, method='volume'):  # noqa: F811
    ks = ks_analysis.export_results(
        ks_analysis.analyze_run(saved[0], 'fixture', 'baseline', chunksize=2, selection_run=selection_run),
        tmp_path / f'ks-{name}')
    composition, _ = pc_analysis.run_bundle(saved[0], 'fixture', None, tmp_path / f'pc-{name}', chunksize=2,
                                            selection_method=method, ks_bundle=ks)
    return composition, ks


def _rule(tmp_path, **syn):
    text = (ROOT / 'configs/traffic-classes.yaml').read_text()
    data = __import__('yaml').safe_load(text)
    data['many_ports_syn'].update(syn)
    path = tmp_path / 'classes.yaml'
    path.write_text(__import__('yaml').safe_dump(data))
    return path


def _prefix_rows(out):
    return pd.read_csv(out / 'prefix_classes.csv', dtype=str, keep_default_na=False).set_index('prefix')


def test_default_table_and_validation(tmp_path):
    rule, _, _, _ = analysis.load_rule()
    assert rule.order == ('web', 'quic', 'dns', 'mail', 'remote', 'vpn', 'ntp',
                          'other_wellknown', 'other_registered', 'undetermined')
    assert [rule.classify(*key) for key in (('tcp', 443), ('udp', 443), ('udp', 53), ('tcp', 143),
                                            ('tcp', 3389), ('udp', 51820), ('udp', 123), ('udp', 1000),
                                            ('tcp', 1024), ('tcp', None))] == \
        ['web', 'quic', 'dns', 'mail', 'remote', 'vpn', 'ntp', 'other_wellknown', 'other_registered',
         'undetermined']
    base = (ROOT / 'configs/traffic-classes.yaml').read_text()
    path = tmp_path / 'bad.yaml'
    for bad in (base.replace('udp: [443]', 'udp: [53]'),                  # duplicate udp/53
                base.replace('name: quic', 'name: mixed'),                # reserved name
                base.replace('name: quic', 'name: web'),                  # duplicate name
                base.replace('dominant_min_share: 0.5', 'dominant_min_share: 2'),
                base.replace('min_distinct_keys: 100', 'min_distinct_keys: 1.5'),
                base.replace('tcp: [22, 23, 3389, 5900]', 'icmp: [8]'),
                base.replace('wellknown_max: 1023\n', '')):
        path.write_text(bad)
        with pytest.raises(ValueError):
            analysis.load_rule(path)


def test_class_composition_dominant_and_marker(saved, tmp_path):  # noqa: F811
    composition, ks = _bundles(saved, tmp_path)
    rule = _rule(tmp_path, min_distinct_keys=3, max_top_key_share=0.6,
                 min_prefix_syn_sender_share=0.4, min_single_packet_share=0.1)
    out = analysis.export(analysis.classify(composition, ks, rule), tmp_path / 'tc')
    classes = pd.read_csv(out / 'class_composition.csv', keep_default_na=False)
    assert tuple(classes.columns) == analysis.CLASS_COLUMNS
    for prefix, rows in classes.groupby('prefix'):
        assert list(rows.traffic_class) == list(analysis.load_rule()[0].order)
        assert rows.flow_share.sum() == pytest.approx(1.0) and rows.byte_share.sum() == pytest.approx(1.0)
    flows = classes.set_index(['prefix', 'traffic_class']).flows
    assert (flows[A, 'web'], flows[A, 'dns'], flows[A, 'ntp'], flows[A, 'other_registered']) == (3, 1, 1, 1)
    assert (flows[B, 'vpn'], flows[B, 'other_registered'], flows[B, 'undetermined']) == (1, 2, 3)
    assert flows['overall_ipv4', 'other_wellknown'] == 1 and flows['overall_ipv4'].sum() == 12
    assert classes.set_index(['prefix', 'traffic_class']).server_flows[A, 'web'] == 2

    rows = _prefix_rows(out)
    assert list(rows.index) == ['overall_ipv4', A, B]
    assert (rows.loc[A, 'dominant_class'], rows.loc[A, 'top_class']) == ('web', 'web')
    assert rows.loc[B, 'dominant_class'] == 'undetermined'
    assert rows.loc['overall_ipv4', 'dominant_class'] == 'mixed'        # web 3/12 ties undetermined; < 0.5
    assert rows.loc['overall_ipv4', 'top_class'] == 'web'               # tie broken by class order
    assert float(rows.loc[A, 'prefix_syn_sender_share']) == pytest.approx(1 / 3)
    assert float(rows.loc[B, 'prefix_syn_sender_share']) == pytest.approx(1 / 2)
    assert float(rows.loc[A, 'single_packet_share']) == pytest.approx(1 / 6)
    assert float(rows.loc[B, 'single_packet_share']) == pytest.approx(3 / 6)
    assert (rows.loc[A, 'many_ports_syn'], rows.loc[B, 'many_ports_syn'],
            rows.loc['overall_ipv4', 'many_ports_syn']) == ('False', 'True', '')
    stats = pd.read_csv(ks / 'prefix_stats.csv', dtype=str).set_index('prefix')
    assert rows.loc[A, 'ks_distance'] == stats.loc[A, 'ks_distance']
    summary = json.loads((out / 'summary.json').read_text())
    assert summary['schema_version'] == analysis.SCHEMA
    for name, record in summary['files'].items():
        assert sha256_file(out / name) == record['sha256']
    with pytest.raises(FileExistsError):
        analysis.export(analysis.classify(composition, ks, rule), out)


def test_default_marker_thresholds_do_not_flag_small_prefixes(saved, tmp_path):  # noqa: F811
    composition, ks = _bundles(saved, tmp_path)
    rows = _prefix_rows(analysis.export(analysis.classify(composition, ks), tmp_path / 'tc'))
    assert set(rows.many_ports_syn.drop('overall_ipv4')) == {'False'}


def test_inputs_are_hash_bound(saved, tmp_path):  # noqa: F811
    composition, ks = _bundles(saved, tmp_path)
    other = ks_analysis.export_results(ks_analysis.analyze_run(saved[0], 'fixture', 'baseline'),
                                       tmp_path / 'ks-other')
    summary = json.loads((other / 'summary.json').read_text())
    summary['note'] = 'a different KS bundle'  # valid on its own, but not the matched one
    (other / 'summary.json').write_text(json.dumps(summary))
    with pytest.raises(ValueError, match='not the one'):
        analysis.classify(composition, other)
    with (composition / 'composition.csv').open('a') as stream:
        stream.write('x\n')
    with pytest.raises(ValueError, match='sha256 mismatch'):
        analysis.classify(composition, ks)


@pytest.fixture
def font():
    from mawi_global_analysis.flow_size_ks.figure import resolve_font
    try:
        return resolve_font()
    except RuntimeError:
        pytest.skip('no Japanese font available to matplotlib')


def test_render_figures_and_dashboard_through_cli(saved, tmp_path, font, capsys):  # noqa: F811
    _selection_run(saved[0])
    main_pc, main_ks = _bundles(saved, tmp_path)
    random_pc, random_ks = _bundles(saved, tmp_path, 'random', 'random-fixture', 'random24')
    outputs = []
    for name, pc, ks in (('main', main_pc, main_ks), ('random', random_pc, random_ks)):
        out = tmp_path / f'tc-{name}'
        assert main(['classify', '--composition', str(pc), '--ks-bundle', str(ks), '--output', str(out)]) == 0
        outputs.append(out)
    figures = tmp_path / 'figures'
    args = ['render', '--input', str(outputs[0]), '--input', str(outputs[1]), '--output', str(figures),
            '--font', font, '--dpi', '80']
    assert main(args) == 0
    names = {p.name for p in figures.iterdir()}
    for method in ('volume', 'random24'):
        assert {f'heatmap_{method}.pdf', f'heatmap_{method}.png',
                f'stacked_{method}.pdf', f'stacked_{method}.png'} <= names
    html = (figures / 'dashboard.html').read_text()
    data = json.loads(html.split('const DATA = ', 1)[1].split(';\n', 1)[0])
    assert data['methods'] == ['volume', 'random24']
    assert {(p['method'], p['prefix']) for p in data['points']} == {(0, A), (0, B), (1, SEL)}
    record = json.loads((figures / 'figures.json').read_text())
    for name, entry in record['files'].items():
        assert sha256_file(figures / name) == entry['sha256']
    assert main(args) == 1                                   # never overwritten
    same = ['render', '--input', str(outputs[0]), '--input', str(outputs[0]), '--output',
            str(tmp_path / 'dup'), '--font', font]
    assert main(same) == 1 and 'selection methods must differ' in capsys.readouterr().err
    assert not (tmp_path / 'dup').exists()
