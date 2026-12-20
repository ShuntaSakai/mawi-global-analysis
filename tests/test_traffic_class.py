"""Synthetic saved artifacts only: these tests do not validate real MAWI or CAIDA data."""
from __future__ import annotations

import json
from itertools import combinations
from pathlib import Path

import pandas as pd
import pytest

from mawi_global_analysis.flow_size_ks import analysis as ks_analysis
from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.port_composition import analysis as pc_analysis
from mawi_global_analysis.traffic_class import analysis
from mawi_global_analysis.traffic_class import figure as tc_figure
from mawi_global_analysis.traffic_class.cli import main

from test_port_composition import A, B, SEL, _save_run, _selection_run, saved  # noqa: F401  (fixture)

ROOT = Path(__file__).resolve().parents[1]
LEGACY_RULE = '''\
classes:
  - {name: web, tcp: [80, 443, 8080, 8443]}
  - {name: quic, udp: [443]}
  - {name: dns, tcp: [53, 853], udp: [53]}
  - {name: mail, tcp: [25, 465, 587, 110, 995, 143, 993]}
  - {name: remote, tcp: [22, 23, 3389, 5900]}
  - {name: vpn, tcp: [1194, 1723], udp: [51820, 1194, 500, 4500, 1701]}
  - {name: ntp, udp: [123]}
wellknown_max: 1023
dominant_min_share: 0.5
many_ports_syn:
  min_distinct_keys: 100
  max_top_key_share: 0.05
  min_prefix_syn_sender_share: 0.9
  min_single_packet_share: 0.8
'''
NEW_CLASSES = {
    'realtime': [('tcp', p) for p in (3478, 5349, 5060, 5061)] +
                [('udp', p) for p in (3478, 5349, 5060, 5061)],
    'file_transfer': [('tcp', p) for p in (20, 21, 139, 445, 873)],
    'database': [('tcp', p) for p in (3306, 5432, 6379, 27017)],
}
ADDED_PORTS = {
    ('tcp', 1433): 'database', ('tcp', 1521): 'database', ('tcp', 11211): 'database',
    ('udp', 5353): 'dns', ('udp', 853): 'dns',
    ('tcp', 989): 'file_transfer', ('tcp', 990): 'file_transfer',
}
CLASS_ORDER = ('web', 'dns', 'mail', 'remote', 'vpn', 'ntp', *NEW_CLASSES,
               'other_wellknown', 'other_registered', 'undetermined')


@pytest.fixture
def class_table_45(tmp_path):
    path = tmp_path / 'table45.yaml'
    path.write_text((ROOT / 'configs/traffic-classes-web13.yaml').read_text().replace('udp: [53, 853, 5353]', 'udp: [53]')
                    .replace(', 989, 990', '').replace('1433, 1521, ', '').replace(', 11211', ''))
    return path


def _bundles(saved, tmp_path, name='main', selection_run=None, method='volume', dataset='fixture'):  # noqa: F811
    ks = ks_analysis.export_results(
        ks_analysis.analyze_run(saved[0], dataset, 'baseline', chunksize=2, selection_run=selection_run),
        tmp_path / f'ks-{name}')
    composition, _ = pc_analysis.run_bundle(saved[0], dataset, None, tmp_path / f'pc-{name}', chunksize=2,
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
    assert rule.order == CLASS_ORDER
    assert [rule.classify(*key) for key in (('tcp', 443), ('udp', 443), ('udp', 53), ('tcp', 143),
                                            ('tcp', 3389), ('udp', 51820), ('udp', 123), ('udp', 1000),
                                            ('tcp', 1024), ('tcp', None))] == \
        ['web', 'web', 'dns', 'mail', 'remote', 'vpn', 'ntp', 'other_wellknown', 'other_registered',
         'undetermined']
    base = (ROOT / 'configs/traffic-classes.yaml').read_text()
    path = tmp_path / 'bad.yaml'
    for bad in (base.replace('udp: [443]', 'udp: [53]'),                  # duplicate udp/53
                base.replace('name: dns', 'name: mixed'),                # reserved name
                base.replace('name: dns', 'name: web'),                  # duplicate name
                base.replace('dominant_min_share: 0.5', 'dominant_min_share: 2'),
                base.replace('min_distinct_keys: 100', 'min_distinct_keys: 1.5'),
                base.replace('tcp: [22, 23, 3389, 5900]', 'icmp: [8]'),
                base.replace('wellknown_max: 1023\n', '')):
        path.write_text(bad)
        with pytest.raises(ValueError):
            analysis.load_rule(path)


def test_added_port_assignments_are_the_only_rule_changes(tmp_path):
    legacy_path = tmp_path / 'legacy.yaml'
    legacy_path.write_text(LEGACY_RULE)
    legacy, _, _, _ = analysis.load_rule(legacy_path)
    current, text, _, _ = analysis.load_rule()
    assert (current.wellknown_max, current.dominant_min_share, current.many_ports_syn) == (
        legacy.wellknown_max, legacy.dominant_min_share, legacy.many_ports_syn)

    changed = {}
    for protocol in ('tcp', 'udp'):
        for port in range(65536):
            before, after = legacy.classify(protocol, port), current.classify(protocol, port)
            if before != after:
                changed[protocol, port] = after
        assert current.classify(protocol, None) == legacy.classify(protocol, None) == 'undetermined'
    expected = {key: name for name, keys in NEW_CLASSES.items() for key in keys}
    assert changed == expected | {('udp', 3389): 'remote', ('udp', 443): 'web'} | ADDED_PORTS
    with pytest.raises(ValueError, match='tcp/3478 is listed in both realtime and file_transfer'):
        analysis.parse_rule(text.replace('873, 989, 990]', '873, 989, 990, 3478]'))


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
    for prefix in (A, B):
        assert (rows.loc[prefix, 'packets'], rows.loc[prefix, 'bytes']) == \
            (stats.loc[prefix, 'packet_count_total'], stats.loc[prefix, 'byte_count_total'])
    summary = json.loads((out / 'summary.json').read_text())
    assert summary['schema_version'] == analysis.SCHEMA
    assert summary['ks_consistency'] == {'flows_packets_bytes_match': True}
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


@pytest.mark.parametrize('target, column', [(A, 'packet_count_total'), (B, 'byte_count_total'),
                                            ('overall_ipv4', 'packet_count_total')])
def test_packets_and_bytes_must_match_ks_totals(saved, tmp_path, monkeypatch, target, column):  # noqa: F811
    composition, ks = _bundles(saved, tmp_path)
    load_ks = analysis.load_ks

    def tampered(path, comp):
        bundle = load_ks(path, comp)
        row = bundle['overall'] if target == 'overall_ipv4' else bundle['stats'][target]
        row[column] = str(int(row[column]) + 1)
        return bundle
    monkeypatch.setattr(analysis, 'load_ks', tampered)
    with pytest.raises(ValueError, match=f'{target}: composition flows/packets/bytes'):
        analysis.classify(composition, ks)


def test_ks_totals_check_rejects_missing_values():
    total = {'flows': 1, 'packets': 2, 'bytes': 3}
    analysis._check_ks_totals(A, total, {'flow_count': '1', 'packet_count_total': '2', 'byte_count_total': '3'})
    with pytest.raises(ValueError, match='not in the KS bundle'):
        analysis._check_ks_totals(A, total, None)
    with pytest.raises(ValueError, match='differ from the KS bundle'):
        analysis._check_ks_totals(A, total, {'flow_count': '1', 'packet_count_total': '2', 'byte_count_total': ''})


@pytest.fixture
def font():
    from mawi_global_analysis.flow_size_ks.figure import resolve_font
    try:
        return resolve_font()
    except RuntimeError:
        pytest.skip('no Japanese font available to matplotlib')


def test_paper_figures_fit_all_twelve_classes(font):
    bundle = {'order': list(CLASS_ORDER), 'summary': {'selection_method': 'volume',
              'run_name': 'agurim-ipv4-tcp-udp-v4', 'selection_run': None},
              'prefixes': pd.DataFrame([{'prefix': 'overall_ipv4', 'flows': '120',
                                        **{f'{name}_flow_share': str(1 / len(CLASS_ORDER)) for name in CLASS_ORDER}}])}
    heatmap = tc_figure.heatmap(bundle, font)
    try:
        stacked = tc_figure.stacked(bundle, font)
        for paper in (heatmap, stacked):
            paper.canvas.draw()
            assert paper.get_figwidth() * 25.4 == pytest.approx(150)
        heatmap_ax = heatmap.axes[0]
        labels = heatmap_ax.get_xticklabels()
        assert heatmap_ax.images[0].get_array().shape == (1, 12)
        assert [label.get_text() for label in labels] == list(CLASS_ORDER)
        bounds = [label.get_window_extent() for label in labels]
        assert all(not a.overlaps(b) for a, b in combinations(bounds, 2))
        assert heatmap_ax.xaxis.label.get_window_extent().y1 <= min(b.y0 for b in bounds)

        legend = stacked.legends[0]
        assert [label.get_text() for label in legend.get_texts()] == list(CLASS_ORDER)
        bounds = legend.get_window_extent()
        assert stacked.bbox.x0 <= bounds.x0 and bounds.x1 <= stacked.bbox.x1
        assert stacked.bbox.y0 <= bounds.y0 < bounds.y1 <= stacked.axes[0].xaxis.label.get_window_extent().y0
        colors = tc_figure.class_colors(list(CLASS_ORDER))
        assert list(colors.values())[:6] == ['#257de0', '#00b894', '#f2a600',
                                             '#ee7fac', '#008a17', '#6a4ce2']
        assert len(set(colors.values())) == 12
        assert {n: colors[n] for n in analysis.FALLBACK} == {
            'other_wellknown': '#7a7a7a', 'other_registered': '#b4b4b4', 'undetermined': '#e4e4e4'}
        assert stacked.axes[0].containers[-1].patches[0].get_hatch() == '//////'
        assert legend.get_patches()[-1].get_hatch() == '//////'
    finally:
        tc_figure.plt.close(heatmap)
        if 'stacked' in locals():
            tc_figure.plt.close(stacked)


@pytest.mark.parametrize('dataset', ['202604081400', 'caida-20240718-1900-1m'])
def test_reclassify_saved_bundles_and_render_old_and_new_port_details(tmp_path, font, dataset):
    flow_specs = []
    for keys, endpoint, packets in zip(NEW_CLASSES.values(),
                                       ('192.0.2.10', '198.51.100.10', '203.0.113.10'), (2, 3, 4)):
        flow_specs.extend(('198.18.1.1', 55000, endpoint, port, 6 if proto == 'tcp' else 17, packets, None)
                          for proto, port in keys)
    flow_specs.extend([('198.18.1.1', 55000, '192.0.2.10', 445, 17, 1, None),
                       ('198.18.1.1', 55000, '198.51.100.10', 3306, 17, 1, None),
                       ('198.18.1.1', 55000, '203.0.113.10', 80, 6, 1, None)])
    saved_run = _save_run(tmp_path / 'source', dataset, flow_specs, (A, B, SEL))
    composition, ks = _bundles(saved_run, tmp_path, dataset=dataset)
    # The subsequent classify/render stages can only use the exported bundles.
    saved_run[2]['flows'][0].unlink()
    base_args = ['classify', '--composition', str(composition), '--ks-bundle', str(ks)]
    legacy = tmp_path / 'classes'
    legacy_rule = tmp_path / 'legacy.yaml'
    legacy_rule.write_text(LEGACY_RULE)
    assert main([*base_args, '--rule', str(legacy_rule), '--output', str(legacy)]) == 0
    current = tmp_path / 'classes-v2'
    assert main([*base_args, '--output', str(current)]) == 0
    legacy_rule.unlink()

    stable = ['flows', 'packets', 'bytes', 'ks_distance', 'x_star', 'ks_flow_count', 'many_ports_syn']
    pd.testing.assert_frame_equal(_prefix_rows(legacy)[stable], _prefix_rows(current)[stable])
    assert tuple(_prefix_rows(current).loc['overall_ipv4', stable[:3]]) == ('20', '50', '5190')
    classes = pd.read_csv(current / 'class_composition.csv', keep_default_na=False)
    counts = classes.set_index(['prefix', 'traffic_class'])[stable[:3]]
    for name, expected in {'realtime': (8, 16, 1628), 'file_transfer': (5, 15, 1550),
                           'database': (4, 16, 1658)}.items():
        assert tuple(counts.loc[('overall_ipv4', name), :]) == expected
    pd.testing.assert_frame_equal(counts.groupby(level='prefix').sum().sort_index(),
                                  _prefix_rows(current)[stable[:3]].astype(int).sort_index())
    assert analysis.load_bundle(legacy)['summary']['schema_version'] == analysis.load_bundle(current)['summary'][
        'schema_version'] == 'traffic-class-v1'

    registry = tmp_path / 'iana.csv'
    registry.write_text('Service Name,Port Number,Transport Protocol,Description\n'
                        'stun,3478,tcp,STUN\n'
                        'microsoft-ds,445,tcp,SMB\n'
                        'mysql,3306,tcp,MySQL\n')
    observed = []
    for bundle in (legacy, current):
        output = tmp_path / f'figures-{bundle.name}'
        assert main(['render', '--input', str(bundle), '--composition', str(composition), '--output', str(output),
                     '--iana-registry', str(registry), '--font', font, '--dpi', '80']) == 0
        for kind in ('heatmap', 'stacked'):
            for suffix in ('pdf', 'png'):
                assert (output / f'{kind}_volume.{suffix}').stat().st_size > 0
        html = (output / 'dashboard.html').read_text()
        data = json.loads(html.split('const DATA = ', 1)[1].split(';\n', 1)[0])
        detail = json.loads(html.split('id="port-detail-data" type="application/json">', 1)[1].split('</script>', 1)[0])
        assert detail['dataset'] == dataset
        port_classes = {(protocol, port): detail['classes'][cls] for protocol, port, cls, _ in detail['ports']}
        observed.append(port_classes)
        if bundle == current:
            assert detail['classes'] == list(CLASS_ORDER)
            assert {p['prefix']: p['top'] for p in data['points']} == dict(zip((A, B, SEL), NEW_CLASSES))
            assert all(f'<option value="{name}">{name}</option>' in html for name in NEW_CLASSES)
            for port, service in ((3478, 'stun'), (445, 'microsoft-ds'), (3306, 'mysql')):
                registration = next(index for proto, number, cls, index in detail['ports']
                                    if proto == 'tcp' and number == port)
                assert detail['registrations'][registration][2][0][0] == service

    before, after = observed
    fallback = {'other_wellknown', 'other_registered'}
    assert {key for key, name in before.items() if name in fallback} - {
        key for key, name in after.items() if name in fallback} == {key for keys in NEW_CLASSES.values() for key in keys}
    assert {key for key, name in after.items() if name in fallback} == {('udp', 445), ('udp', 3306)}


def test_render_figures_and_dashboard_through_cli(saved, tmp_path, font, capsys):  # noqa: F811
    _selection_run(saved[0])
    main_pc, main_ks = _bundles(saved, tmp_path)
    fixed_pc, fixed_ks = _bundles(saved, tmp_path, 'fixed', 'top24-fixture', 'fixed_fixture')
    outputs = []
    for name, pc, ks in (('main', main_pc, main_ks), ('fixed', fixed_pc, fixed_ks)):
        out = tmp_path / f'tc-{name}'
        assert main(['classify', '--composition', str(pc), '--ks-bundle', str(ks), '--output', str(out)]) == 0
        outputs.append(out)
    figures = tmp_path / 'figures'
    args = ['render', '--input', str(outputs[0]), '--input', str(outputs[1]), '--output', str(figures),
            '--font', font, '--dpi', '80']
    assert main(args) == 0
    names = {p.name for p in figures.iterdir()}
    for method in ('volume', 'fixed_fixture'):
        assert {f'heatmap_{method}.pdf', f'heatmap_{method}.png',
                f'stacked_{method}.pdf', f'stacked_{method}.png'} <= names
    html = (figures / 'dashboard.html').read_text()
    data = json.loads(html.split('const DATA = ', 1)[1].split(';\n', 1)[0])
    assert data['methods'] == ['volume', 'fixed_fixture']
    assert 'port-detail-data' not in html
    assert {(p['method'], p['prefix']) for p in data['points']} == {(0, A), (0, B), (1, SEL)}
    # Selectable scatter axes: the KS table's numeric columns plus the top-class share.
    assert [a['key'] for a in data['axes']] == ['d', 'x', 'xStar', 'n', 'packets', 'bytes']
    assert data['defaultAxes'] == {'x': 'x', 'y': 'd'}
    assert {a['key'] for a in data['axes'] if a['scale'] == 'log'} == {'xStar', 'n', 'packets', 'bytes'}
    assert "axisSelect('axis-y', '縦軸')" in html and "axisSelect('axis-x', '横軸')" in html
    for method, out in enumerate(outputs):
        rows = _prefix_rows(out)
        for point in (p for p in data['points'] if p['method'] == method):
            row = rows.loc[point['prefix']]
            assert (point['n'], point['packets'], point['bytes']) == \
                (int(row.flows), int(row.packets), int(row.bytes))
            assert point['d'] == float(row.ks_distance)
            assert point['xStar'] == (int(row.x_star) if float(row.ks_distance) > 0 else None)
    record = json.loads((figures / 'figures.json').read_text())
    for name, entry in record['files'].items():
        assert sha256_file(figures / name) == entry['sha256']
    assert main(args) == 1                                   # never overwritten
    same = ['render', '--input', str(outputs[0]), '--input', str(outputs[0]), '--output',
            str(tmp_path / 'dup'), '--font', font]
    assert main(same) == 1 and 'selection methods must differ' in capsys.readouterr().err
    assert not (tmp_path / 'dup').exists()


def test_render_optional_port_details(saved, tmp_path, font, capsys):  # noqa: F811
    composition, ks = _bundles(saved, tmp_path)
    tc = analysis.export(analysis.classify(composition, ks), tmp_path / 'classes')
    output = tmp_path / 'details'
    registry = tmp_path / 'iana.csv'
    registry.write_text('Service Name,Port Number,Transport Protocol,Description\n'
                        'fixture,443,tcp,</script><em>untrusted</em>\n')
    args = ['render', '--input', str(tc), '--output', str(output), '--font', font, '--dpi', '60']
    assert main([*args, '--iana-registry', str(registry)]) == 1
    assert '--composition' in capsys.readouterr().err
    assert not output.exists()
    assert main([*args, '--composition', str(composition), '--iana-registry', str(registry)]) == 0
    html = (output / 'dashboard.html').read_text()
    data = json.loads(html.split('id="port-detail-data" type="application/json">', 1)[1].split('</script>', 1)[0])
    assert '通信クラス・ポート詳細分析' in html
    assert data['classes'] == list(analysis.load_rule()[0].order)
    assert any(['fixture', '</script><em>untrusted</em>'] in entry[2] for entry in data['registrations'])
    assert '</script><em>untrusted</em>' not in html
    provenance = json.loads((output / 'figures.json').read_text())['port_details']
    assert provenance['iana_registry']['sha256'] == sha256_file(registry)
    assert provenance['compositions'][0]['composition_sha256'] == sha256_file(composition / 'composition.csv')
    with (composition / 'composition.csv').open('a') as stream:
        stream.write('tampered')
    out_bad = tmp_path / 'invalid'
    assert main(['render', '--input', str(tc), '--composition', str(composition),
                 '--output', str(out_bad)]) == 1
    assert 'composition.csv missing or sha256 mismatch' in capsys.readouterr().err
    assert not out_bad.exists()
