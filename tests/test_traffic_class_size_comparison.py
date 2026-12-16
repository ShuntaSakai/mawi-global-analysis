"""Compare saved Phase 2 artifacts with sparse synthetic distributions."""
from __future__ import annotations

import csv
import json
import struct

import pytest

from mawi_global_analysis.flow_size_ks import analysis as ks
from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.port_composition.analysis import _write_csv
from mawi_global_analysis.traffic_class_size import analysis
from mawi_global_analysis.traffic_class_size.cli import main
from mawi_global_analysis.traffic_class_size.metrics import pooled

from test_traffic_class_size import A, B, aggregate, build_inputs, rows, update_summary

C = '198.18.100.0/24'
D = '203.0.113.0/24'
LARGE = 10**12


def make_bundle(tmp_path, dataset, overall, prefixes, *, method='volume', cls_text=None):
    inputs = build_inputs(tmp_path, dataset, method, cls_text)
    bundle = tmp_path / 'phase2'
    assert aggregate(inputs, bundle) == 0
    offline = tmp_path / 'offline'
    offline.mkdir()
    for source in inputs:
        source.rename(offline / source.name)
    summary = json.loads((bundle / 'summary.json').read_text())
    order = summary['class_rule']['order']
    ids = dataset, 'baseline', None, method

    def population(table):
        return ks.Population(sum(table.values()), sum(x * n for x, n in table.items()), 0, table)

    distributions = {p: {c: tables.get(c, {}) for c in order}
                     for p, tables in {ks.OVERALL: overall, **prefixes}.items()}
    populations = {p: {c: population(table) for c, table in tables.items()}
                   for p, tables in distributions.items()}
    whole = pooled(overall)
    selected = []
    for p, tables in prefixes.items():
        table = pooled(tables)
        selected.append(ks.PrefixResult(p, int(p.split('/')[-1]), population(table),
                                        ks.ks_exact(whole, table) if table else None))
    result = ks.AnalysisResult(dataset, 'baseline', population(whole), selected, {}, {})
    saved = {r[0]: dict(zip(ks.STATS_COLUMNS, r)) for r in ks.stats_rows(result)}
    exports = {
        'class_frequencies.csv': (analysis.FREQUENCIES, (
            (*ids, p, c, size, n) for p, tables in distributions.items() for c, table in tables.items()
            for size, n in sorted(table.items()))),
        'class_size_stats.csv': (analysis.CLASS_STATS, analysis._class_stats(ids, populations)),
        'composition_adjusted_ks.csv': (analysis.PREFIX_STATS, analysis._prefix_stats(ids, result, saved, populations)),
    }
    for name, (columns, values) in exports.items():
        path = bundle / name
        count = _write_csv(path, columns, values)
        summary['files'][name] = {'sha256': sha256_file(path), 'row_count': count}
    summary['selected_prefixes'] = list(prefixes)
    (bundle / 'summary.json').write_text(json.dumps(summary))
    return bundle


@pytest.fixture
def bundles(tmp_path):
    left = make_bundle(tmp_path / 'left', 'fixture-east', {'web': {1: 6, 4: 1, LARGE: 1}, 'dns': {2: 20}}, {
        A: {'web': {1: 1, 4: 1}, 'dns': {2: 5}},
        B: {'web': {LARGE: 1}},
        C: {'dns': {2: 1}},
        D: {'web': {1: 3}},
    })
    right = make_bundle(tmp_path / 'right', 'fixture-west', {'web': {1: 2, 9: 2}, 'dns': {2: 2}}, {
        A: {'web': {1: 1, 9: 1}},
        B: {'web': {1: 1}},
    })
    return left, right


def run(inputs, out, *options, name='web'):
    args = ['compare-class', '--traffic-class', name, '--output', str(out)]
    return main([*args, *(arg for p in inputs for arg in ('--input', str(p))), *options])


def index(path):
    return {(row['dataset'], row['prefix']): row for row in rows(path)}


def test_cli_artifacts_summary_and_shared_plots(bundles, tmp_path, monkeypatch):
    from mawi_global_analysis.traffic_class_size import comparison_figures as figures

    update_summary(bundles[0], lambda summary: summary.pop('port_composition_schema'))
    figures_seen = []
    original = figures._save

    def inspect(fig, stem, dpi):
        if stem.name == 'web_class_cdf_comparison':
            a, b = fig.axes
            assert a.get_xlim() == b.get_xlim()
            assert a.get_xlim()[1] >= LARGE
            assert a.get_ylim() == b.get_ylim() == (0, 1)
            assert a.get_xscale() == b.get_xscale() == 'log'
            assert len(fig.legends) == 1
            assert len(a.lines) == 4 and len(b.lines) == 3
            assert '3 prefixes' in a.get_title() and '2 prefixes' in b.get_title()
            prefix, overall = a.lines[0], a.lines[-1]
            assert overall.get_zorder() > prefix.get_zorder()
            assert overall.get_linewidth() > prefix.get_linewidth()
            assert overall.get_drawstyle() == 'steps-post'
            assert list(overall.get_xdata()[1:-1]) == [1, 4, LARGE]
            assert list(overall.get_ydata()) == [0, 0.75, 0.875, 1, 1]
            assert list(prefix.get_ydata()) == [0, 0.5, 1, 1]
            # The steps path stays flat across unobserved sizes.
            assert [(x, y) for x, y in overall.get_path().vertices if 1 < x <= 4] == [(4, .75), (4, .875)]
        if stem.name.endswith(('ratio', 'distance', 'size')):
            a, b = fig.axes
            assert a.get_xlim() == b.get_xlim()
            if stem.name.endswith(('ratio', 'distance')):
                assert a.get_xlim() == (0, 1)
            assert len(a.patches) == 3 and len(b.patches) == 2
            assert [bar.get_width() for bar in a.patches] == sorted(
                (bar.get_width() for bar in a.patches), reverse=True)
        figures_seen.append(stem.name)
        original(fig, stem, dpi)

    monkeypatch.setattr(figures, '_save', inspect)
    out = tmp_path / 'compare'
    assert run(bundles, out, '--label', 'East', '--label', 'West') == 0
    assert set(figures_seen) == {f'web_class_{name}' for name in ('cdf_comparison', 'cdf_east', 'cdf_west',
                                                'single_packet_ratio', 'ks_distance', 'mean_flow_size')}
    report = index(out / 'class_comparison.csv')
    east = 'fixture-east'
    overall = report[east, ks.OVERALL]
    assert (overall['total_flow_count'], overall['class_flow_count'], overall['class_flow_share']) == ('28', '8', str(8/28))
    assert (overall['single_packet_ratio'], overall['ks_distance'], overall['ks_argmax_packet_count']) == ('0.75', '0.0', '1')
    first = report[east, A]
    assert (first['mean_flow_size'], first['median_flow_size'], first['single_packet_ratio']) == ('2.5', '2.5', '0.5')
    assert (first['ks_distance'], first['ks_argmax_packet_count']) == ('0.25', '1')
    assert report['fixture-west', A]['ks_distance'] == '0.0'
    assert report[east, B]['drawable'] == 'true'
    empty = report[east, C]
    assert (empty['drawable'], empty['exclusion_reason']) == ('false', 'empty_class')
    assert all(empty[key] == '' for key in ('single_packet_ratio', 'small_flow_ratio', 'mean_flow_size',
                                            'median_flow_size', 'ks_distance', 'ks_argmax_packet_count'))
    summary, _ = rows(out / 'class_comparison_summary.csv')
    assert [summary[k] for k in ('selected_prefix_count', 'drawable_prefix_count', 'empty_class_prefix_count')] == ['4', '3', '1']
    assert [float(summary[f'single_packet_ratio_{q}']) for q in ('q1', 'median', 'q3')] == [.25, .5, .75]
    assert float(summary['mean_flow_size_median']) == 2.5
    assert float(summary['ks_distance_median']) == .25
    assert (summary['below_overall_single_packet_count'], summary['below_overall_single_packet_denominator']) == ('2', '3')
    assert (summary['ks_argmax_one_packet_count'], summary['ks_argmax_one_packet_denominator']) == ('2', '3')
    manifest = json.loads((out / 'run_manifest.json').read_text())
    east_input = manifest['inputs'][0]
    assert east_input['port_composition_schema'] == manifest['port_composition_schema'] == 'port-composition-v2'
    assert east_input['port_composition_schema_recorded'] is False
    assert east_input['excluded_prefixes'] == [{'prefix': C, 'reason': 'empty_class'}]
    assert east_input['input_files']['class_frequencies.csv']['sha256'] == sha256_file(bundles[0] / 'class_frequencies.csv')
    assert east_input['summary_sha256'] == sha256_file(bundles[0] / 'summary.json')
    assert 'working_tree_dirty' in manifest['code']['git']
    assert len(manifest['files']) == 14
    for path, record in manifest['files'].items():
        artifact = out / path
        assert record['sha256'] == sha256_file(artifact)
        if artifact.suffix == '.png':
            png = artifact.read_bytes()
            assert png.startswith(b'\x89PNG\r\n\x1a\n')
            pixel_density = png.index(b'pHYs') + 4
            assert struct.unpack('>IIB', png[pixel_density:pixel_density + 9]) == (11811, 11811, 1)
    assert run(bundles, out) == 1
    assert sha256_file(out / 'class_comparison.csv') == manifest['files']['class_comparison.csv']['sha256']


def test_zoom_and_filter_preserve_statistics_and_can_render_one_dataset(bundles, tmp_path, monkeypatch):
    from mawi_global_analysis.traffic_class_size import comparison_figures as figures

    seen = []

    def inspect(fig, stem, dpi):
        if '_cdf_' in stem.name:
            ax, = fig.axes
            line = ax.lines[-1]
            seen.append((ax.get_xlim(), list(line.get_xdata()), list(line.get_ydata())))
        elif stem.name.endswith('mean_flow_size'):
            assert fig.axes[0].get_xscale() == 'log'

    monkeypatch.setattr(figures, '_save', inspect)
    full, zoom, filtered = (tmp_path / name for name in ('full', 'zoom', 'filtered'))
    assert run(bundles[:1], full, '--mean-log-x') == 0
    assert run(bundles[:1], zoom, '--x-max', '3', '--mean-log-x') == 0
    assert seen[1][0][1] == 3 and seen[1][1][-1] == LARGE
    assert seen[0][2][:-1] == seen[1][2]
    for name in ('class_comparison.csv', 'class_comparison_summary.csv'):
        assert (full / name).read_bytes() == (zoom / name).read_bytes()
    assert run(bundles[:1], filtered, '--min-class-flows', '2', '--mean-log-x') == 0
    report = index(filtered / 'class_comparison.csv')
    row = report['fixture-east', B]
    assert row['exclusion_reason'] == 'below_min_class_flows' and row['ks_distance'] == '0.875'
    summary, = rows(filtered / 'class_comparison_summary.csv')
    assert (summary['empty_class_prefix_count'], summary['below_min_class_flows_prefix_count']) == ('1', '1')
    assert summary['ks_argmax_one_packet_denominator'] == '2'
    manifest = json.loads((filtered / 'run_manifest.json').read_text())
    assert manifest['filtering']['min_class_flows'] == 2
    assert {entry['prefix']: entry['reason'] for entry in manifest['inputs'][0]['excluded_prefixes']} == {
        B: 'below_min_class_flows', C: 'empty_class',
    }
    dns = tmp_path / 'dns'
    assert run(bundles[:1], dns, '--mean-log-x', name='dns') == 0
    assert index(dns / 'class_comparison.csv')['fixture-east', A]['class_flow_count'] == '5'


@pytest.mark.parametrize(('change', 'error'), [
    ('method', 'selection method'),
    ('class_rule', 'classification rules'),
    ('definitions', 'analysis definitions'),
    ('bad_hash', 'sha256 mismatch'),
    ('bad_metric', 'class KS'),
])
def test_rejects_incompatible_or_inconsistent_bundles(bundles, tmp_path, capsys, change, error):
    left, right = bundles
    if change in ('method', 'class_rule'):
        rule = None
        if change == 'class_rule':
            from test_port_composition import ROOT

            rule = (ROOT / 'configs/traffic-classes.yaml').read_text()
        right = make_bundle(tmp_path / 'other', 'other', {'web': {1: 2}}, {A: {'web': {1: 1}}},
                            method='fixed_fixture' if change == 'method' else 'volume', cls_text=rule)
    elif change == 'definitions':
        update_summary(right, lambda s: s['definitions'].update(flow_size='byte_count'))
    else:
        path = right / 'class_size_stats.csv'
        data = rows(path)
        next(row for row in data if row['prefix'] == A and row['traffic_class'] == 'web')['x_star'] = '9'
        with path.open('w', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=data[0].keys())
            writer.writeheader()
            writer.writerows(data)
        if change == 'bad_metric':
            update_summary(right, lambda s: s['files'][path.name].update(sha256=sha256_file(path)))
    output = tmp_path / 'out'
    assert run((left, right), output) == 1
    assert error in capsys.readouterr().err
    assert not output.exists()


def test_overall_required_and_empty_drawable_group(bundles, tmp_path, capsys):
    assert run(bundles[:1], tmp_path / 'no-ntp', name='ntp') == 1
    assert 'Overall has no flows for traffic class ntp' in capsys.readouterr().err
    out = tmp_path / 'no-prefix'
    assert run(bundles[:1], out, '--min-class-flows', '100') == 0
    summary, = rows(out / 'class_comparison_summary.csv')
    assert summary['drawable_prefix_count'] == summary['ks_argmax_one_packet_denominator'] == '0'
    assert summary['ks_argmax_one_packet_ratio'] == summary['ks_distance_q1'] == ''


@pytest.mark.parametrize('method', ['flow_count', 'fixed_fixture'])
def test_other_selection_methods_and_default_label(tmp_path, method):
    bundle = make_bundle(tmp_path / 'input', 'another-dataset', {'web': {1: 2}}, {A: {'web': {1: 1}}},
                         method=method)
    out = tmp_path / 'out'
    assert run([bundle], out, '--x-max', '1', '--dpi', '320') == 0
    assert (out / 'figures' / 'web_class_cdf_another-dataset.svg').is_file()
    assert not (out / 'figures' / 'web_class_cdf_comparison.svg').exists()
    manifest = json.loads((out / 'run_manifest.json').read_text())
    assert manifest['selection_method'] == method
    assert manifest['plot_settings']['png_dpi'] == 320
