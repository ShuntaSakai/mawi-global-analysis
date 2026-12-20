"""Phase 2 verification using canonical synthetic flows and independent fractions."""
from __future__ import annotations

import csv
from fractions import Fraction
import gzip
import json
import os
import re

import pytest
from matplotlib.font_manager import findfont

from mawi_global_analysis.flow_size_ks import analysis as ks_analysis
from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.port_composition import analysis as pc
from mawi_global_analysis.port_composition.cli import main as port_main
from mawi_global_analysis.traffic_class import analysis as tc
from mawi_global_analysis.traffic_class.cli import main as class_main
from mawi_global_analysis.traffic_class_size.cli import main
from mawi_global_analysis.traffic_class_size.metrics import compare

from test_port_composition import A, B, FLOWS, ROOT, SEL, _save_run, _selection_run
from test_traffic_class import class_table_45, font  # noqa: F401 (fixtures)


@pytest.mark.parametrize(('overall', 'prefix', 'change'), [
    (({1: 6}, {9: 6}), ({1: 5}, {9: 1}), 1),
    (({1: 3, 4: 3}, {9: 6}), ({4: 2}, {9: 2}), 0),
    (({1: 33, 4: 11}, {1: 1, 9: 29}), ({4: 5}, {9: 1}), -1),
    (({1: 12, 4: 12}, {1: 4, 9: 4}), ({1: 1}, {1: 2, 9: 3}), 1),
    (({1: 10**20, 11: 1}, {1: 1, 7: 10**20 + 39}), ({11: 1}, {7: 2}), 1),
    (({1: 2}, {9: 2}), ({}, {9: 1}), 1),
])
def test_mixture_against_direct_rational_cdfs(overall, prefix, change):
    overall = dict(zip('ab', overall))
    prefix = dict(zip('ab', prefix))
    result = compare(overall, prefix)

    def cdf(tables, weights, x):
        return sum(Fraction(w, sum(weights.values())) * Fraction(
            sum(n for size, n in tables[name].items() if size <= x), sum(tables[name].values()))
                   for name, w in weights.items() if w)

    o = {name: sum(table.values()) for name, table in overall.items()}
    p = {name: sum(table.values()) for name, table in prefix.items()}
    supports = [set().union(*(table for name, table in tables.items() if weights[name]))
                for tables, weights in ((overall, o), (prefix, p), (overall, p))]
    for (a, b), ks in zip(((0, 1), (2, 1), (0, 2)), result):
        differences = []
        for x in sorted(supports[a] | supports[b]):
            cdfs = [cdf(overall, o, x), cdf(prefix, p, x), cdf(overall, p, x)]
            differences.append((abs(cdfs[a] - cdfs[b]), -x))
        distance, neg_x = max(differences)
        assert (ks.distance, ks.x_star) == (distance, -neg_x)
    original, adjusted, _ = result
    assert (original.distance > adjusted.distance) - (original.distance < adjusted.distance) == change


def test_missing_overall_class_stops():
    with pytest.raises(ValueError, match='Overall'):
        compare({'a': {2: 1}, 'b': {}}, {'a': {}, 'b': {2: 1}})


def rows(path):
    with path.open(newline='') as stream:
        return list(csv.DictReader(stream))


def update_summary(bundle, update):
    path = bundle / 'summary.json'
    summary = json.loads(path.read_text())
    update(summary)
    path.write_text(json.dumps(summary))


def build_inputs(tmp_path, dataset, method='volume', cls_text=None, *, with_content_hash=True,
                 selection_run=None, port_verify_content_hashes=True):
    # All named classes plus port zero, undetermined, and a custom saved same-tier rule.
    extra = [(6, 25), (6, 22), (17, 443), (17, 3478), (6, 445), (6, 3306), (17, 0), (6, 2222)]
    flow_specs = [*FLOWS, *((('192.0.2.200', port, '8.8.4.4', 55000, proto, size, None))
                           for size, (proto, port) in enumerate(extra, start=1)),
                  ('192.0.2.201', 0, '8.8.4.4', 80, 17, 9, None)]
    root, manifest, tables = _save_run(tmp_path / 'source', dataset, flow_specs, (A, B, '198.18.100.0/24'))
    data = json.loads(manifest.read_text())
    for key, (path, _) in tables.items():
        if with_content_hash or key != 'flows':
            data['artifacts'][key]['sha256'] = sha256_file(path)
    manifest.write_text(json.dumps(data))
    if selection_run:
        _selection_run(root, selection_run, (SEL, B), dataset=dataset)
    ks = ks_analysis.export_results(ks_analysis.analyze_run(
        root, dataset, 'baseline', selection_run=selection_run), tmp_path / 'ks')
    service = tmp_path / 'saved-service.yaml'
    service.write_text((ROOT / 'configs/port-composition.yaml').read_text().replace(
        'preferred_ports: [51820, 1194, 4500]', 'preferred_ports: [51820, 1194, 4500, 50003]'))
    composition, _ = pc.run_bundle(root, dataset, None, tmp_path / 'pc', selection_method=method,
                                    ks_bundle=ks, rule_path=service, verify_content_hashes=port_verify_content_hashes)
    classes = tmp_path / 'saved-class.yaml'
    classes.write_text(cls_text or (ROOT / 'configs/traffic-classes.yaml').read_text().replace(
        'wellknown_max: 1023', 'wellknown_max: 2500'))
    traffic_class = tc.export(tc.classify(composition, ks, classes), tmp_path / 'tc')
    service.unlink()
    classes.unlink()
    return root, ks, composition, traffic_class


def aggregate(inputs, out, *options):
    root, ks, pc_bundle, tc_bundle = inputs
    return main(['aggregate', '--root', str(root), '--ks-bundle', str(ks), '--composition',
                 str(pc_bundle), '--traffic-class', str(tc_bundle), '--output', str(out), *options])


def test_v3_comparison_against_saved_v2_and_flow_size(tmp_path, font, class_table_45):
    left, right = '192.0.2.10', '198.51.100.10'
    specs = [
        (443, 60000, 6, True, 'web', 'other_registered', 'tier', 'syn_receiver', 1),
        (1194, 40000, 6, True, 'vpn', 'other_registered', 'preferred', 'syn_receiver', 1),
        (1433, 30000, 6, False, 'undetermined', 'database', 'undetermined', 'preferred', 1),
        (5353, 30000, 17, False, 'undetermined', 'dns', 'undetermined', 'preferred', 1),
        (1433, 30000, 17, False, 'undetermined', 'undetermined', 'undetermined', 'undetermined', 0),
        (80, 800, 6, False, 'undetermined', 'web', 'undetermined', 'class_match', 1),
        (80, 443, 6, False, 'undetermined', 'web', 'undetermined', 'same_class', 0),
        (3306, 5432, 6, False, 'undetermined', 'database', 'undetermined', 'same_class', 0),
        (80, 53, 6, False, 'undetermined', 'undetermined', 'undetermined', 'undetermined', 0),
        (1433, 55000, 6, False, 'database', 'database', 'tier', 'preferred', 0),
        (853, 30000, 17, False, 'dns', 'dns', 'tier', 'tier', 0),
        (53, 853, 17, False, 'undetermined', 'dns', 'undetermined', 'same_class', 0),
    ]
    flow_specs = [(left, a, right, b, proto, i + 1, (right, b) if syn else None)
                  for i, (a, b, proto, syn, *_) in enumerate(specs)]
    root, manifest, tables = _save_run(tmp_path / 'source', 'fixture', flow_specs, (A, B))
    selection = 'saved-selection'
    _selection_run(root, selection, (A,), dataset='fixture', flow_specs=flow_specs)
    selection_manifest = root / 'results' / 'fixture' / selection / 'run_manifest.json'
    immutable = [manifest, selection_manifest, *(path for path, _ in tables.values())]
    original_ks = ks_analysis.analyze_run(root, 'fixture', 'baseline', selection_run=selection)
    ks = ks_analysis.export_results(original_ks, tmp_path / 'ks')
    immutable.extend(ks.iterdir())
    legacy, _ = pc.run_bundle(root, 'fixture', None, tmp_path / 'v2', selection_method='volume', ks_bundle=ks)
    immutable.extend(legacy.iterdir())
    hashes = {path: sha256_file(path) for path in immutable}

    rule_path = ROOT / 'configs/traffic-classes.yaml'
    a = tc.export(tc.classify(legacy, ks, class_table_45), tmp_path / 'a')
    b = tc.export(tc.classify(legacy, ks), tmp_path / 'b')

    improved = tmp_path / 'v3'
    assert port_main(['aggregate', '--root', str(root), '--dataset', 'fixture',
                      '--selection-method', 'volume', '--ks-bundle', str(ks), '--class-rule', str(rule_path),
                      '--compare-legacy', str(legacy), '--flow-detail', '--chunksize', '2',
                      '--output', str(improved)]) == 0
    metadata = json.loads((improved / 'summary.json').read_text())
    assert metadata['schema_version'] == 'port-composition-v3'
    assert metadata['class_rule']['sha256'] == sha256_file(rule_path)
    assert metadata['service_port_rule']['sha256'] == sha256_file(ROOT / 'configs/port-composition-v3.yaml')
    assert metadata['selected_prefixes'] == original_ks.provenance['selection_run']['selected_prefixes']
    assert metadata['provenance']['selection_run'] == original_ks.provenance['selection_run']
    assert sha256_file(improved / 'service_port_changes.csv') == metadata['files']['service_port_changes.csv']['sha256']
    numeric = ('flows', 'packets', 'bytes')
    observed = {tuple(row[heading] for heading in ('before_class', 'after_class', 'before_basis',
                                                    'after_basis', 'service_port_changed')):
                tuple(int(row[k]) for k in numeric) for row in rows(improved / 'service_port_changes.csv')}
    expected = {}
    for i, (_, _, _, _, before, after, old_basis, new_basis, changed) in enumerate(specs):
        key = before, after, old_basis, new_basis, str(changed)
        values = 1, i + 1, 100 * (i + 1) + i
        expected[key] = tuple(x + y for x, y in zip(expected.get(key, (0, 0, 0)), values))
    assert observed == expected
    comparison = metadata['comparison']
    assert comparison['undetermined']['before']['flows'] == 8
    assert comparison['undetermined']['after']['flows'] == 2
    assert comparison['service_port_changed']['flows'] == 5
    assert comparison['class_changed']['flows'] == 8
    assert comparison['overall_share']['port_or_class_changed']['flows'] == 8 / 12
    with gzip.open(improved / 'flow_detail.csv.gz', 'rt') as stream:
        class_only = [r for r in csv.DictReader(stream) if r['class_only']]
    assert {r['class_only'] for r in class_only} == {'web', 'database', 'dns'}
    assert all((r['service_port'], r['rule_basis'], r['prefix_role']) == ('', 'same_class', 'undetermined')
               for r in class_only)
    with pytest.raises(ValueError, match='table bound'):
        tc.classify(improved, ks, class_table_45)
    c = tc.export(tc.classify(improved, ks), tmp_path / 'c')

    def totals(bundle):
        return {r['traffic_class']: {k: int(r[k]) for k in numeric}
                for r in rows(bundle / 'class_composition.csv') if r['prefix'] == 'overall_ipv4'}

    assert totals(a)['database']['flows'] == 0
    assert totals(b)['database']['flows'] == 1
    assert len(totals(c)) == 12
    for side, bundle, column in (('before', b, 'before_class'), ('after', c, 'after_class')):
        counts = totals(bundle)
        assert counts == comparison['class_totals'][side]
        for k in numeric:
            assert sum(row[k] for row in counts.values()) == comparison['overall'][k]
            for name in counts:
                assert counts[name][k] == sum(r[k] for r in comparison['class_transitions'] if r[column] == name)

    phase2 = tmp_path / 'size-c'
    assert aggregate((root, ks, improved, c), phase2) == 0
    measured = {(r['prefix'], r['traffic_class']): tuple(r[k] for k in numeric)
                for r in rows(phase2 / 'class_size_stats.csv')}
    assert measured == {(r['prefix'], r['traffic_class']): tuple(r[k] for k in numeric)
                        for r in rows(c / 'class_composition.csv')}
    phase2_ks = rows(phase2 / 'composition_adjusted_ks.csv')[0]
    saved_ks = rows(ks / 'prefix_stats.csv')[0]
    assert (phase2_ks['d_original'], phase2_ks['x_original']) == (saved_ks['ks_distance'], saved_ks['x_star'])
    validation = json.loads((phase2 / 'summary.json').read_text())['validation']
    assert validation['cdf_reconstruction'] and validation['ks_original_distance_and_x']
    report = tmp_path / 'size-report'
    assert main(['render', '--input', str(phase2), '--font-file', findfont(font), '--output', str(report)]) == 0
    assert json.loads((report / 'summary.json').read_text())['font'] == font
    dashboard = tmp_path / 'dashboard'
    assert class_main(['render', '--input', str(c), '--composition', str(improved), '--output', str(dashboard),
                       '--font', font, '--dpi', '80']) == 0
    html = (dashboard / 'dashboard.html').read_text()
    assert all(label in html for label in ('undetermined の削減率 75.00%', 'サービスポートが変化',
                                           '移動先クラス', 'same_class', 'class_match'))
    assert hashes == {path: sha256_file(path) for path in immutable}

    # The same v3 result can be rebuilt from a historically verified selection.
    parked = tmp_path / 'original-selection.json'
    selection_manifest.rename(parked)
    try:
        reused, _ = pc.run_bundle(root, 'fixture', None, tmp_path / 'saved-selection-v3',
                                  selection_method='volume', ks_bundle=ks, class_rule_path=rule_path,
                                  use_saved_selection=True)
        for name in ('composition.csv', 'prefix_summary.csv'):
            assert (reused / name).read_bytes() == (improved / name).read_bytes()
        reuse = json.loads((reused / 'summary.json').read_text())['provenance']['selection_reuse']
        assert reuse['native_membership_rows_recomputed'] == len(flow_specs)
        assert not reuse['original_membership_flow_ids_compared']
    finally:
        parked.rename(selection_manifest)


@pytest.mark.parametrize('dataset', ['202604081400', 'caida-20240718-1900-1m'])
def test_canonical_aggregation_and_chunk_independence(tmp_path, dataset):
    inputs = build_inputs(tmp_path, dataset)
    output, other = tmp_path / 'phase2', tmp_path / 'other'
    assert aggregate(inputs, output, '--chunksize', '2') == 0
    assert aggregate(inputs, other, '--chunksize', '100') == 0
    for name in ['class_frequencies.csv', 'class_size_stats.csv', 'composition_adjusted_ks.csv']:
        assert (output / name).read_bytes() == (other / name).read_bytes()
    stats = {(r['prefix'], r['traffic_class']): r for r in rows(output / 'class_size_stats.csv')}
    assert len(stats) == 4 * 12
    assert all(int(stats['overall_ipv4', name]['flows']) > 0 for name in tc.load_rule()[0].order)
    assert (A, 'quic') not in stats
    assert stats[A, 'web']['flows'] == '4' and stats[A, 'web']['median'] == '4.0'
    assert stats[A, 'web']['le3_packet_share'] == str(1 / 2)
    assert stats[A, 'ntp']['single_packet_share'] == '1.0' and stats[A, 'ntp']['x_star'] == '1'
    assert stats[A, 'dns']['median'] == '2.0' and stats[B, 'dns']['median'] == ''
    assert stats[A, 'other_wellknown']['flows'] == '2' and stats[A, 'other_wellknown']['median'] == '7.5'
    assert stats[B, 'other_registered']['flows'] == '3'
    assert stats[A, 'other_registered']['flows'] == '1'  # edge f6 also belongs to B
    assert stats[A, 'other_registered']['median'] == '4.0'
    assert stats[B, 'undetermined']['flows'] == '2'
    for expected in rows(inputs[3] / 'class_composition.csv'):
        actual = stats[expected['prefix'], expected['traffic_class']]
        assert tuple(actual[key] for key in ('flows', 'packets', 'bytes')) == tuple(
            expected[key] for key in ('flows', 'packets', 'bytes'))
    saved = {r['prefix']: r for r in rows(inputs[1] / 'prefix_stats.csv')}
    for result in rows(output / 'composition_adjusted_ks.csv'):
        assert result['d_original'] == saved[result['prefix']]['ks_distance']
        assert result['x_original'] == saved[result['prefix']]['x_star']


@pytest.mark.parametrize('mutate', ['ks_summary', 'port_summary', 'class_rule', 'service_rule',
                                    'frequencies', 'class_totals', 'original_x', 'canonical'])
def test_inconsistent_input_is_not_published(tmp_path, mutate):
    root, ks, composition, traffic_class = inputs = build_inputs(tmp_path, 'fixture')

    def change_file(bundle, name, edit):
        path = bundle / name
        path.write_text(edit(path.read_text()))
        update_summary(bundle, lambda s: s['files'][name].update(sha256=sha256_file(path)))

    if mutate == 'ks_summary':
        update_summary(ks, lambda s: s.update(note='mismatch'))
    elif mutate == 'port_summary':
        update_summary(composition, lambda s: s.update(note='mismatch'))
    elif mutate == 'class_rule':
        update_summary(traffic_class, lambda s: s['class_rule'].update(text='changed'))
    elif mutate == 'class_totals':
        change_file(traffic_class, 'class_composition.csv', lambda text: text.replace(',4,21,2120,', ',4,21,2121,', 1))
    elif mutate == 'canonical':
        flow = next(root.glob('data/**/flows.csv'))
        flow.write_text(flow.read_text().replace('55000', '55100', 1))
    else:
        if mutate == 'service_rule':
            update_summary(composition, lambda s: s['service_port_rule'].update(sha256='0' * 64))
        else:
            if mutate == 'frequencies':
                change_file(ks, 'frequencies.csv', lambda text: text.replace('overall_ipv4,1,', 'overall_ipv4,99,', 1))
            else:
                def original_x(text):
                    lines = text.splitlines()
                    fields = lines[1].split(',')
                    fields[8] = '999'
                    lines[1] = ','.join(fields)
                    return '\n'.join(lines) + '\n'
                change_file(ks, 'prefix_stats.csv', original_x)
            update_summary(composition, lambda s: s['ks_consistency']['ks_bundle'].update(
                summary_sha256=sha256_file(ks / 'summary.json')))
            update_summary(traffic_class, lambda s: s['inputs']['flow_size_ks'].update(
                summary_sha256=sha256_file(ks / 'summary.json')))
        update_summary(traffic_class, lambda s: s['inputs']['port_composition'].update(
            summary_sha256=sha256_file(composition / 'summary.json')))
    out = tmp_path / 'failed'
    assert aggregate(inputs, out) == 1
    assert not out.exists()


def test_render_uses_only_phase2_bundles(tmp_path):
    inputs = build_inputs(tmp_path, 'fixture')
    output = tmp_path / 'phase2'
    assert aggregate(inputs, output) == 0
    inputs[0].rename(tmp_path / 'offline')
    rendered = tmp_path / 'report'
    args = ['render', '--input', str(output), '--prefix', A, '--traffic-class', 'web',
            '--output', str(rendered)]
    assert main(args) == 0
    for name in ('class_cdf.svg', 'adjusted_cdf.svg', 'ks_change.svg', 'index.html'):
        assert (rendered / name).stat().st_size > 0
    data = dashboard_data(rendered)
    assert data['initial'] == {'method': 'volume', 'prefix': A, 'trafficClass': 'web'}
    assert len(data['classes']) == 12
    method = data['methods'][0]
    by_prefix = {p['prefix']: p for p in method['prefixes']}
    assert set(by_prefix) == {A, B, '198.18.100.0/24'}
    assert by_prefix['198.18.100.0/24']['adjusted'] == []
    assert by_prefix['198.18.100.0/24']['distances']['original'] is None
    original = {c['name']: dict(data['overall']['frequencies'][i]) for i, c in enumerate(data['classes'])}
    selected = {c['name']: dict(by_prefix[A]['frequencies'][i]) for i, c in enumerate(data['classes'])}
    # Independently calculate the curve using direct rational weighting on the union support.
    weights = {name: sum(counts.values()) for name, counts in selected.items() if counts}
    support = sorted(set().union(*(original[name] for name in weights)))
    adjusted = [float(sum(Fraction(w, sum(weights.values())) * Fraction(
        sum(count for size, count in original[name].items() if size <= x), sum(original[name].values()))
        for name, w in weights.items())) for x in support]
    assert by_prefix[A]['adjusted'] == adjusted
    saved = next(row for row in rows(output / 'composition_adjusted_ks.csv') if row['prefix'] == A)
    assert by_prefix[A]['distances']['adjusted'] == {
        'value': saved['d_adjusted'], 'exact': saved['exact_adjusted'], 'x': int(saved['x_adjusted']),
    }
    metrics = {r['metric']: r for r in rows(rendered / 'selection_method_stats.csv')}
    assert metrics['flows']['prefix_count'] == '3' and metrics['flows']['valid_count'] == '3'
    assert metrics['d_original']['valid_count'] == '2'
    assert tuple(metrics['flows'][k] for k in ('minimum', 'q1', 'median', 'q3', 'maximum')) == (
        '0', '3', '6', '10.5', '15')
    changes = rows(rendered / 'selection_method_changes.csv')[0]
    assert changes['undefined'] == '1'
    assert sum(int(changes[k]) for k in ('smaller', 'equal', 'larger')) == 2
    assert main(args) == 1


def test_compare_methods_rejects_different_overall_even_with_verified_output_hash(tmp_path):
    inputs = build_inputs(tmp_path, 'fixture')
    root = inputs[0]
    _selection_run(root)
    ks = ks_analysis.export_results(ks_analysis.analyze_run(
        root, 'fixture', 'baseline', selection_run='top24-fixture'), tmp_path / 'ks-top24')
    port_rule = _saved_yaml(tmp_path, inputs[2], 'service_port_rule')
    class_rule = _saved_yaml(tmp_path, inputs[3], 'class_rule')
    volume = tmp_path / 'volume'
    assert aggregate(inputs, volume) == 0
    for method, selection_ks in (('fixed_fixture', ks), ('flow_count', inputs[1])):
        composition, _ = pc.run_bundle(root, 'fixture', None, tmp_path / f'pc-{method}',
                                        selection_method=method, ks_bundle=selection_ks, rule_path=port_rule)
        traffic_class = tc.export(tc.classify(composition, selection_ks, class_rule), tmp_path / f'tc-{method}')
        assert aggregate((root, selection_ks, composition, traffic_class), tmp_path / method) == 0
    external = tmp_path / 'fixed_fixture'
    out = tmp_path / 'comparison'
    args = ['render', '--input', str(volume), '--input', str(tmp_path / 'flow_count'), '--input', str(external),
            '--method', 'fixed_fixture', '--prefix', SEL, '--output', str(out)]
    assert main(args) == 0
    assert {r['selection_method'] for r in rows(out / 'selection_method_stats.csv')} == {
        'volume', 'flow_count', 'fixed_fixture'}
    data = dashboard_data(out)
    assert data['initial']['prefix'] == SEL and data['initial']['method'] == 'fixed_fixture'
    assert [(m['name'], p['prefix']) for m in data['methods'] for p in m['prefixes']].count(('volume', A)) == 1
    assert any(p['prefix'] == A for m in data['methods'] if m['name'] == 'flow_count' for p in m['prefixes'])
    assert set(data['overall']) == {'frequencies', 'classes'}
    scatter = (out / 'ks_change.svg').read_text()
    # Each coincident coordinate carries a mark for each of the two methods.
    assert scatter.count(f'flow_count / {A} / n=15') == 2
    assert scatter.count(f'volume / {A} / n=15') == 2
    freq = external / 'class_frequencies.csv'
    lines = freq.read_text().splitlines()
    fields = lines[1].split(',')
    fields[-1] = str(int(fields[-1]) + 1)
    lines[1] = ','.join(fields)
    freq.write_text('\n'.join(lines) + '\n')
    update_summary(external, lambda s: s['files'][freq.name].update(sha256=sha256_file(freq)))
    args[-1] = str(tmp_path / 'mismatch')
    assert main(args) == 1
    assert not (tmp_path / 'mismatch').exists()


def _saved_yaml(tmp_path, bundle, key):
    path = tmp_path / f'{key}.yaml'
    path.write_text(json.loads((bundle / 'summary.json').read_text())[key]['text'])
    return path


def test_unhashed_canonical_uses_legacy_file_state_and_records_observed_hash(tmp_path):
    inputs = build_inputs(tmp_path, 'fixture', with_content_hash=False)
    out = tmp_path / 'legacy'
    assert aggregate(inputs, out) == 0
    canonical = next(inputs[0].glob('data/**/flows.csv'))
    summary = json.loads((out / 'summary.json').read_text())
    assert summary['canonical_flows_sha256'] == sha256_file(canonical)
    assert not summary['provenance']['source_artifacts']['flows']['content_hash_verified']

    stat = canonical.stat()
    os.utime(canonical, ns=(stat.st_atime_ns, stat.st_mtime_ns + 10**9))
    changed = tmp_path / 'changed'
    assert aggregate(inputs, changed) == 1
    assert not changed.exists()


def test_pre_phase1_class_table_is_rejected(tmp_path, capsys):
    from test_traffic_class import LEGACY_RULE

    inputs = build_inputs(tmp_path, 'fixture', cls_text=LEGACY_RULE)
    out = tmp_path / 'phase2'
    assert aggregate(inputs, out) == 1
    assert 'expected the saved Phase 1 table' in capsys.readouterr().err
    assert not out.exists()


@pytest.mark.parametrize(('dataset', 'with_content_hash'), [
    ('202604081400', False), ('caida-20240718-1900-1m', True),
])
def test_saved_selection_recomputes_same_results_and_separates_evidence(tmp_path, capsys, dataset, with_content_hash):
    selection_run = 'flow-count-fixture'
    inputs = build_inputs(tmp_path, dataset, 'flow_count', selection_run=selection_run,
                          with_content_hash=with_content_hash, port_verify_content_hashes=with_content_hash)
    direct, reused = tmp_path / 'direct', tmp_path / 'reused'
    assert aggregate(inputs, direct, '--use-saved-selection') == 0
    before = json.loads((direct / 'summary.json').read_text())
    history = json.loads((inputs[1] / 'summary.json').read_text())['provenance']['selection_run']
    assert 'selection_reuse' not in before['provenance']
    assert before['provenance']['selection_run'] == history

    (inputs[0] / 'results' / dataset / selection_run).rename(tmp_path / 'unavailable')
    assert aggregate(inputs, tmp_path / 'default') == 1
    assert 'selection run manifest unreadable' in capsys.readouterr().err
    assert not (tmp_path / 'default').exists()
    assert aggregate(inputs, reused, '--use-saved-selection', '--chunksize', '2') == 0
    after = json.loads((reused / 'summary.json').read_text())
    assert before['canonical_flows_sha256'] == after['canonical_flows_sha256']
    provenance = after['provenance']
    assert provenance['selection_run'] == history
    assert history['native_membership_rows'] == 11  # includes an edge in each Prefix for the shared flow
    assert provenance['selection_reuse'] == {
        'prefix_source': 'saved_flow_size_ks_bundle',
        'original_manifest_missing': True,
        'native_membership_rows_recomputed': 11,
        'native_membership_rows_match_saved_ks': True,
        'per_prefix_flow_counts_match_saved_ks': True,
        'original_membership_content_hash_verified': False,
        'original_membership_flow_ids_compared': False,
    }
    assert after['validation']['ks_packet_count_frequencies']
    assert after['validation']['phase1_class_flows_packets_bytes']
    assert after['validation']['ks_original_distance_and_x']
    for name in ('class_frequencies.csv', 'class_size_stats.csv', 'composition_adjusted_ks.csv'):
        assert (direct / name).read_bytes() == (reused / name).read_bytes()
    if not with_content_hash:
        inputs[0].rename(tmp_path / 'canonical-offline')
        report = tmp_path / 'reused-report'
        assert main(['render', '--input', str(reused), '--output', str(report)]) == 0
        method = dashboard_data(report)['methods'][0]
        assert method['selectionHistory'] == history
        assert method['selectionReuse'] == provenance['selection_reuse']
        report_summary = json.loads((report / 'summary.json').read_text())
        assert report_summary['inputs']['flow_count']['selection_reuse'] == provenance['selection_reuse']


def _rebind_selection_bundle(inputs, update_history=None):
    _, ks, composition, traffic_class = inputs
    digest = sha256_file(ks / 'summary.json')

    def bind_composition(summary):
        summary['ks_consistency']['ks_bundle']['summary_sha256'] = digest
        if update_history:
            update_history(summary['provenance']['selection_run'])

    def bind_traffic_class(summary):
        summary['inputs']['flow_size_ks']['summary_sha256'] = digest
        summary['inputs']['port_composition']['summary_sha256'] = sha256_file(composition / 'summary.json')

    update_summary(composition, bind_composition)
    update_summary(traffic_class, bind_traffic_class)


@pytest.mark.parametrize(('change', 'message'), [
    ('prefixes', 'historical selected Prefixes'),
    ('native_rows', 'native membership row count'),
    ('historical_hash_flag', 'historical membership verification'),
    ('historical_ids_flag', 'historical membership verification'),
    ('frequencies', 'packet_count frequencies differ'),
    ('canonical', 'flows: checksum mismatch'),
    ('ks_summary', 'flow_size_ks summary SHA-256 differs from the Phase 1 input'),
])
def test_saved_selection_rejects_inconsistent_evidence(tmp_path, capsys, change, message):
    inputs = build_inputs(tmp_path, 'fixture', selection_run='flow-count-fixture')
    root, ks, _, _ = inputs
    (root / 'results/fixture/flow-count-fixture').rename(tmp_path / 'unavailable')
    if change == 'frequencies':
        frequencies = ks / 'frequencies.csv'
        original = frequencies.read_text()
        changed = original.replace(f'{B},1,', f'{B},100,', 1)
        assert original != changed
        frequencies.write_text(changed)
        update_summary(ks, lambda s: s['files'][frequencies.name].update(sha256=sha256_file(frequencies)))
        _rebind_selection_bundle(inputs)
    elif change == 'canonical':
        canonical = next(root.glob('data/**/flows.csv'))
        canonical.write_text(canonical.read_text().replace('55000', '55100', 1))
    elif change == 'ks_summary':
        update_summary(ks, lambda s: s.update(note='not the bound KS bundle'))
    else:
        def update_history(selection):
            if change == 'prefixes':
                selection['selected_prefixes'].reverse()
            elif change == 'native_rows':
                selection['native_membership_rows'] += 1
            elif change == 'historical_ids_flag':
                selection['membership_flow_ids_match'] = False
            else:
                selection['membership_content_hash_verified'] = False
        update_summary(ks, lambda s: update_history(s['provenance']['selection_run']))
        _rebind_selection_bundle(inputs, update_history)
    output = tmp_path / 'rejected'
    assert aggregate(inputs, output, '--use-saved-selection') == 1
    assert message in capsys.readouterr().err
    assert not output.exists()


def port_aggregate(inputs, output, *options):
    root, ks, _, _ = inputs
    return port_main(['aggregate', '--root', str(root), '--dataset', 'fixture', '--selection-method', 'flow_count',
                      '--ks-bundle', str(ks), '--class-rule', str(ROOT / 'configs/traffic-classes.yaml'),
                      '--output', str(output), *options])


def test_changed_selection_manifest_reuses_verified_ledgers(tmp_path, capsys):
    inputs = build_inputs(tmp_path, 'fixture', 'flow_count', selection_run='flow-count-fixture',
                          with_content_hash=False)
    root, ks, _, _ = inputs
    direct_port, direct_sizes = tmp_path / 'direct-port', tmp_path / 'direct-sizes'
    assert port_aggregate(inputs, direct_port) == 0
    direct_classes = tc.export(tc.classify(direct_port, ks), tmp_path / 'direct-classes')
    assert aggregate((root, ks, direct_port, direct_classes), direct_sizes) == 0

    selection_dir = root / 'results/fixture/flow-count-fixture'
    manifest = selection_dir / 'run_manifest.json'
    old_sha256 = sha256_file(manifest)
    manifest.write_text(manifest.read_text() + '\n')
    current_sha256 = sha256_file(manifest)
    immutable = {path: sha256_file(path) for path in (*selection_dir.iterdir(), *ks.iterdir())}
    reused_port, reused_sizes = tmp_path / 'reused-port', tmp_path / 'reused-sizes'
    assert port_aggregate(inputs, reused_port) == 1
    assert 'selection_run.manifest_sha256 differs' in capsys.readouterr().err
    assert port_aggregate(inputs, reused_port, '--use-saved-selection', '--skip-content-hash') == 1
    assert 'requires content hash verification' in capsys.readouterr().err
    assert not reused_port.exists()
    assert port_aggregate(inputs, reused_port, '--use-saved-selection') == 0
    reused_classes = tc.export(tc.classify(reused_port, ks), tmp_path / 'reused-classes')
    reused_inputs = root, ks, reused_port, reused_classes
    assert aggregate(reused_inputs, reused_sizes) == 1
    assert 'selection_run.manifest_sha256 differs' in capsys.readouterr().err
    assert not reused_sizes.exists()
    assert aggregate(reused_inputs, reused_sizes, '--use-saved-selection', '--chunksize', '2') == 0

    for direct, reused in ((direct_port, reused_port), (direct_sizes, reused_sizes)):
        original = json.loads((direct / 'summary.json').read_text())
        result = json.loads((reused / 'summary.json').read_text())
        assert result['provenance']['selection_run'] == original['provenance']['selection_run']
        reuse = result['provenance']['selection_reuse']
        assert reuse['reason'] == 'selection_manifest_sha256_mismatch_with_identical_ledgers'
        assert reuse['original_manifest_missing'] is False
        assert reuse['saved_manifest_sha256'] == old_sha256
        assert reuse['current_manifest_sha256'] == current_sha256
        assert reuse['prefixes_sha256_match'] and reuse['flow_prefix_membership_sha256_match']
        assert reuse['original_membership_content_hash_verified'] and reuse['original_membership_flow_ids_compared']
        for name in result['files']:
            assert (reused / name).read_bytes() == (direct / name).read_bytes()
    port_summary = json.loads((reused_port / 'summary.json').read_text())
    assert port_summary['ks_consistency']['ks_bundle']['input_hashes_match'] is False
    assert immutable == {path: sha256_file(path) for path in immutable}
    report = tmp_path / 'reused-report'
    assert main(['render', '--input', str(reused_sizes), '--output', str(report)]) == 0
    assert dashboard_data(report)['methods'][0]['selectionReuse'] == reuse


@pytest.mark.parametrize('ledger', ['prefixes', 'flow_prefix_membership'])
@pytest.mark.parametrize('update_manifest', [False, True])
def test_saved_selection_flag_rejects_changed_ledgers(tmp_path, capsys, ledger, update_manifest):
    inputs = build_inputs(tmp_path, 'fixture', selection_run='flow-count-fixture')
    selection = inputs[0] / 'results/fixture/flow-count-fixture'
    artifact = selection / f'{ledger}.csv'
    # Change the file bytes while retaining the same populations and order.
    artifact.write_text(artifact.read_text() + '\n')
    if update_manifest:
        manifest = selection / 'run_manifest.json'
        data = json.loads(manifest.read_text())
        data['artifacts'][ledger]['sha256'] = sha256_file(artifact)
        manifest.write_text(json.dumps(data))
        message = f'selection_run.{ledger}_sha256 differs'
    else:
        message = f'selection run {ledger}: sha256 mismatch'

    port_output, size_output = tmp_path / 'rejected-port', tmp_path / 'rejected-sizes'
    assert port_aggregate(inputs, port_output, '--use-saved-selection') == 1
    assert message in capsys.readouterr().err
    assert aggregate(inputs, size_output, '--use-saved-selection') == 1
    assert message in capsys.readouterr().err
    assert not port_output.exists() and not size_output.exists()


@pytest.mark.parametrize('dangling_path', ['manifest', 'selection_directory'])
def test_saved_selection_does_not_treat_a_broken_symlink_as_absent(tmp_path, capsys, dangling_path):
    inputs = build_inputs(tmp_path, 'fixture', selection_run='flow-count-fixture')
    selection_dir = inputs[0] / 'results/fixture/flow-count-fixture'
    if dangling_path == 'manifest':
        manifest = selection_dir / 'run_manifest.json'
        manifest.rename(tmp_path / 'original_manifest.json')
        manifest.symlink_to(tmp_path / 'missing.json')
    else:
        selection_dir.rename(tmp_path / 'original_selection')
        selection_dir.symlink_to(tmp_path / 'missing_directory', target_is_directory=True)
    output = tmp_path / 'rejected'
    assert aggregate(inputs, output, '--use-saved-selection') == 1
    assert 'selection run manifest unreadable' in capsys.readouterr().err
    assert not output.exists()


def dashboard_data(report):
    html = (report / 'index.html').read_text()
    embedded = re.search(r'<script id="phase2-data" type="application/json">(.*?)</script>', html, re.S)
    assert embedded, 'dashboard data should be embedded for offline use'
    return json.loads(embedded[1])


@pytest.mark.parametrize(('name', 'predicate', 'field', 'value', 'error'), [
    ('class_frequencies.csv', lambda r: r['prefix'] == B, 'frequency', '9999', 'class flow or packet counts'),
    ('class_size_stats.csv', lambda r: r['prefix'] == B and r['ks_distance'], 'x_star', '99', 'class KS'),
    ('composition_adjusted_ks.csv', lambda r: r['prefix'] == B, 'flows', '9999', 'Prefix flow or packet counts'),
    ('composition_adjusted_ks.csv', lambda r: r['prefix'] == B, 'exact_adjusted', '0', 'adjusted KS'),
    ('composition_adjusted_ks.csv', lambda r: r['prefix'] == B, 'x_composition', '99', 'composition KS'),
    ('composition_adjusted_ks.csv', lambda r: r['prefix'] == B, 'exact_original', '1/0', 'original KS'),
    ('composition_adjusted_ks.csv', lambda r: r['prefix'] == B, 'delta_d', '0.99', 'delta_d'),
    ('composition_adjusted_ks.csv', lambda r: r['prefix'] == B, 'delta_d', '0.99', 'sha256 mismatch'),
])
def test_render_validates_noninitial_prefixes(tmp_path, capsys, name, predicate, field, value, error):
    inputs = build_inputs(tmp_path, 'fixture')
    output = tmp_path / 'phase2'
    assert aggregate(inputs, output) == 0
    path = output / name
    content = rows(path)
    row = next(r for r in content if predicate(r))
    assert row[field] != value
    row[field] = value
    with path.open('w', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=content[0].keys())
        writer.writeheader()
        writer.writerows(content)
    if error != 'sha256 mismatch':
        update_summary(output, lambda s: s['files'][name].update(sha256=sha256_file(path)))
    rendered = tmp_path / 'report'
    assert main(['render', '--input', str(output), '--prefix', A, '--output', str(rendered)]) == 1
    assert error in capsys.readouterr().err
    assert not rendered.exists()


def test_render_rejects_a_canonical_hash_contradicting_saved_provenance(tmp_path, capsys):
    inputs = build_inputs(tmp_path, 'fixture')
    bundle, report = tmp_path / 'phase2', tmp_path / 'report'
    assert aggregate(inputs, bundle) == 0
    update_summary(bundle, lambda s: s.update(canonical_flows_sha256='0' * 64))
    assert main(['render', '--input', str(bundle), '--output', str(report)]) == 1
    assert 'inconsistent saved canonical or selection provenance' in capsys.readouterr().err
    assert not report.exists()


def test_render_huge_adjusted_masses_and_a_single_flow(tmp_path):
    from mawi_global_analysis.traffic_class_size import analysis
    from mawi_global_analysis.traffic_class_size.metrics import mixture_frequencies, pooled

    inputs = build_inputs(tmp_path, 'fixture')
    bundle = tmp_path / 'phase2'
    assert aggregate(inputs, bundle) == 0
    overall = {'web': {1: 10**25 + 7, 11: 1}, 'dns': {2: 10**25 + 23, 17: 3}}
    # Both Overall class counts are large and coprime; LCM expansion must
    # remain in Python. A and B are distinct cases with two flows and one.
    observed = {A: {'web': {11: 1}, 'dns': {17: 1}}, B: {'dns': {17: 1}}}
    assert max(mixture_frequencies(overall, {'web': 1, 'dns': 1}).values()) > 2**53
    prefix_order = (A, B)
    summary = json.loads((bundle / 'summary.json').read_text())
    order = summary['class_rule']['order']
    ids = ('fixture', 'baseline', None, 'volume')
    observed = {p: {c: sizes.get(c, {}) for c in order} for p, sizes in observed.items()}
    overall = {c: overall.get(c, {}) for c in order}

    def population(table):
        return ks_analysis.Population(sum(table.values()), sum(x * n for x, n in table.items()), 0, table)

    populations = {p: {c: population(table) for c, table in sizes.items()}
                   for p, sizes in {ks_analysis.OVERALL: overall, **observed}.items()}
    whole = pooled(overall)
    results = []
    for p in prefix_order:
        freq = pooled(observed[p])
        results.append(ks_analysis.PrefixResult(p, int(p.split('/')[-1]), population(freq),
                                               ks_analysis.ks_exact(whole, freq)))
    result = ks_analysis.AnalysisResult('fixture', 'baseline', population(whole), results, {}, {})
    saved = {r[0]: dict(zip(ks_analysis.STATS_COLUMNS, r)) for r in ks_analysis.stats_rows(result)}
    seq = [(ks_analysis.OVERALL, overall), *observed.items()]
    exports = {
        'class_frequencies.csv': (analysis.FREQUENCIES, (
            (*ids, p, c, size, count) for p, sizes in seq for c, table in sizes.items() for size, count in table.items())),
        'class_size_stats.csv': (analysis.CLASS_STATS, analysis._class_stats(ids, populations)),
        'composition_adjusted_ks.csv': (analysis.PREFIX_STATS, analysis._prefix_stats(ids, result, saved, populations)),
    }
    for filename, (columns, values) in exports.items():
        path = bundle / filename
        count = pc._write_csv(path, columns, values)
        summary['files'][filename] = {'sha256': sha256_file(path), 'row_count': count}
    summary['selected_prefixes'] = list(prefix_order)
    (bundle / 'summary.json').write_text(json.dumps(summary))
    report = tmp_path / 'report'
    assert main(['render', '--input', str(bundle), '--prefix', B, '--output', str(report)]) == 0
    data = dashboard_data(report)
    web = next(i for i, c in enumerate(data['classes']) if c['name'] == 'web')
    assert data['overall']['frequencies'][web] == [[1, str(10**25 + 7)], [11, 1]]
    a, b = data['methods'][0]['prefixes']
    expected = mixture_frequencies(overall, {'web': 1, 'dns': 1})
    probabilities = [float(Fraction(sum(v for k, v in expected.items() if k <= x), sum(expected.values())))
                     for x in sorted(expected)]
    assert a['adjusted'] == probabilities
    assert all(isinstance(y, float) and 0 < y <= 1 for y in probabilities)
    assert b['flows'] == 1 and data['initial']['prefix'] == B


def test_web12_v3_unequal_class_sizes(tmp_path):
    # A contains TCP Web and DNS. Both UDP/443 flows are outside A.
    flows = [
        ('192.0.2.1', 55000, '203.0.113.1', 80, 6, 1, None),
        ('192.0.2.2', 55000, '203.0.113.1', 53, 17, 2, None),
        ('198.51.100.1', 55000, '203.0.113.1', 443, 17, 5, None),
        ('198.51.100.2', 55000, '203.0.113.1', 443, 17, 5, None),
    ]
    root, _, _ = _save_run(tmp_path / 'source', 'fixture', flows, (A,))
    ks = ks_analysis.export_results(ks_analysis.analyze_run(root, 'fixture', 'baseline'), tmp_path / 'ks')
    for tag, config in [('old', 'traffic-classes-web13.yaml'), ('new', 'traffic-classes.yaml')]:
        comp, _ = pc.run_bundle(root, 'fixture', None, tmp_path / f'pc-{tag}', selection_method='volume',
                                ks_bundle=ks, class_rule_path=ROOT / 'configs' / config)
        classes = tc.export(tc.classify(comp, ks), tmp_path / f'tc-{tag}')
        sizes = tmp_path / tag
        assert aggregate((root, ks, comp, classes), sizes) == 0
        result, = rows(sizes / 'composition_adjusted_ks.csv')
        assert (result['prefix'], result['flows'], result['exact_original']) == (A, '2', '1/2')
        assert result['exact_adjusted'] == ('0' if tag == 'old' else '1/3')
        stats = rows(sizes / 'class_size_stats.csv')
        for prefix, total in [('overall_ipv4', 4), (A, 2)]:
            group = [r for r in stats if r['prefix'] == prefix]
            assert sum(int(r['flows']) for r in group) == total
            assert sum(float(r['flow_share']) for r in group) == pytest.approx(1)
    assert {int(r['packet_count']): int(r['frequency']) for r in rows(sizes / 'class_frequencies.csv')
            if r['prefix'] == 'overall_ipv4' and r['traffic_class'] == 'web'} == {1: 1, 5: 2}
    out = tmp_path / 'report'
    assert main(['render', '--input', str(sizes), '--output', str(out)]) == 0
    prefix = dashboard_data(out)['methods'][0]['prefixes'][0]
    assert prefix['adjusted'] == pytest.approx([1 / 6, 2 / 3, 1])
