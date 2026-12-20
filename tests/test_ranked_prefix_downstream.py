"""Fixture integration across both ranked modes and deployed analysis entry points."""
import json
from pathlib import Path

import pytest

from mawi_global_analysis.flow_size_ks import analysis as ks
from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.port_composition import analysis as pc
from mawi_global_analysis.ranked_prefix_selection.run import DEFAULT_RUNS, run_ranked_selections
from mawi_global_analysis.traffic_class import analysis as tc
from mawi_global_analysis.traffic_class.dashboard import render_all
from mawi_global_analysis.traffic_class_size import analysis as size
from mawi_global_analysis.traffic_class_size.comparison import compare_class
from mawi_global_analysis.traffic_class_size.report import render_report
from test_flow_size_ks import build_ranked_baseline, font  # noqa: F401
from test_port_composition import _selection_run
from test_ranked_prefix_validation import make_canonical, population_rows

RULE = Path(__file__).resolve().parents[1] / 'configs/traffic-classes.yaml'
METHODS = ('volume', 'flow_count', 'top24_flow', 'top24_packet')


def _bundles(root, dataset, *, legacy_methods):
    rows = population_rows()
    for i, row in enumerate(rows):
        row['dst_port'] = (443, 80, 53)[i % 3]
    flows = build_ranked_baseline(root, dataset, rows)
    paths = run_ranked_selections(root, dataset, {k: DEFAULT_RUNS[k] for k in ('flow', 'packet')}, flows, chunksize=7)
    selections = {f'top24_{mode}': path.parent.name for mode, path in paths.items()}
    if legacy_methods:
        name = 'two-stage-fixture'
        _selection_run(root, name=name, dataset=dataset, prefixes=('10.0.1.0/24',),
                       flow_specs=[(r['src_ip'], r['dst_port'], r['dst_ip']) for r in rows], flow_id_prefix='')
        selections = {'volume': None, 'flow_count': name, **selections}
    output = {}
    for method, selection in selections.items():
        ks_dir = ks.export_results(ks.analyze_run(root, dataset, 'baseline', selection_run=selection),
                                   root / f'ks-{method}')
        comp, result = pc.run_bundle(root, dataset, None, root / f'pc-{method}',
                                     selection_method=method, ks_bundle=ks_dir, class_rule_path=RULE)
        classified = tc.export(tc.classify(comp, ks_dir), root / f'tc-{method}')
        sizes = size.run_bundle(root, ks_dir, comp, classified, root / f'size-{method}')
        assert len(tc.load_bundle(classified)['order']) == 12
        assert result.rule_record['sha256']
        assert json.loads((comp/'summary.json').read_text())['schema_version'] == pc.V3_SCHEMA
        output[method] = (classified, comp, sizes)
    return output


def test_two_ranked_modes_and_existing_methods_render_and_compare(tmp_path, font):
    mawi = tmp_path/'mawi'
    caida = tmp_path/'caida'
    mawi.mkdir()
    caida.mkdir()
    bundles = _bundles(mawi, '202604081400', legacy_methods=True)
    remote = _bundles(caida, 'caida-20240718-1900-15m', legacy_methods=False)
    phase1 = render_all([b[0] for b in bundles.values()], tmp_path/'phase1',
                        compositions=[b[1] for b in reversed(bundles.values())], font=font, dpi=80)
    html = (phase1/'dashboard.html').read_text()
    scatter = json.loads(html.split('const DATA = ', 1)[1].split(';\n', 1)[0])
    details = json.loads(html.split('id="port-detail-data" type="application/json">')[1].split('</script>')[0])
    assert scatter['methods'] == details['methods'] == list(METHODS)
    assert details['classes'] == list(tc.load_rule()[0].order)
    assert 'quic' not in details['classes']
    assert scatter['methodLabels'] == details['methodLabels']
    assert len(scatter['points']) == 62
    assert len(details['targets']) == 63
    for method in METHODS:
        for kind in ('heatmap', 'stacked'):
            assert f'data-figure="{kind}_{method}"' in html
            assert (phase1/f'{kind}_{method}.pdf').is_file()
    with pytest.raises(ValueError, match='one to five'):
        render_all([bundles['volume'][0]] * 6, tmp_path/'six')

    shared = '10.0.1.0/24'
    phase2 = render_report([b[2] for b in bundles.values()], tmp_path/'phase2',
                           method='top24_packet', prefix=shared, traffic_class='web', font=font)
    html2 = (phase2/'index.html').read_text()
    assert all(method in html2 for method in METHODS)
    from test_traffic_class_size import dashboard_data
    assert [c['name'] for c in dashboard_data(phase2)['classes']] == details['classes']
    assert html2.count(shared) > 1
    for method in ('top24_flow', 'top24_packet'):
        comparison = compare_class([bundles[method][2], remote[method][2]], tmp_path/f'compare-{method}',
                                   traffic_class='web', font=font)
        summary = json.loads((comparison/'run_manifest.json').read_text())
        assert summary['selection_method'] == method
        assert {item['dataset_id'] for item in summary['inputs']} == {'202604081400', 'caida-20240718-1900-15m'}


def test_ranked_ks_binds_canonical_input_even_when_native_edges_match(tmp_path):
    dataset = 'fixture'
    baseline = build_ranked_baseline(tmp_path, dataset)
    alternate = tmp_path/'alternate'
    rows = population_rows()
    rows[-1].update(packet_count=999)
    flows = make_canonical(alternate, dataset, rows)
    assert sha256_file(baseline) != sha256_file(flows)
    path = run_ranked_selections(tmp_path, dataset, {'flow': 'top-flow'}, flows)['flow']
    with pytest.raises(ValueError, match='main run canonical CSV'):
        ks.analyze_run(tmp_path, dataset, 'baseline', selection_run=path.parent.name)


def test_legacy_ks_bundle_cannot_be_relabelled_as_ranked(tmp_path):
    build_ranked_baseline(tmp_path, 'fixture')
    old_ks = ks.export_results(ks.analyze_run(tmp_path, 'fixture', 'baseline'), tmp_path/'old-ks')
    with pytest.raises(ValueError, match='requires a ranked /24 selection run'):
        pc.analyze(tmp_path, 'fixture', None, selection_method='top24_flow', ks_bundle=old_ks)


@pytest.mark.parametrize('change', ['old_schema', 'wrong_mode', 'resigned_wrong_mode'])
def test_saved_ks_reuse_rejects_relabelled_ranked_manifest(tmp_path, change):
    from ipaddress import IPv4Network

    from mawi_global_analysis.ranked_prefix_selection.ranking import selection_hash

    flows = build_ranked_baseline(tmp_path, 'fixture')
    path = run_ranked_selections(tmp_path, 'fixture', {'flow': 'chosen'}, flows)['flow']
    old_ks = ks.export_results(ks.analyze_run(tmp_path, 'fixture', 'baseline', selection_run='chosen'),
                               tmp_path/'saved-ks')
    manifest = json.loads(path.read_text())
    if change == 'old_schema':
        manifest['schema_version'] = 'aguri-two-stage-run-v1'
    else:
        selected = manifest['selection']
        selected['mode'] = 'packet'
        if change == 'resigned_wrong_mode':
            selected['sha256'] = selection_hash(
                'packet', (int(IPv4Network(p).network_address) for p in selected['prefixes']))
    path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match='ranked selection (mode or rank checksum|identity) differs'):
        pc.analyze(tmp_path, 'fixture', None, selection_method='top24_flow', ks_bundle=old_ks,
                   use_saved_selection=True)


def test_web12_rerun(tmp_path, monkeypatch, font):
    from argparse import Namespace
    monkeypatch.syspath_prepend(str(RULE.parents[1] / 'scripts'))
    import rerun_web12 as runner

    dataset = '202604081400'
    _bundles(tmp_path, dataset, legacy_methods=True)
    paths = {method: tmp_path / f'ks-{method}' for method in METHODS}
    monkeypatch.setattr(runner, 'BASE', 'baseline')
    monkeypatch.setattr(runner, 'FLOW', 'two-stage-fixture')
    for method in METHODS[2:]:
        name = pc.read_ks_bundle(paths[method])['selection_run']
        paths[method] = paths[method].rename(tmp_path / f'flow-size-ks-{name}')
    flows = ks._input_paths(tmp_path, dataset, 'baseline')['flows']
    digest = sha256_file(flows)
    path = paths['volume']
    old, _ = pc.run_bundle(tmp_path, dataset, None, tmp_path / 'old', selection_method='volume',
                           ks_bundle=path, class_rule_path=RULE.with_name('traffic-classes-web13.yaml'))
    classes = tc.export(tc.classify(old, path), tmp_path / 'old-classes')
    sizes = size.run_bundle(tmp_path, path, old, classes, tmp_path / 'old-sizes')
    previous = dict(path=str(sizes), summary_sha256=sha256_file(sizes / 'summary.json'))
    manifest = tmp_path / 'results' / dataset / 'top24-service-port-v3/size-report/summary.json'
    manifest.parent.mkdir(parents=True)
    manifest.write_text(json.dumps(dict(canonical_flows_sha256=digest, inputs=dict(volume=previous))))
    out = tmp_path / 'results' / dataset / 'top24-service-port-v3-web12'
    args = Namespace(check_only=True, resume=False, with_byte=False)
    runner.execute(tmp_path, dataset, flows, paths, out, args)
    assert not out.exists()
    args.check_only = False
    runner.execute(tmp_path, dataset, flows, paths, out, args)
    args.resume = True
    runner.execute(tmp_path, dataset, flows, paths, out, args)
    from test_traffic_class_size import dashboard_data

    extended = out.with_name(out.name + '-byte')
    args = Namespace(check_only=True, resume=False, with_byte=True, rebuild=[])
    before = {p: sha256_file(p) for p in out.rglob('*') if p.is_file()}
    runner.execute(tmp_path, dataset, flows, paths, extended, args)
    assert not extended.exists() and not (out.parent / 'top24-byte-n30').exists()
    args.check_only = False
    runner.execute(tmp_path, dataset, flows, paths, extended, args)
    args.resume = True
    runner.execute(tmp_path, dataset, flows, paths, extended, args)
    assert before == {p: sha256_file(p) for p in out.rglob('*') if p.is_file()}
    assert not (extended / 'volume').exists()
    html = (extended / 'figures/dashboard.html').read_text()
    scatter = json.loads(html.split('const DATA = ', 1)[1].split(';\n', 1)[0])
    details = json.loads(html.split('id="port-detail-data" type="application/json">')[1].split('</script>')[0])
    assert scatter['methods'] == details['methods'] == [*METHODS, 'top24_byte']
    assert scatter['methodLabels'][-1] == 'バイト数上位 /24'
    assert len(scatter['points']) == 92 and len(details['targets']) == 93
    data = dashboard_data(extended / 'size-report')
    assert [m['name'] for m in data['methods']] == [*METHODS, 'top24_byte']
    assert len(data['methods'][-1]['prefixes']) == 30
    assert data['methods'][:-1] == dashboard_data(out / 'size-report')['methods']
    for name in ('selection_method_stats.csv', 'selection_method_changes.csv'):
        assert (extended / 'size-report' / name).read_bytes().startswith((out / 'size-report' / name).read_bytes())
    byte_ks = out.parent / 'flow-size-ks-top24-byte-n30'
    with pytest.raises(ValueError, match='ranked selection run mode'):
        pc.analyze(tmp_path, dataset, None, selection_method='top24_packet', ks_bundle=byte_ks)
    (out / 'volume/sizes/class_frequencies.csv').write_text('broken')
    with pytest.raises(ValueError, match='--rebuild volume'):
        runner.execute(tmp_path, dataset, flows, paths, extended, args)
    args.rebuild = ['volume']
    rebuilt = tmp_path / 'rebuild-one'
    runner.execute(tmp_path, dataset, flows, paths, rebuilt, args)
    assert (rebuilt / 'volume/sizes/summary.json').is_file()
    assert not (rebuilt / 'top24_packet').exists()
    assert (out / 'volume/sizes/class_frequencies.csv').read_text() == 'broken'
    args.with_byte = False
    with pytest.raises(ValueError, match='sha256'):
        runner.execute(tmp_path, dataset, flows, paths, out, args)
