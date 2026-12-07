"""Synthetic saved artifacts only: these tests do not validate real MAWI data."""
from __future__ import annotations

from fractions import Fraction
import hashlib
import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from mawi_global_analysis.config import load_config
from mawi_global_analysis.flow_size_ks import analysis, metrics
from mawi_global_analysis.flow_stage import FLOW_COLUMNS, FLOW_SCHEMA_VERSION
from mawi_global_analysis.hashing import flow_fingerprint, flow_generation_config, sha256_file
from mawi_global_analysis.membership import build_membership
from mawi_global_analysis.prefix import build_corrected_prefix_ledger

ROOT = Path(__file__).resolve().parents[1]
P26, P25, EMPTY = '192.0.2.0/26', '198.51.100.0/25', '198.18.0.7/32'


# ---------------------------------------------------------------- metrics

def _brute_force(left: dict[int, int], right: dict[int, int]) -> tuple[Fraction, int]:
    a = np.repeat(list(left), list(left.values()))
    b = np.repeat(list(right), list(right.values()))
    best, where = Fraction(-1), None
    for x in sorted(set(left) | set(right)):
        diff = abs(Fraction(int((a <= x).sum()), len(a)) - Fraction(int((b <= x).sum()), len(b)))
        if diff > best:
            best, where = diff, x
    return best, where


def test_exact_ks_matches_brute_force_and_independent_numpy():
    rng = np.random.default_rng(20260408)
    for _ in range(300):
        tables = []
        for _side in range(2):
            sizes = rng.choice(np.arange(1, 40), size=int(rng.integers(1, 12)), replace=False)
            tables.append({int(s): int(rng.integers(1, 50)) for s in sizes})
        result = metrics.ks_exact(*tables)
        expected, where = _brute_force(*tables)
        assert result.distance == expected
        assert result.x_star == where
        assert abs(metrics.ks_numpy(*tables) - float(expected)) < 1e-12
        assert abs(result.left_cdf - result.right_cdf) == result.distance


def test_ks_boundaries_and_validation():
    same = metrics.ks_exact({1: 3, 5: 1}, {1: 6, 5: 2})
    assert same.distance == 0 and same.x_star == 1
    disjoint = metrics.ks_exact({1: 4}, {7: 2})
    assert disjoint.distance == 1 and disjoint.x_star == 1
    assert metrics.ks_exact({1: 1, 3: 1}, {2: 1}).distance == Fraction(1, 2)
    for bad in ({}, {0: 1}, {1: 0}, {1.5: 1}, {True: 1}):
        with pytest.raises(ValueError):
            metrics.ks_exact(bad, {1: 1})


# ---------------------------------------------------------------- saved run

@pytest.fixture
def saved(tmp_path):
    root = tmp_path / 'source'
    run = root / 'results/fixture/baseline'
    cache = root / 'data/fixture/processed/flows/cache'
    run.mkdir(parents=True)
    cache.mkdir(parents=True)
    text = (ROOT / 'configs/baseline.yaml').read_text()
    cfg = load_config(ROOT / 'configs/baseline.yaml')
    ledger = build_corrected_prefix_ledger(pd.DataFrame({
        'src_prefix': [P26, '192.0.2.64/26', P25, EMPTY],
        'dst_prefix': ['*', '*', '*', '203.0.112.0/23']}), cfg)
    endpoints = [('192.0.2.1', '203.0.113.1'), ('203.0.113.1', '192.0.2.200'),
                 ('192.0.2.2', '198.51.100.2'), ('198.51.100.3', '198.51.100.4'),
                 ('203.0.113.2', '203.0.113.3'), ('2001:db8::1', '2001:db8::2')]
    rows = []
    for i, ((src, dst), packets) in enumerate(zip(endpoints, [1, 2, 10, 4, 100, 9])):
        row = dict.fromkeys(FLOW_COLUMNS, 0)
        row.update(flow_id=f'f{i}', ip_version=6 if ':' in src else 4, src_ip=src, dst_ip=dst,
                   packet_count=packets, packets_from_src=packets, packets_from_dst=0,
                   protocol=17 if i == 3 else 6, byte_count=packets * 100 + i,
                   frame_byte_count=packets * 100 + i)
        rows.append(row)
    flows = pd.DataFrame(rows, columns=FLOW_COLUMNS)
    tables = {'flows': (cache / 'flows.csv', flows), 'prefixes': (run / 'prefixes.csv', ledger),
              'flow_prefix_membership': (run / 'flow_prefix_membership.csv', build_membership(flows, ledger))}
    artifacts = {}
    for name, (path, frame) in tables.items():
        frame.to_csv(path, index=False)
        artifacts[name] = {'path': str(path.relative_to(root)), 'row_count': len(frame)}
    sha = 'a' * 64
    fp = flow_fingerprint(sha, cfg, FLOW_SCHEMA_VERSION)
    fm = cache / 'flow_manifest.json'
    fm.write_text(json.dumps(dict(input_sha256=sha, fingerprint=fp, row_count=len(flows),
                                  flow_config=flow_generation_config(cfg), schema_version=FLOW_SCHEMA_VERSION)))
    manifest = dict(status='success', dataset_id='fixture', evidence_level='synthetic_fixture',
                    input={'sha256': sha}, config={'text': text, 'hash': hashlib.sha256(text.encode()).hexdigest()},
                    artifacts=artifacts, cache={'flows': {'fingerprint': fp, 'manifest_path': str(fm.relative_to(root))}})
    (run / 'run_manifest.json').write_text(json.dumps(manifest))
    return root, run / 'run_manifest.json', tables


def _rewrite(saved, name, frame):
    path, _ = saved[2][name]
    frame.to_csv(path, index=False)
    manifest = json.loads(saved[1].read_text())
    manifest['artifacts'][name]['row_count'] = len(frame)
    saved[1].write_text(json.dumps(manifest))


def _analyze(saved, **kwargs):
    return analysis.analyze_run(saved[0], 'fixture', 'baseline', chunksize=kwargs.pop('chunksize', 2), **kwargs)


def test_native_populations_overall_and_exact_ks(saved):
    result = _analyze(saved)
    assert result.overall.frequencies == {1: 1, 2: 1, 10: 1, 4: 1, 100: 1}
    assert (result.overall.flow_count, result.overall.packet_total) == (5, 117)
    assert result.overall.byte_total == sum(p * 100 + i for i, p in enumerate([1, 2, 10, 4, 100]))
    assert result.audit['ipv6_flows_excluded'] == 1
    by_prefix = {item.prefix: item for item in result.prefixes}
    assert set(by_prefix) == {P26, '192.0.2.64/26', P25, EMPTY}
    # Native /26 only: f1 (192.0.2.200) is inside the /24 but outside both /26s.
    assert by_prefix[P26].population.frequencies == {1: 1, 10: 1}
    assert by_prefix[P26].ks.distance == Fraction(3, 10) and by_prefix[P26].ks.x_star == 1
    assert by_prefix[P25].population.frequencies == {10: 1, 4: 1}
    assert by_prefix[P25].ks.distance == Fraction(2, 5) and by_prefix[P25].ks.x_star == 2
    assert by_prefix[P25].population.byte_total == 1002 + 403
    assert by_prefix[EMPTY].population.flow_count == 0 and by_prefix[EMPTY].ks is None


def test_chunk_size_does_not_change_results(saved):
    small, large = _analyze(saved, chunksize=1), _analyze(saved, chunksize=1000)
    assert small.overall == large.overall
    assert [(p.prefix, p.population, p.ks) for p in small.prefixes] == \
           [(p.prefix, p.population, p.ks) for p in large.prefixes]


@pytest.mark.parametrize('corrupt', ['drop', 'swap', 'unknown'])
def test_saved_native_membership_must_match_endpoints(saved, corrupt):
    membership = saved[2]['flow_prefix_membership'][1].copy()
    native = membership.index[(membership.analysis_scope == 'native')
                              & (membership.analysis_prefix == P26)]
    if corrupt == 'drop':
        membership = membership.drop(native[0])
    elif corrupt == 'swap':
        membership.loc[native[0], 'flow_id'] = 'f4'
    else:
        membership.loc[native[0], 'analysis_prefix'] = '203.0.113.0/24'
    _rewrite(saved, 'flow_prefix_membership', membership)
    with pytest.raises(ValueError, match='membership'):
        _analyze(saved)


@pytest.mark.parametrize('column,value,message', [
    ('protocol', 1, 'TCP'), ('packet_count', 0, 'packet_count'), ('src_ip', '192.0.2.300', 'IPv4')])
def test_invalid_flows_stop(saved, column, value, message):
    flows = saved[2]['flows'][1].copy().astype(object)
    flows.loc[4, column] = value
    _rewrite(saved, 'flows', flows)
    with pytest.raises(ValueError, match=message):
        _analyze(saved)


def test_export_is_new_directory_with_bound_files(saved, tmp_path):
    out = analysis.export_results(_analyze(saved), tmp_path / 'bundle')
    summary = json.loads((out / 'summary.json').read_text())
    assert summary['schema_version'] == analysis.SCHEMA
    for name, record in summary['files'].items():
        assert sha256_file(out / name) == record['sha256']
    stats = pd.read_csv(out / 'prefix_stats.csv', dtype=str, keep_default_na=False)
    row = stats.set_index('prefix').loc[P25]
    assert (row.ks_numerator, row.ks_denominator, row.x_star) == ('2', '5', '2')
    assert row.overall_cdf_at_x_star == '2/5' and row.prefix_cdf_at_x_star == '0/1'
    with pytest.raises(FileExistsError):
        analysis.export_results(_analyze(saved), out)
    assert sorted(p.name for p in tmp_path.iterdir()) == ['bundle', 'source']


# ---------------------------------------------------------------- figures

@pytest.fixture
def bundle(saved, tmp_path):
    return analysis.export_results(_analyze(saved), tmp_path / 'bundle')


@pytest.fixture
def font():
    from mawi_global_analysis.flow_size_ks.figure import resolve_font
    try:
        return resolve_font()
    except RuntimeError:
        pytest.skip('no Japanese font available to matplotlib')


def test_bundle_tampering_is_detected(bundle):
    from mawi_global_analysis.flow_size_ks.figure import load_bundle
    path = bundle / 'prefix_stats.csv'
    path.write_text(path.read_text().replace(',2,5,2,', ',1,5,2,'))
    with pytest.raises(ValueError, match='checksum'):
        load_bundle(bundle)
    summary = json.loads((bundle / 'summary.json').read_text())
    summary['files']['prefix_stats.csv']['sha256'] = sha256_file(path)
    (bundle / 'summary.json').write_text(json.dumps(summary))
    with pytest.raises(ValueError, match='KS'):
        load_bundle(bundle)


@pytest.mark.parametrize('key,expected', [
    ('ks', [P25, P26, '192.0.2.64/26', EMPTY]),
    ('packets', [P25, P26, '192.0.2.64/26', EMPTY]),
    ('bytes', [P25, P26, '192.0.2.64/26', EMPTY]),
    ('flows', [P26, P25, '192.0.2.64/26', EMPTY]),  # equal counts: network address order
])
def test_panels_follow_sort_key_and_draw_exact_ecdf(bundle, font, key, expected):
    import matplotlib.pyplot as plt
    from mawi_global_analysis.flow_size_ks.figure import build_figure, load_bundle
    data = load_bundle(bundle)
    figure, ordered, axes = build_figure(data, key, font)
    try:
        assert [r.prefix for r in ordered] == expected
        for ax, record in zip(axes, ordered):
            assert ax.get_title(loc='left').startswith(f'{record.prefix}\n')  # no rank number
            steps = [line for line in ax.get_lines() if line.get_drawstyle() == 'steps-post']
            assert ax.xaxis.get_ticklabels()[0].get_visible()  # 4 panels: one row, all labelled
            tables = [data.overall] + ([record.frequencies] if record.frequencies else [])
            assert len(steps) == len(tables)
            for line, table in zip(steps, tables):
                total = sum(table.values())
                xs, ys = line.get_xdata(), line.get_ydata()
                for size in table:  # matplotlib's own ECDF equals the exact CDF at every support point
                    exact = sum(n for s, n in table.items() if s <= size) / total
                    assert ys[np.flatnonzero(xs == size)[-1]] == pytest.approx(exact, abs=1e-12)
            arrows = [child for child in ax.texts if getattr(child, 'arrow_patch', None)]
            assert len(arrows) == (1 if record.ks_distance else 0)
            if arrows:
                (x0, y0), (x1, y1) = arrows[0].xyann, arrows[0].xy
                assert x0 == x1 == record.x_star
                assert abs(y1 - y0) == pytest.approx(float(record.ks_distance), abs=1e-12)
    finally:
        plt.close(figure)


def test_ks_vs_flow_count_scatter_plots_exact_values(bundle, font):
    import matplotlib.pyplot as plt
    from mawi_global_analysis.flow_size_ks.figure import build_ks_flow_scatter, load_bundle
    data = load_bundle(bundle)
    figure, ax, plotted = build_ks_flow_scatter(data, font)
    try:
        # Prefixes without flows (192.0.2.64/26, EMPTY) have no KS value and are not plotted.
        assert [r.prefix for r in plotted] == [P26, P25]  # flow order, ties by address
        points = ax.collections[0].get_offsets()
        assert len(ax.collections) == 1 and len(points) == len(plotted)
        for (x, y), record in zip(points, plotted):
            assert x == record.flow_count
            assert y == pytest.approx(float(record.ks_distance), abs=1e-12)
        assert ax.get_xscale() == 'log'
        low, high = ax.get_xlim()
        assert low < min(points[:, 0]) and high > max(points[:, 0])
        assert ax.get_ylim()[0] < 0 and ax.get_ylim()[1] > 1  # D in [0, 1] is never clipped
    finally:
        plt.close(figure)


def test_ks_vs_flow_count_scatter_keeps_zero_distance(tmp_path, font):
    import matplotlib.pyplot as plt
    from mawi_global_analysis.flow_size_ks.figure import build_ks_flow_scatter, load_bundle
    overall = {1: 60, 2: 20, 5: 15, 40: 5}
    tables = {'10.0.0.1/32': {5: 3}, '10.0.1.0/24': {1: 12, 2: 4, 5: 3, 40: 1}}  # second: D = 0
    data = load_bundle(_synthetic_bundle(tmp_path, tables, overall))
    figure, ax, plotted = build_ks_flow_scatter(data, font)
    try:
        values = {r.prefix: tuple(p) for r, p in zip(plotted, ax.collections[0].get_offsets())}
        assert values['10.0.1.0/24'] == (20, 0)
        assert values['10.0.0.1/32'][0] == 3
    finally:
        plt.close(figure)


def _spearman_by_definition(xs, ys):
    def ranks(values):  # average rank (1-based) for ties
        return [sum(1 for w in values if w < v) + (sum(1 for w in values if w == v) + 1) / 2 for v in values]
    rx, ry = ranks(xs), ranks(ys)
    mx, my = sum(rx) / len(rx), sum(ry) / len(ry)
    cov = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    return cov / (sum((a - mx) ** 2 for a in rx) * sum((b - my) ** 2 for b in ry)) ** 0.5


def test_spearman_matches_definition_and_handles_degenerate_input():
    from mawi_global_analysis.flow_size_ks.figure import spearman
    rng = np.random.default_rng(7)
    for _ in range(200):
        size = int(rng.integers(3, 15))
        xs = [int(v) for v in rng.integers(1, 6, size)]  # many ties
        ys = [float(v) for v in rng.choice([0, 0.25, 0.5, 1.0], size)]
        if len(set(xs)) < 2 or len(set(ys)) < 2:
            assert spearman(xs, ys) is None
        else:
            assert spearman(xs, ys) == pytest.approx(_spearman_by_definition(xs, ys), abs=1e-12)
    assert spearman([1, 2, 3], [0.9, 0.5, 0.1]) == pytest.approx(-1)
    assert spearman([1, 2], [0.1, 0.2]) is None  # fewer than 3 points


def test_scatter_shows_spearman_in_figure(tmp_path, font):
    import matplotlib.pyplot as plt
    from mawi_global_analysis.flow_size_ks.figure import build_ks_flow_scatter, load_bundle
    overall = {1: 600, 2: 200, 5: 150, 40: 50}
    tables = {'10.0.0.1/32': {40: 2}, '10.0.0.2/32': {5: 3, 40: 4}, '10.0.0.3/32': {1: 20, 5: 10, 40: 5},
              '10.0.1.0/24': {1: 120, 2: 40, 5: 30, 40: 10}}
    data = load_bundle(_synthetic_bundle(tmp_path, tables, overall))
    figure, ax, plotted = build_ks_flow_scatter(data, font)
    try:
        expected = _spearman_by_definition([r.flow_count for r in plotted],
                                           [float(r.ks_distance) for r in plotted])
        (label,) = [c for c in ax.texts if 'Spearman' in c.get_text()]
        assert f'{expected:.2f}'.replace('-', '−') in label.get_text() and f'{len(plotted)}件' in label.get_text()
        assert label.get_position()[1] > 1.04  # in the empty band above every possible D
    finally:
        plt.close(figure)


def test_render_and_dashboard_through_cli(bundle, font, tmp_path):
    from mawi_global_analysis.flow_size_ks.cli import main
    assert main(['render', '--input', str(bundle), '--font', font]) == 0
    figures = bundle / 'figures'
    names = sorted(p.name for p in figures.iterdir())
    assert names == sorted(['dashboard.html', 'figures.json', 'ks_vs_flow_count.pdf', 'ks_vs_flow_count.png'] +
                           [f'flow_size_ks_{k}.{e}' for k in ('ks', 'packets', 'bytes', 'flows') for e in ('pdf', 'png')])
    record = json.loads((figures / 'figures.json').read_text())
    for kind in ('pdf', 'png'):
        entry = record['files']['ks_vs_flow_count'][kind]
        assert sha256_file(figures / entry['name']) == entry['sha256']
    assert record['ks_vs_flow_count_excluded_prefixes'] == ['192.0.2.64/26', EMPTY]
    assert record['ks_vs_flow_count_spearman'] is None  # two prefixes with equal n: undefined
    html = (figures / 'dashboard.html').read_text()
    assert html.count('<section data-key=') == 4 and 'KS値順' in html and P25 in html
    assert main(['render', '--input', str(bundle), '--font', font]) == 1  # never overwrites


def test_cli_aggregate(saved, tmp_path):
    from mawi_global_analysis.flow_size_ks.cli import main
    args = ['aggregate', '--root', str(saved[0]), '--dataset', 'fixture', '--run', 'baseline',
            '--output', str(tmp_path / 'cli'), '--chunksize', '1']
    assert main(args) == 0
    assert (tmp_path / 'cli' / 'summary.json').is_file()
    assert main(args) == 1


# ---------------------------------------------------------------- selection from another run

RANDOM_24 = '203.0.113.0/24'


def _selection_run(saved, name='random-fixture', prefixes=(RANDOM_24, P25), *,
                   schema='random-prefix-selection-run-v1', status='success', dataset='fixture',
                   edge_counts=None):
    """Write a two-stage/Random-like run: only prefixes.csv and native membership are recorded."""
    root = saved[0]
    run = root / 'results' / 'fixture' / name
    run.mkdir(parents=True)
    flows = saved[2]['flows'][1]
    ledger = pd.DataFrame({'prefix': list(prefixes) + ['10.0.0.0/24'],
                           'selected_for_analysis': [True] * len(prefixes) + [False],
                           'analysis_scope': ['native'] * (len(prefixes) + 1)})
    edges = []
    for prefix in prefixes:
        net = ipaddress_network(prefix)
        rows = [r for r in flows.itertuples() if r.ip_version == 4
                and (ipaddress_address(r.src_ip) in net or ipaddress_address(r.dst_ip) in net)]
        if edge_counts and prefix in edge_counts:
            rows = rows[:edge_counts[prefix]]
        edges += [(r.flow_id, 'native', prefix, True, False) for r in rows]
        edges += [(r.flow_id, 'normalized_24', prefix, True, False) for r in rows]  # ignored
    membership = pd.DataFrame(edges, columns=['flow_id', 'analysis_scope', 'analysis_prefix',
                                              'src_match', 'dst_match'])
    artifacts = {}
    for key, frame in (('prefixes', ledger), ('flow_prefix_membership', membership)):
        path = run / f'{key}.csv'
        frame.to_csv(path, index=False)
        artifacts[key] = {'path': str(path), 'row_count': len(frame), 'sha256': sha256_file(path)}
    manifest = dict(schema_version=schema, status=status, dataset_id=dataset, artifacts=artifacts,
                    selection={'method': 'synthetic', 'count': len(prefixes)})
    (run / 'run_manifest.json').write_text(json.dumps(manifest))
    return run


def ipaddress_network(value):
    import ipaddress
    return ipaddress.ip_network(value)


def ipaddress_address(value):
    import ipaddress
    return ipaddress.ip_address(value)


def test_selection_run_supplies_prefixes_and_main_run_supplies_overall(saved):
    _selection_run(saved)
    result = _analyze(saved, selection_run='random-fixture')
    baseline = _analyze(saved)
    assert result.overall == baseline.overall  # Overall is always the main run's
    by_prefix = {item.prefix: item for item in result.prefixes}
    assert list(by_prefix) == [RANDOM_24, P25]  # selection-run order, not the main run's set
    # 203.0.113.0/24 holds f0 (dst), f1 (src) and f4 (both): sizes 1, 2, 100.
    assert by_prefix[RANDOM_24].population.frequencies == {1: 1, 2: 1, 100: 1}
    assert by_prefix[P25].population.frequencies == {10: 1, 4: 1}
    assert by_prefix[P25].ks.distance == Fraction(2, 5)
    selection = result.provenance['selection_run']
    assert selection['run_name'] == 'random-fixture'
    assert selection['schema_version'] == 'random-prefix-selection-run-v1'
    assert selection['selected_prefixes'] == [RANDOM_24, P25]
    assert selection['membership_flow_counts_match'] is True
    assert result.audit['selected_prefix_count'] == 2


def test_selection_run_prefix_ledger_hash_is_verified(saved):
    run = _selection_run(saved)
    with (run / 'prefixes.csv').open('a') as stream:
        stream.write('192.0.2.0/24,True,native\n')
    with pytest.raises(ValueError, match='selection run prefixes: sha256 mismatch'):
        _analyze(saved, selection_run='random-fixture')


def test_selection_run_membership_counts_must_match(saved):
    _selection_run(saved, edge_counts={RANDOM_24: 2})
    with pytest.raises(ValueError, match='selection run membership disagrees.*203.0.113.0/24'):
        _analyze(saved, selection_run='random-fixture')


@pytest.mark.parametrize('kwargs,message', [
    ({'status': 'running'}, 'selection run status must be success'),
    ({'dataset': 'other'}, 'selection run dataset mismatch'),
    ({'prefixes': ()}, 'selection run has no selected native prefix'),
    ({'prefixes': (P25, P25)}, 'duplicate selected prefix'),
])
def test_selection_run_is_validated(saved, kwargs, message):
    _selection_run(saved, **kwargs)
    with pytest.raises(ValueError, match=message):
        _analyze(saved, selection_run='random-fixture')


def test_cli_aggregate_with_selection_run(saved, tmp_path):
    from mawi_global_analysis.flow_size_ks.cli import main
    _selection_run(saved, name='canonical-2stage-flow-fixture', schema='aguri-two-stage-run-v1')
    args = ['aggregate', '--root', str(saved[0]), '--dataset', 'fixture', '--run', 'baseline',
            '--selection-run', 'canonical-2stage-flow-fixture',
            '--output', str(tmp_path / 'cli-selection'), '--chunksize', '1']
    assert main(args) == 0
    summary = json.loads((tmp_path / 'cli-selection' / 'summary.json').read_text())
    assert summary['provenance']['selection_run']['run_name'] == 'canonical-2stage-flow-fixture'
    stats = pd.read_csv(tmp_path / 'cli-selection' / 'prefix_stats.csv')
    assert list(stats.prefix) == [RANDOM_24, P25]


def test_selected_native_24_uses_native_rows_only(saved):
    cfg = load_config(ROOT / 'configs/baseline.yaml')
    ledger = build_corrected_prefix_ledger(pd.DataFrame({
        'src_prefix': [P26, P25, '203.0.113.0/24'], 'dst_prefix': ['*', '*', '*']}), cfg)
    flows = saved[2]['flows'][1]
    _rewrite(saved, 'prefixes', ledger)
    _rewrite(saved, 'flow_prefix_membership', build_membership(flows, ledger))
    by_prefix = {item.prefix: item for item in _analyze(saved).prefixes}
    assert by_prefix['203.0.113.0/24'].population.frequencies == {1: 1, 2: 1, 100: 1}


def test_leading_zero_ipv4_is_rejected(saved):
    flows = saved[2]['flows'][1].copy().astype(object)
    flows.loc[4, 'src_ip'] = '203.0.113.02'
    _rewrite(saved, 'flows', flows)
    with pytest.raises(ValueError, match='IPv4'):
        _analyze(saved)


def test_cross_check_failure_is_reported_by_cli(saved, tmp_path, monkeypatch, capsys):
    from mawi_global_analysis.flow_size_ks.cli import main
    monkeypatch.setattr(analysis, 'ks_numpy', lambda *_: 2.0)
    assert main(['aggregate', '--root', str(saved[0]), '--dataset', 'fixture', '--run', 'baseline',
                 '--output', str(tmp_path / 'never')]) == 1
    assert 'cross-check' in capsys.readouterr().err
    assert not (tmp_path / 'never').exists()


def _synthetic_bundle(tmp_path, tables: dict[str, dict[int, int]], overall: dict[int, int]):
    def population(table):
        result = analysis.Population()
        sizes = np.repeat(np.array(list(table), dtype=np.int64), list(table.values()))
        result.add(sizes, sizes * 10)
        return result
    items = [analysis.PrefixResult(prefix, int(prefix.split('/')[1]), population(table),
                                   metrics.ks_exact(overall, table)) for prefix, table in tables.items()]
    result = analysis.AnalysisResult('synthetic', 'unit', population(overall), items, {}, {})
    return analysis.export_results(result, tmp_path / 'synthetic')


def test_zero_distance_and_partial_last_row(tmp_path, font):
    import matplotlib.pyplot as plt
    from mawi_global_analysis.flow_size_ks.figure import build_figure, load_bundle
    overall = {1: 60, 2: 20, 5: 15, 40: 5}
    tables = {f'10.0.0.{i}/32': {1: 6 - i % 3, 5: 2 + i, 40: 1} for i in range(5)}
    tables['10.0.1.0/24'] = {1: 12, 2: 4, 5: 3, 40: 1}  # same shape as Overall: D = 0
    data = load_bundle(_synthetic_bundle(tmp_path, tables, overall))
    figure, ordered, axes = build_figure(data, 'ks', font)
    try:
        assert len(axes) == 6  # rows of 4 and 2
        zero = axes[[r.prefix for r in ordered].index('10.0.1.0/24')]
        assert 'D=0' in zero.get_title(loc='left') and 'x*' not in zero.get_title(loc='left')
        assert not [c for c in zero.texts if getattr(c, 'arrow_patch', None)]
        for index in (2, 3, 4, 5):  # every column's lowest panel shows x tick labels
            assert any(label.get_visible() for label in axes[index].xaxis.get_ticklabels())
    finally:
        plt.close(figure)


def test_render_is_atomic_on_failure(bundle, font, monkeypatch):
    from mawi_global_analysis.flow_size_ks import dashboard
    monkeypatch.setattr(dashboard, 'write_dashboard', lambda *a, **k: (_ for _ in ()).throw(ValueError('boom')))
    with pytest.raises(ValueError, match='boom'):
        dashboard.render_all(bundle, font=font)
    assert sorted(p.name for p in bundle.iterdir()) == ['frequencies.csv', 'prefix_stats.csv', 'summary.json']


def test_prefix_frequencies_must_be_within_overall(tmp_path):
    from mawi_global_analysis.flow_size_ks.figure import load_bundle
    out = _synthetic_bundle(tmp_path, {'10.0.0.1/32': {3: 1}}, {1: 5})
    with pytest.raises(ValueError, match='subset'):
        load_bundle(out)


@pytest.mark.parametrize('value', ['', '.', 'missing-font.otf'])
def test_render_rejects_bad_font_file_without_traceback(bundle, value, capsys):
    from mawi_global_analysis.flow_size_ks.cli import main
    assert main(['render', '--input', str(bundle), '--font-file', value]) == 1
    assert '--font-file' in capsys.readouterr().err
    assert not (bundle / 'figures').exists()


def test_render_reports_missing_bundle_relative_to_cwd(bundle, monkeypatch, capsys):
    from mawi_global_analysis.flow_size_ks.cli import main
    monkeypatch.chdir(bundle)  # the relative --input below no longer points at the bundle
    assert main(['render', '--input', 'results/202604081400/flow-size/bundle']) == 1
    error = capsys.readouterr().err
    assert 'summary.json' in error and str(bundle) in error
    assert sorted(p.name for p in bundle.iterdir()) == ['frequencies.csv', 'prefix_stats.csv', 'summary.json']


# ---------------------------------------------------------------- staged overlay

OVERLAY_OVERALL = {1: 600, 2: 200, 5: 150, 40: 50}


def _overlay_bundles(tmp_path):
    tables = {
        'volume': {'10.0.0.1/32': {40: 2}, '10.0.0.2/32': {5: 3, 40: 4}, '10.0.1.0/24': {1: 120, 2: 40, 5: 30}},
        'flows': {'10.1.0.0/24': {1: 300}, '10.1.1.0/24': {1: 250, 2: 10}, '10.0.1.0/24': {1: 120, 2: 40, 5: 30}},
        'random': {'10.2.0.0/24': {1: 1}, '10.2.1.0/24': {1: 1}, '10.2.2.0/24': {2: 1}},
    }
    bundles = {}
    for name, table in tables.items():
        (tmp_path / name).mkdir()
        bundles[name] = _synthetic_bundle(tmp_path / name, table, OVERLAY_OVERALL)
    return bundles


def test_overlay_stages_share_axes_and_add_one_selection_each(tmp_path, font):
    import matplotlib.pyplot as plt
    from mawi_global_analysis.flow_size_ks.overlay import build_overlay, common_xlim, load_series
    paths = _overlay_bundles(tmp_path)
    series = load_series([('通信量基準', paths['volume']), ('フロー数基準', paths['flows']),
                          ('ランダム/24', paths['random'])])
    xlim = common_xlim(series)
    assert xlim == pytest.approx((1 / 1.6, 300 * 1.6))  # over every selection, not the drawn ones
    positions = []
    for stage in (1, 2, 3):
        figure, ax, legend = build_overlay(series, stage, font, xlim=xlim)
        try:
            figure.canvas.draw()
            positions.append(tuple(ax.get_position().bounds))
            assert ax.get_xlim() == pytest.approx(xlim)
            assert len(ax.collections) == stage
            for item, collection in zip(series, ax.collections):
                points = collection.get_offsets()
                assert [tuple(p) for p in points] == pytest.approx(item.points)
            texts = legend.get_texts()
            assert len(texts) == 3  # every selection keeps its legend row
            assert [t.get_alpha() in (None, 1.0) for t in texts] == [i < stage for i in range(3)]
        finally:
            plt.close(figure)
    assert positions[0] == pytest.approx(positions[1]) and positions[1] == pytest.approx(positions[2])


def test_overlay_values_are_exact_and_labels_report_spearman(tmp_path, font):
    import matplotlib.pyplot as plt
    from mawi_global_analysis.flow_size_ks.overlay import build_overlay, common_xlim, load_series
    paths = _overlay_bundles(tmp_path)
    series = load_series([('A', paths['volume']), ('B', paths['flows'])])
    for item in series:
        for record, (x, y) in zip(item.plotted, item.points):
            exact = metrics.ks_exact(OVERLAY_OVERALL, record.frequencies)
            assert x == record.flow_count and y == pytest.approx(float(exact.distance), abs=1e-15)
    figure, _, legend = build_overlay(series, 2, font, xlim=common_xlim(series))
    try:
        for item, text in zip(series, legend.get_texts()):
            expected = _spearman_by_definition([x for x, _ in item.points], [y for _, y in item.points])
            assert f'{expected:.2f}'.replace('-', '−') in text.get_text()
            assert f'{len(item.plotted)}件' in text.get_text()
    finally:
        plt.close(figure)


def test_overlay_marks_coincident_points_and_single_packet_line(tmp_path, font):
    import matplotlib.pyplot as plt
    from mawi_global_analysis.flow_size_ks.overlay import (build_overlay, coincident_points, common_xlim,
                                                           load_series, single_packet_distance)
    paths = _overlay_bundles(tmp_path)
    series = load_series([('R', paths['random'])])
    reference = single_packet_distance(OVERLAY_OVERALL)
    assert reference == Fraction(400, 1000)
    # two /24s with one 1-packet flow each: same n and exactly the same D
    assert coincident_points(series[0]) == {(1, float(reference)): 2}
    figure, ax, legend = build_overlay(series, 1, font, xlim=common_xlim(series), reference=reference)
    try:
        assert ax.texts == []  # multiplicity is recorded in overlay.json, not drawn
        (line,) = [l for l in ax.get_lines() if l.get_ydata()[0] == pytest.approx(float(reference))]
        assert '0.400' in legend.get_texts()[-1].get_text()
    finally:
        plt.close(figure)


def test_overlay_rejects_incomparable_or_bad_input(tmp_path):
    from mawi_global_analysis.flow_size_ks.overlay import load_series, parse_series
    paths = _overlay_bundles(tmp_path)
    (tmp_path / 'other').mkdir()
    other = _synthetic_bundle(tmp_path / 'other', {'10.3.0.0/24': {1: 5}}, {1: 500, 2: 300, 5: 150, 40: 50})
    with pytest.raises(ValueError, match='overall'):
        load_series([('A', paths['volume']), ('B', other)])
    with pytest.raises(ValueError, match='unique'):
        load_series([('A', paths['volume']), ('A', paths['flows'])])
    with pytest.raises(ValueError, match='more than once'):
        load_series([('A', paths['volume']), ('B', paths['volume'])])
    with pytest.raises(FileNotFoundError, match='summary.json'):
        load_series([('A', tmp_path / 'missing')])
    with pytest.raises(ValueError, match='at most'):
        load_series([(str(i), paths['volume']) for i in range(5)])
    assert parse_series('ランダム/24=results/x') == ('ランダム/24', Path('results/x'))
    for bad in ('results/x', '=results/x', 'A='):
        with pytest.raises(ValueError, match='--series'):
            parse_series(bad)


def test_overlay_cli_writes_stages_atomically(tmp_path, font):
    from mawi_global_analysis.flow_size_ks.cli import main
    paths = _overlay_bundles(tmp_path)
    output = tmp_path / 'overlay'
    args = ['overlay', '--series', f'通信量基準={paths["volume"]}', '--series', f'フロー数基準={paths["flows"]}',
            '--series', f'ランダム/24={paths["random"]}', '--output', str(output), '--font', font,
            '--single-packet-line', '--dpi', '72']
    assert main(args) == 0
    names = sorted(p.name for p in output.iterdir())
    assert names == sorted(['overlay.json'] + [f'ks_vs_flow_count_overlay_stage{k}.{e}'
                                               for k in (1, 2, 3) for e in ('pdf', 'png')])
    record = json.loads((output / 'overlay.json').read_text())
    assert [s['label'] for s in record['series']] == ['通信量基準', 'フロー数基準', 'ランダム/24']
    assert [s['series'] for s in record['stages']] == [['通信量基準'], ['通信量基準', 'フロー数基準'],
                                                       ['通信量基準', 'フロー数基準', 'ランダム/24']]
    for stage in record['stages']:
        for entry in stage['files'].values():
            assert sha256_file(output / entry['name']) == entry['sha256']
    assert record['single_packet_line']['numerator'] == 2 and record['single_packet_line']['denominator'] == 5
    for item, path in zip(record['series'], (paths['volume'], paths['flows'], paths['random'])):
        assert item['bundle_summary_sha256'] == sha256_file(path / 'summary.json')
    assert main(args) == 1  # never overwrites
    leftovers = [p.name for p in tmp_path.iterdir() if p.name.startswith('.flow-size-ks-overlay-')]
    assert leftovers == []


def test_overlay_failure_leaves_nothing(tmp_path, font, monkeypatch):
    from mawi_global_analysis.flow_size_ks import overlay
    paths = _overlay_bundles(tmp_path)
    monkeypatch.setattr(overlay, '_save', lambda *a, **k: (_ for _ in ()).throw(ValueError('boom')))
    with pytest.raises(ValueError, match='boom'):
        overlay.render_overlay([('A', paths['volume'])], tmp_path / 'out', font=font)
    assert not (tmp_path / 'out').exists()
    assert not [p for p in tmp_path.iterdir() if p.name.startswith('.flow-size-ks-overlay-')]


@pytest.mark.parametrize('low, high, expected', [
    (2.2e5, 4.0e6, [5e5, 1e6, 2e6]),            # narrow: 2x and 5x ticks are labelled too
    (0.6, 4.0e6, [1, 10, 100, 1e3, 1e4, 1e5, 1e6]),  # wide: decades only
])
def test_log_ticks_label_a_narrow_range(low, high, expected):
    import matplotlib.pyplot as plt
    from mawi_global_analysis.flow_size_ks.figure import apply_log_ticks
    figure, ax = plt.subplots()
    try:
        ax.set_xscale('log')
        ax.set_xlim(low, high)
        apply_log_ticks(ax, low, high)
        ticks = [t for t in ax.xaxis.get_majorticklocs() if low <= t <= high]
        assert ticks == pytest.approx(expected)
        labels = [ax.xaxis.get_major_formatter()(t, i) for i, t in enumerate(ticks)]
        assert all(label for label in labels)
        if high / low < 100:
            assert labels == [r'$\mathdefault{5\times10^{5}}$', r'$\mathdefault{10^{6}}$',
                              r'$\mathdefault{2\times10^{6}}$']
    finally:
        plt.close(figure)


def test_random30_export_and_render_through_cli(tmp_path, font):
    """Connect an actual Random selector run to the existing KS commands."""
    from mawi_global_analysis.flow_size_ks.cli import main as ks_cli
    from mawi_global_analysis.flow_size_ks.figure import build_figure, load_bundle
    from mawi_global_analysis.random_prefix_selection.run import run_random_selection
    from test_random_prefix_validation import make_canonical, population_rows
    import matplotlib.pyplot as plt

    dataset = 'caida-20240718-190000-dira'
    rows = population_rows()
    flows = make_canonical(tmp_path, dataset, rows)
    flow_manifest = json.loads(flows.with_name('flow_manifest.json').read_text())
    baseline = tmp_path / 'results' / dataset / 'baseline'
    baseline.mkdir(parents=True)
    config_path = ROOT / 'configs/baseline.yaml'
    text = config_path.read_text()
    ledger = build_corrected_prefix_ledger(
        pd.DataFrame({'src_prefix': ['10.0.0.1/32'], 'dst_prefix': ['*']}), load_config(config_path))
    membership = build_membership(pd.read_csv(flows), ledger)
    artifacts = {'flows': dict(path=str(flows), row_count=len(rows), sha256=sha256_file(flows))}
    for key, frame in [('prefixes', ledger), ('flow_prefix_membership', membership)]:
        path = baseline / f'{key}.csv'
        frame.to_csv(path, index=False)
        artifacts[key] = dict(path=str(path), row_count=len(frame), sha256=sha256_file(path))
    (baseline / 'run_manifest.json').write_text(json.dumps(dict(
        dataset_id=dataset, status='success', input={'sha256': flow_manifest['input_sha256']},
        config={'text': text, 'hash': hashlib.sha256(text.encode()).hexdigest()}, artifacts=artifacts)))

    name = 'random24-n30-s20260408'
    random_manifest = run_random_selection(tmp_path, dataset, name, flows, chunksize=7)
    ledger = pd.read_csv(random_manifest.parent / 'prefixes.csv')
    output = tmp_path / 'ks'
    assert ks_cli(['aggregate', '--root', str(tmp_path), '--dataset', dataset, '--run', 'baseline',
                   '--selection-run', name, '--output', str(output), '--chunksize', '9']) == 0
    assert {p.name for p in output.iterdir()} == {'frequencies.csv', 'prefix_stats.csv', 'summary.json'}
    summary = json.loads((output / 'summary.json').read_text())
    assert summary['provenance']['selection_run']['schema_version'] == 'random-prefix-selection-run-v2'
    assert summary['provenance']['selection_run']['membership_flow_counts_match']
    assert summary['provenance']['selection_run']['membership_flow_ids_match']
    data = load_bundle(output)
    assert data.overall == {1: 14, 2: 13, 3: 13}
    assert len(data.prefixes) == 30
    ledger = ledger.set_index('prefix')
    for record in data.prefixes:
        counts = ledger.loc[record.prefix]
        assert (record.flow_count, record.packet_count_total, record.byte_count_total) == (
            counts.observed_flow_count, counts.observed_packet_count, counts.observed_byte_count)
        assert record.frequencies == {record.packet_count_total: 1}
        expected = metrics.ks_exact(data.overall, record.frequencies)
        assert (record.ks_distance, record.x_star) == (expected.distance, expected.x_star)

    figure, ordered, axes = build_figure(data, 'ks', font)
    try:
        assert len(axes) == len(ordered) == 30
        for ax, record in zip(axes, ordered):
            assert ax.get_title(loc='left').startswith(f'{record.prefix}\n')
            steps = [line for line in ax.get_lines() if line.get_drawstyle() == 'steps-post']
            assert len(steps) == 2
            for line, table in zip(steps, (data.overall, record.frequencies)):
                xs, ys = line.get_xdata(), line.get_ydata()
                for size in table:
                    exact = sum(n for s, n in table.items() if s <= size) / sum(table.values())
                    assert ys[np.flatnonzero(xs == size)[-1]] == pytest.approx(exact)
    finally:
        plt.close(figure)
    assert ks_cli(['render', '--input', str(output), '--font', font, '--dpi', '100']) == 0
    figures = output / 'figures'
    info = json.loads((figures / 'figures.json').read_text())
    assert set(info['files']) == {'ks', 'packets', 'bytes', 'flows', 'ks_vs_flow_count'}
    for files in info['files'].values():
        assert set(files) == {'pdf', 'png'}
        for file in files.values():
            assert sha256_file(figures / file['name']) == file['sha256']
    assert not info['ks_vs_flow_count_excluded_prefixes']
    html = (figures / 'dashboard.html').read_text()
    assert all(record.prefix in html for record in data.prefixes)
