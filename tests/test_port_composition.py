"""Synthetic saved artifacts only: these tests do not validate real MAWI or CAIDA data."""
from __future__ import annotations

import gzip
import hashlib
import json
from pathlib import Path

import pandas as pd
import pytest

from mawi_global_analysis import service_port
from mawi_global_analysis.config import load_config
from mawi_global_analysis.flow_size_ks import analysis as ks_analysis
from mawi_global_analysis.flow_stage import FLOW_COLUMNS, FLOW_SCHEMA_VERSION
from mawi_global_analysis.hashing import flow_fingerprint, flow_generation_config, sha256_file
from mawi_global_analysis.membership import build_membership
from mawi_global_analysis.port_composition import analysis
from mawi_global_analysis.port_composition.cli import main
from mawi_global_analysis.prefix import build_corrected_prefix_ledger

ROOT = Path(__file__).resolve().parents[1]
A, B = '192.0.2.0/24', '198.51.100.0/25'
SEL = '203.0.113.0/24'

# ---------------------------------------------------------------- service-port rule


A_, B_, NONE = service_port.SIDE_A, service_port.SIDE_B, service_port.SIDE_NONE


@pytest.mark.parametrize('a,b,port,side,basis', [
    (443, 51000, 443, service_port.SIDE_A, 'tier'),
    (51000, 443, 443, service_port.SIDE_B, 'tier'),
    (40000, 53, 53, service_port.SIDE_B, 'tier'),
    (123, 123, 123, service_port.SIDE_EQUAL, 'equal'),
    (51820, 60000, 51820, service_port.SIDE_A, 'preferred'),
    (60000, 51820, 51820, service_port.SIDE_B, 'preferred'),
    (40000, 51820, 51820, service_port.SIDE_B, 'preferred'),   # preferred beats a lower tier
    (50000, 4500, 4500, service_port.SIDE_B, 'preferred'),
    (51820, 443, 443, service_port.SIDE_B, 'tier'),            # well-known still beats preferred
    (1194, 51820, 1194, service_port.SIDE_A, 'tier'),          # both preferred: tier decides
    (30000, 40000, None, NONE, 'undetermined'),              # same tier, no SYN
    (60001, 50000, None, NONE, 'undetermined'),
    (0, 80, None, NONE, 'undetermined'),
])
def test_default_service_port_rule(a, b, port, side, basis):
    assert service_port.choose(a, b) == (port, side, basis)


@pytest.mark.parametrize('a,b,syn,port,side,basis', [
    (52000, 60000, B_, 60000, B_, 'syn_receiver'),          # SYN decides inside a tier
    (52000, 60000, A_, 52000, A_, 'syn_receiver'),
    (30000, 40000, B_, 40000, B_, 'syn_receiver'),
    (443, 51000, B_, 443, A_, 'tier'),                      # SYN never overrides earlier steps
    (51820, 60000, B_, 51820, A_, 'preferred'),
    (8080, 8080, A_, 8080, service_port.SIDE_EQUAL, 'equal'),
])
def test_tcp_syn_receiver_decides_same_tier_only(a, b, syn, port, side, basis):
    assert service_port.choose(a, b, syn_receiver_side=syn) == (port, side, basis)


def test_rule_is_symmetric_and_vectorized():
    import numpy as np
    rng = np.random.default_rng(1)
    a = rng.integers(0, 65536, 5000)
    b = np.where(rng.random(5000) < 0.1, a, rng.integers(0, 65536, 5000))
    a[:20], b[20:40] = 51820, 1194
    syn = rng.choice([A_, B_, NONE], 5000).astype(np.int8)
    flipped = np.select([syn == A_, syn == B_], [B_, A_], NONE).astype(np.int8)
    s1, side1, basis1 = service_port.classify(a, b, syn_receiver_side=syn)
    s2, side2, basis2 = service_port.classify(b, a, syn_receiver_side=flipped)
    assert (s1 == s2).all() and (basis1 == basis2).all()
    swapped = np.select([side2 == A_, side2 == B_], [B_, A_], side2)
    assert (side1 == swapped).all()
    assert {service_port.BASES[i] for i in basis1} >= {'equal', 'preferred', 'tier', 'syn_receiver',
                                                       'undetermined'}
    assert ((s1 == service_port.NO_PORT) == (basis1 == service_port.BASIS_UNDETERMINED)).all()
    for i in range(0, 5000, 97):
        port = None if s1[i] == service_port.NO_PORT else int(s1[i])
        assert service_port.choose(int(a[i]), int(b[i]), syn_receiver_side=int(syn[i])) == \
            (port, int(side1[i]), service_port.BASES[basis1[i]])


@pytest.mark.parametrize('protocol,a,b,syn,port,basis,class_only', [
    (6, 1433, 60000, B_, 60000, 'syn_receiver', ''),
    (6, 443, 60000, B_, 60000, 'syn_receiver', ''),
    (6, 443, 443, B_, 443, 'equal', ''),
    (6, 1433, 30000, NONE, 1433, 'preferred', ''),
    (17, 1433, 30000, NONE, None, 'undetermined', ''),
    (17, 5353, 30000, NONE, 5353, 'preferred', ''),
    (17, 51820, 40000, NONE, 51820, 'preferred', ''),
    (6, 51820, 40000, NONE, 40000, 'tier', ''),
    (6, 5353, 30000, NONE, None, 'undetermined', ''),
    (6, 80, 800, NONE, 80, 'class_match', ''),
    (6, 80, 443, NONE, None, 'same_class', 'web'),
    (17, 853, 53, NONE, None, 'same_class', 'dns'),
    (6, 3306, 5432, NONE, None, 'same_class', 'database'),
    (6, 80, 53, NONE, None, 'undetermined', ''),
    (17, 1433, 60000, NONE, 1433, 'tier', ''),
    (17, 1433, 60000, B_, 1433, 'tier', ''),
])
def test_improved_rule_order_and_endpoint_symmetry(protocol, a, b, syn, port, basis, class_only):
    from mawi_global_analysis.traffic_class.analysis import load_rule

    lookup = load_rule()[0].port_lookup()
    chosen = service_port.NO_PORT if port is None else port
    other_syn = {A_: B_, B_: A_, NONE: NONE}[syn]
    for first, second, receiver in ((a, b, syn), (b, a, other_syn)):
        ports, sides, bases = service_port.classify(
            [first], [second], syn_receiver_side=[receiver], protocol=[protocol], class_lookup=lookup)
        assert (ports[0], service_port.BASES[bases[0]]) == (chosen, basis)
        if port is None:
            assert sides[0] == NONE
        class_id = lookup.class_only([protocol], [first], bases)[0]
        assert (lookup.order[class_id] if class_id >= 0 else '') == class_only


def test_improved_priority_ports_come_from_named_protocol_assignments():
    from mawi_global_analysis.traffic_class.analysis import load_rule, parse_rule

    rule, raw, _, _ = load_rule()
    assert [sum(len(ports[p]) for _, ports in rule.classes) for p in ('tcp', 'udp')] == [37, 15]
    assert len(rule.order) == 12
    lookup = rule.port_lookup()
    assert lookup.preferred_ports(6) == (
        1194, 1433, 1521, 1723, 3306, 3389, 3478, 5060, 5061, 5349, 5432, 5900, 6379,
        8080, 8443, 11211, 27017)
    assert lookup.preferred_ports(17) == (1194, 1701, 3389, 3478, 4500, 5060, 5061, 5349, 5353, 51820)
    custom = parse_rule(raw.replace('udp: [53, 853, 5353]', 'udp: [53, 853, 55000]')).port_lookup()
    assert 55000 in custom.preferred_ports(17) and 5353 not in custom.preferred_ports(17)


def test_rule_config_is_loaded_and_validated(tmp_path):
    rule, text, digest = service_port.load_rule()
    assert rule == service_port.DEFAULT_RULE
    assert digest == hashlib.sha256(text.encode()).hexdigest()
    custom = tmp_path / 'rule.yaml'
    same = '  same_tier: {tcp_syn_receiver: %s, otherwise: %s}\n'
    custom.write_text('service_port:\n  preferred_ports: []\n  tiers: [[0, 1023], [1024, 65535]]\n'
                      + same % ('false', 'lower_port'))
    rule, _, _ = service_port.load_rule(custom)
    assert service_port.choose(51820, 60000, rule) == (51820, 0, 'lower_in_tier')
    assert service_port.choose(40000, 50000, rule, B_) == (40000, 0, 'lower_in_tier')  # SYN off
    custom.write_text('service_port:\n  preferred_ports: []\n  tiers: [[0, 65535]]\n'
                      + same % ('true', 'lower_port'))
    rule, _, _ = service_port.load_rule(custom)
    assert service_port.choose(80, 40000, rule, B_) == (40000, 1, 'syn_receiver')
    assert service_port.choose(80, 40000, rule) == (80, 0, 'lower_in_tier')
    for bad in ('service_port:\n  preferred_ports: []\n  tiers: [[0, 1023], [1025, 65535]]\n',
                'service_port:\n  preferred_ports: []\n  tiers: [[0, 1023]]\n',
                'service_port:\n  preferred_ports: [70000]\n  tiers: [[0, 65535]]\n',
                'service_port:\n  preferred_ports: [1, 1]\n  tiers: [[0, 65535]]\n',
                'service_port:\n  tiers: [[0, 65535]]\n',
                'service_port:\n  preferred_ports: [500]\n  tiers: [[0, 1023], [1024, 65535]]\n',
                'service_port:\n  preferred_ports: []\n  tiers: [[0, 65535]]\n'
                + same % ('true', 'random'),
                'service_port:\n  preferred_ports: []\n  tiers: [[0, 65535]]\n'
                + same % ('1', 'undetermined'),
                'other: 1\n'):
        custom.write_text(bad)
        with pytest.raises(ValueError):
            service_port.load_rule(custom)
    with pytest.raises(ValueError):
        service_port.classify([65536], [1])
    with pytest.raises(ValueError):
        service_port.classify([1], [2], syn_receiver_side=[2])


# ---------------------------------------------------------------- saved run

# (src, sport, dst, dport, protocol, packets, syn receiver (ip, port) or None)
FLOWS = [
    ('192.0.2.10', 443, '203.0.113.5', 51000, 6, 10, ('192.0.2.10', 443)),     # f0 A server, SYN to A
    ('203.0.113.6', 50000, '192.0.2.11', 443, 6, 5, None),                     # f1 A server
    ('192.0.2.12', 40000, '8.8.8.8', 53, 17, 2, None),                         # f2 A client udp/53
    ('192.0.2.13', 123, '203.0.113.9', 123, 17, 1, None),                      # f3 A symmetric
    ('192.0.2.20', 55000, '192.0.2.21', 443, 6, 3, ('192.0.2.21', 443)),       # f4 A internal
    ('198.51.100.5', 51820, '203.0.113.10', 60000, 17, 7, None),               # f5 B server preferred
    ('198.51.100.6', 30000, '192.0.2.30', 40000, 6, 4, ('198.51.100.6', 30000)),  # f6 A client, B server
    ('203.0.113.1', 1000, '203.0.113.2', 60001, 17, 1, None),                  # f7 Overall only
    ('2001:db8::1', 443, '2001:db8::2', 50000, 6, 9, None),                    # f8 IPv6 excluded
    ('198.51.100.7', 52000, '198.18.1.1', 60000, 6, 2, ('198.18.1.1', 60000)),  # f9 B client, SYN decides
    ('198.51.100.8', 50000, '198.18.1.2', 60002, 17, 1, None),                 # f10 B undetermined (UDP)
    ('198.51.100.9', 50001, '198.18.1.3', 50002, 6, 1, None),                  # f11 B undetermined (no SYN)
    ('198.51.100.10', 50003, '198.51.100.11', 50004, 17, 1, None),             # f12 B internal, no port
]


@pytest.fixture
def saved(tmp_path):
    return _save_run(tmp_path / 'source', 'fixture', FLOWS, (A, B))


def _save_run(root, dataset, flow_specs, prefixes):
    run = root / 'results' / dataset / 'baseline'
    cache = root / 'data' / dataset / 'processed/flows/cache'
    run.mkdir(parents=True)
    cache.mkdir(parents=True)
    text = (ROOT / 'configs/baseline.yaml').read_text()
    cfg = load_config(ROOT / 'configs/baseline.yaml')
    ledger = build_corrected_prefix_ledger(pd.DataFrame({'src_prefix': list(prefixes), 'dst_prefix': '*'}), cfg)
    rows = []
    for i, (src, sport, dst, dport, proto, packets, syn) in enumerate(flow_specs):
        row = dict.fromkeys(FLOW_COLUMNS, 0)
        row.update(flow_id=f'f{i}', ip_version=6 if ':' in src else 4, protocol=proto,
                   src_ip=src, src_port=sport, dst_ip=dst, dst_port=dport, packet_count=packets,
                   packets_from_src=packets, packets_from_dst=0, byte_count=packets * 100 + i,
                   frame_byte_count=packets * 100 + i)
        for k in ('initial_syn_sender_ip', 'initial_syn_sender_port',
                  'initial_syn_receiver_ip', 'initial_syn_receiver_port', 'first_syn_time'):
            row[k] = None
        if syn:
            row['initial_syn_receiver_ip'], row['initial_syn_receiver_port'] = syn
        rows.append(row)
    flows = pd.DataFrame(rows, columns=FLOW_COLUMNS)
    for k in ('initial_syn_sender_port', 'initial_syn_receiver_port'):
        flows[k] = flows[k].astype('Int64')  # like the flow writer: integer or empty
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
    manifest = dict(status='success', dataset_id=dataset, evidence_level='synthetic_fixture',
                    input={'sha256': sha}, config={'text': text, 'hash': hashlib.sha256(text.encode()).hexdigest()},
                    artifacts=artifacts, cache={'flows': {'fingerprint': fp, 'manifest_path': str(fm.relative_to(root))}})
    (run / 'run_manifest.json').write_text(json.dumps(manifest))
    return root, run / 'run_manifest.json', tables


def _selection_run(root, name='top24-fixture', prefixes=(SEL,), *, dataset='fixture', flow_specs=FLOWS, flow_id_prefix='f'):
    """External fixture run: only prefixes.csv and native membership with sha256."""
    import ipaddress
    run = root / 'results' / dataset / name
    run.mkdir(parents=True)
    ledger = pd.DataFrame({'prefix': list(prefixes), 'selected_for_analysis': [True] * len(prefixes),
                           'analysis_scope': ['native'] * len(prefixes)})
    edges = []
    for prefix in prefixes:
        net = ipaddress.ip_network(prefix)
        for i, (src, _, dst, *_rest) in enumerate(flow_specs):
            if ':' not in src and (ipaddress.ip_address(src) in net or ipaddress.ip_address(dst) in net):
                edges.append((f'{flow_id_prefix}{i}', 'native', prefix, True, False))
    membership = pd.DataFrame(edges, columns=['flow_id', 'analysis_scope', 'analysis_prefix',
                                              'src_match', 'dst_match'])
    artifacts = {}
    for key, frame in (('prefixes', ledger), ('flow_prefix_membership', membership)):
        path = run / f'{key}.csv'
        frame.to_csv(path, index=False)
        artifacts[key] = {'path': str(path), 'row_count': len(frame), 'sha256': sha256_file(path)}
    (run / 'run_manifest.json').write_text(json.dumps(dict(
        schema_version='selection-fixture-v1', status='success', dataset_id=dataset,
        artifacts=artifacts, selection={'method': 'synthetic'})))


def _analyze(saved, **kwargs):
    kwargs.setdefault('selection_method', 'volume')
    return analysis.analyze(saved[0], 'fixture', kwargs.pop('run', 'baseline'), chunksize=kwargs.pop('chunksize', 2),
                            **kwargs)


def _cells(table, protocol, port, role):
    return dict(zip(analysis.COUNTERS, table.cells[(protocol, port, role)]))


def test_prefix_roles_ports_and_internal_flow(saved):
    result = _analyze(saved)
    a = result.prefixes[A]
    assert set(a.cells) == {(6, 443, 'server'), (17, 53, 'client'), (17, 123, 'symmetric'),
                            (6, 443, 'internal'), (6, 30000, 'client')}
    server = _cells(a, 6, 443, 'server')
    assert (server['flows'], server['packets'], server['bytes']) == (2, 15, 1000 + 501)
    assert server['basis_tier_flows'] == 2
    assert server['tcp_syn_observed_flows'] == 1 and server['tcp_prefix_syn_receiver_flows'] == 1
    assert server['tcp_service_side_syn_receiver_flows'] == 1
    internal = _cells(a, 6, 443, 'internal')
    assert internal['flows'] == 1  # both endpoints in A: counted once
    assert internal['tcp_prefix_syn_receiver_flows'] == 1
    assert _cells(a, 17, 123, 'symmetric')['basis_equal_flows'] == 1
    client = _cells(a, 6, 30000, 'client')
    assert client['basis_syn_receiver_flows'] == 1
    assert client['tcp_syn_observed_flows'] == 1 and client['tcp_prefix_syn_receiver_flows'] == 0
    assert client['tcp_service_side_syn_receiver_flows'] == 1
    b = result.prefixes[B]
    no = service_port.NO_PORT
    assert set(b.cells) == {(17, 51820, 'server'), (6, 30000, 'server'), (6, 60000, 'client'),
                            (17, no, 'undetermined'), (6, no, 'undetermined'), (17, no, 'internal')}
    assert _cells(b, 6, 60000, 'client')['basis_syn_receiver_flows'] == 1
    assert _cells(b, 6, 60000, 'client')['tcp_service_side_syn_receiver_flows'] == 1
    assert _cells(b, 17, no, 'undetermined')['basis_undetermined_flows'] == 1
    assert _cells(b, 6, no, 'undetermined')['basis_undetermined_flows'] == 1
    assert _cells(b, 17, 51820, 'server')['basis_preferred_flows'] == 1
    assert _cells(b, 6, 30000, 'server')['tcp_prefix_syn_receiver_flows'] == 1
    # Overall: every IPv4 flow once, no role; IPv6 excluded.
    assert all(role == '' for _, _, role in result.overall.cells)
    assert result.overall.total('flows') == 12
    assert _cells(result.overall, 6, 443, '')['flows'] == 3
    assert _cells(result.overall, 17, 1000, '')['basis_tier_flows'] == 1


def test_totals_equal_ks_population_n(saved):
    result = _analyze(saved)
    ks = ks_analysis.analyze_run(saved[0], 'fixture', 'baseline', chunksize=3)
    for item in ks.prefixes:
        table = result.prefixes[item.prefix]
        assert table.total('flows') == item.population.flow_count
        assert table.total('packets') == item.population.packet_total
        assert table.total('bytes') == item.population.byte_total
    assert result.overall.total('flows') == ks.overall.flow_count
    assert {p.prefix: p.population.flow_count for p in ks.prefixes} == {A: 6, B: 6}


def test_chunk_size_does_not_change_results(saved):
    small, large = _analyze(saved, chunksize=1), _analyze(saved, chunksize=1000)
    assert small.overall == large.overall and small.prefixes == large.prefixes


def test_ks_refactor_keeps_results(saved):
    plain = ks_analysis.analyze_run(saved[0], 'fixture', 'baseline', chunksize=2)
    seen = []
    hooked = ks_analysis.analyze_run(saved[0], 'fixture', 'baseline', chunksize=2,
                                     extra_columns=analysis.EXTRA_COLUMNS, on_chunk=seen.append)
    assert plain.overall == hooked.overall
    assert [(p.prefix, p.population, p.ks) for p in plain.prefixes] == \
           [(p.prefix, p.population, p.ks) for p in hooked.prefixes]
    assert sum(len(batch.frame) for batch in seen) == 12
    with pytest.raises(ValueError, match='unknown flow column'):
        ks_analysis.analyze_run(saved[0], 'fixture', 'baseline', extra_columns=('nope',))


def _export(saved, tmp_path, name='bundle', **kwargs):
    kwargs.setdefault('selection_method', 'volume')
    return analysis.run_bundle(saved[0], 'fixture', kwargs.pop('run', 'baseline'), tmp_path / name,
                               chunksize=2, **kwargs)


def test_export_shares_sum_to_one_and_files_are_bound(saved, tmp_path):
    out, _ = _export(saved, tmp_path)
    summary = json.loads((out / 'summary.json').read_text())
    for name, record in summary['files'].items():
        assert sha256_file(out / name) == record['sha256']
    assert set(summary['files']) == {'composition.csv', 'prefix_summary.csv'}
    composition = pd.read_csv(out / 'composition.csv', keep_default_na=False)
    assert tuple(composition.columns) == analysis.COMPOSITION_COLUMNS
    for prefix, rows in composition.groupby('prefix'):
        for share in ('flow_share', 'packet_share', 'byte_share'):
            assert rows[share].sum() == pytest.approx(1.0, abs=1e-12)
    assert set(composition.prefix) == {analysis.OVERALL, A, B}
    assert (composition.loc[composition.prefix == analysis.OVERALL, 'prefix_role'] == '').all()
    stats = pd.read_csv(out / 'prefix_summary.csv', dtype=str, keep_default_na=False)
    assert tuple(stats.columns) == analysis.SUMMARY_COLUMNS
    stats = stats.set_index('prefix')
    row = stats.loc[A]
    assert (row.flows, row.top_flow_key, row.distinct_keys) == ('6', 'tcp/443', '4')
    assert float(row.top_flow_share) == pytest.approx(3 / 6)
    assert float(row.internal_flow_share) == pytest.approx(1 / 6)
    assert row.ks_flow_count == '6' and row.ks_match == ''
    assert stats.loc[B].top_packet_key == 'udp/51820'
    assert stats.loc[analysis.OVERALL].flows == '12'
    assert float(stats.loc[analysis.OVERALL].no_service_port_flow_share) == pytest.approx(3 / 12)
    assert stats.loc[analysis.OVERALL].undetermined_flow_share == ''
    row_b = stats.loc[B]
    assert (row_b.distinct_keys, row_b.top_flow_key) == ('3', 'tcp/30000')
    assert float(row_b.top_flow_share) == pytest.approx(1 / 6)
    assert float(row_b.undetermined_flow_share) == pytest.approx(2 / 6)
    assert float(row_b.no_service_port_flow_share) == pytest.approx(3 / 6)
    undetermined = composition[(composition.prefix == B) & (composition.service_port == '')]
    assert set(undetermined.prefix_role) == {'undetermined', 'internal'}
    assert summary['service_port_rule']['rule']['preferred_ports'] == [51820, 1194, 4500]
    assert summary['overall']['flow_count'] == 12
    assert (composition.selection_method == 'volume').all()
    with pytest.raises(FileExistsError):
        _export(saved, tmp_path)


def test_flow_detail_is_optional_and_consistent(saved, tmp_path):
    out, _ = _export(saved, tmp_path, flow_detail=True)
    with gzip.open(out / 'flow_detail.csv.gz', 'rt') as stream:
        detail = pd.read_csv(stream, keep_default_na=False)
    assert tuple(detail.columns) == analysis.DETAIL_COLUMNS
    assert len(detail) == 6 + 6
    f6 = detail.set_index(['prefix', 'flow_id'])
    assert tuple(f6.loc[(A, 'f6'), ['prefix_port', 'peer_port', 'service_port', 'prefix_role']]) == \
        (40000, 30000, '30000', 'client')
    assert tuple(f6.loc[(A, 'f4'), ['prefix_port', 'peer_port', 'prefix_role']]) == (443, 55000, 'internal')
    summary = json.loads((out / 'summary.json').read_text())
    assert tuple(f6.loc[(B, 'f12'), ['prefix_port', 'peer_port', 'service_port', 'rule_basis', 'prefix_role']]) \
        == (50003, 50004, '', 'undetermined', 'internal')
    assert tuple(f6.loc[(B, 'f9'), ['prefix_port', 'peer_port', 'service_port', 'rule_basis', 'prefix_role']]) \
        == (52000, 60000, '60000', 'syn_receiver', 'client')
    assert summary['files']['flow_detail.csv.gz']['row_count'] == 12


def test_overall_digest_is_independent_of_selection(saved, tmp_path):
    _selection_run(saved[0])
    main_out, _ = _export(saved, tmp_path, name='main')
    sel_out, result = _export(saved, tmp_path, name='sel', selection_run='top24-fixture',
                              selection_method='fixed_fixture')
    assert list(result.prefixes) == [SEL]
    digest = [json.loads((p / 'summary.json').read_text())['overall']['composition_sha256']
              for p in (main_out, sel_out)]
    assert digest[0] == digest[1]
    # 203.0.113.0/24: f0 f1 f3 f5 (one endpoint) and f7 (both: internal, once).
    assert result.prefixes[SEL].total('flows') == 5
    assert _cells(result.prefixes[SEL], 17, 1000, 'internal')['flows'] == 1


def _ks_bundle(saved, tmp_path, name, selection_run=None):
    ks = ks_analysis.analyze_run(saved[0], 'fixture', 'baseline', chunksize=2, selection_run=selection_run)
    return ks_analysis.export_results(ks, tmp_path / name)


def test_ks_bundle_supplies_selection_run_and_totals_match(saved, tmp_path):
    _selection_run(saved[0])
    bundle = _ks_bundle(saved, tmp_path, 'ks-top24', 'top24-fixture')
    out, result = analysis.run_bundle(saved[0], 'fixture', None, tmp_path / 'pc', chunksize=2,
                                      selection_method='fixed_fixture', ks_bundle=bundle)
    assert (result.run_name, result.selection_run) == ('baseline', 'top24-fixture')
    stats = pd.read_csv(out / 'prefix_summary.csv', dtype=str, keep_default_na=False).set_index('prefix')
    assert stats.loc[SEL].ks_match == 'True'
    ks_stats = pd.read_csv(bundle / 'prefix_stats.csv').set_index('prefix')
    assert int(stats.loc[SEL].flows) == ks_stats.loc[SEL].flow_count
    assert float(stats.loc[SEL].ks_distance) == ks_stats.loc[SEL].ks_distance
    summary = json.loads((out / 'summary.json').read_text())
    assert summary['ks_consistency']['ks_bundle']['selection_run'] == 'top24-fixture'


def test_ks_bundle_mismatches_stop(saved, tmp_path):
    _selection_run(saved[0])
    _selection_run(saved[0], name='other-fixture', prefixes=(SEL, A))
    bundle = _ks_bundle(saved, tmp_path, 'ks-top24', 'top24-fixture')
    with pytest.raises(ValueError, match='selection run mismatch'):
        _analyze(saved, run=None, ks_bundle=bundle, selection_run='other-fixture')
    with pytest.raises(ValueError, match='run mismatch'):
        _analyze(saved, run='other', ks_bundle=bundle)
    # A KS bundle of the main run's own selection has no selection run.
    plain = _ks_bundle(saved, tmp_path, 'ks-plain')
    with pytest.raises(ValueError, match='selection run mismatch'):
        _analyze(saved, ks_bundle=plain, selection_run='top24-fixture')
    # Totals are compared, and the bundle itself is hash-checked.
    stats = pd.read_csv(plain / 'prefix_stats.csv', dtype=str)
    stats.loc[0, 'flow_count'] = '999'
    stats.to_csv(plain / 'prefix_stats.csv', index=False)
    with pytest.raises(ValueError, match='sha256 mismatch'):
        _analyze(saved, ks_bundle=plain)
    summary = json.loads((plain / 'summary.json').read_text())
    summary['files']['prefix_stats.csv']['sha256'] = sha256_file(plain / 'prefix_stats.csv')
    (plain / 'summary.json').write_text(json.dumps(summary))
    with pytest.raises(ValueError, match='KS bundle totals differ'):
        _analyze(saved, ks_bundle=plain)
    # Same names but a regenerated selection ledger: input hashes must match.
    fresh = _ks_bundle(saved, tmp_path, 'ks-top24-2', 'top24-fixture')
    run = saved[0] / 'results/fixture/top24-fixture'
    manifest = json.loads((run / 'run_manifest.json').read_text())
    manifest['note'] = 'regenerated'
    (run / 'run_manifest.json').write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match='selection_run.manifest_sha256 differs'):
        _analyze(saved, run=None, ks_bundle=fresh)


def test_invalid_syn_receiver_and_method_stop(saved):
    flows = saved[2]['flows'][1].copy().astype(object)
    flows.loc[1, 'initial_syn_receiver_ip'] = '192.0.2.99'
    flows.loc[1, 'initial_syn_receiver_port'] = 443
    flows.to_csv(saved[2]['flows'][0], index=False)
    with pytest.raises(ValueError, match='not an endpoint'):
        _analyze(saved)
    with pytest.raises(ValueError, match='selection method'):
        _analyze(saved, selection_method='bad name')


def test_cli(saved, tmp_path, capsys):
    _selection_run(saved[0])
    bundle = _ks_bundle(saved, tmp_path, 'ks-top24', 'top24-fixture')
    args = ['aggregate', '--root', str(saved[0]), '--dataset', 'fixture', '--ks-bundle', str(bundle),
            '--selection-method', 'fixed_fixture', '--output', str(tmp_path / 'cli'), '--chunksize', '1']
    assert main(args) == 0
    assert 'selection run top24-fixture' in capsys.readouterr().out
    assert main(args) == 1
    assert main(['aggregate', '--root', str(saved[0]), '--dataset', 'fixture', '--selection-method',
                 'volume', '--output', str(tmp_path / 'no-run')]) == 1
    assert '--run is required' in capsys.readouterr().err


@pytest.mark.parametrize('protocol,port,name', [
    (6, 80, 'web'), (6, 443, 'web'), (6, 8080, 'web'), (6, 8443, 'web'),
    (17, 443, 'web'), (17, 3389, 'remote'),
])
def test_web12_service_endpoint(protocol, port, name):
    from mawi_global_analysis.traffic_class.analysis import load_rule

    rule = load_rule()[0]
    chosen, _, _ = service_port.classify([55000], [port], syn_receiver_side=[NONE],
                                         protocol=[protocol], class_lookup=rule.port_lookup())
    assert chosen[0] == port
    assert rule.classify('tcp' if protocol == 6 else 'udp', chosen[0]) == name
