"""Synthetic end-to-end checks for the Overall audit and existing dashboard."""
from __future__ import annotations

import csv
import json

import pytest

from mawi_global_analysis.traffic_class import analysis
from mawi_global_analysis.traffic_class.cli import main

from test_port_composition import A, _save_run
from test_traffic_class import _bundles, class_table_45, font  # noqa: F401 (fixtures)


def _rows(path):
    with path.open(newline='') as stream:
        return list(csv.DictReader(stream))


@pytest.fixture
def audit_inputs(tmp_path, class_table_45):
    left, right = '192.0.2.1', '198.18.0.1'
    specs = [(left, a, right, b, protocol, packets, syn) for a, b, protocol, packets, syn in (
        (3389, 3307, 17, 7, None), (80, 443, 6, 2, None), (53, 123, 17, 4, None),
        (80, 81, 17, 1, None), (81, 80, 17, 2, None), (128, 80, 17, 1, None),
        (65000, 65535, 17, 9, None), (80, 443, 6, 8, (right, 443)),
        (3389, 55000, 17, 11, None), (80, 80, 17, 13, None),
    )]
    specs.extend((left, 50000 + i, right, 61000, 17, 10 + i, None) for i in range(24))
    specs.append(('2001:db8::1', 50000, '2001:db8::2', 61000, 17, 99, None))
    saved = _save_run(tmp_path / 'source', 'fixture', specs, (A,))
    composition, ks = _bundles(saved, tmp_path)
    rule = tmp_path / 'before.yaml'
    rule.write_text(class_table_45.read_text().replace('    udp: [3389]\n', ''))
    before = analysis.export(analysis.classify(composition, ks, rule), tmp_path / 'before')
    after = analysis.export(analysis.classify(composition, ks, class_table_45), tmp_path / 'after')
    registry = tmp_path / 'iana.csv'
    registry.write_text('Service Name,Port Number,Transport Protocol,Description\n'
                        'http,80,tcp,HTTP\nhttp,80,udp,HTTP\n'
                        'imap,143,tcp,IMAP\n,143,udp,Reserved\n')
    args = ['audit-undetermined', '--before', str(before), '--after', str(after),
            '--composition', str(composition), '--root', str(saved[0]),
            '--iana-registry', str(registry), '--chunksize', '2']
    return args, composition, after, registry, saved[2]['flows'][0]


def test_audit_counts_categories_pairs_and_rankings(audit_inputs, tmp_path, capsys):
    args, _, _, _, _ = audit_inputs
    output = tmp_path / 'audit'
    assert main([*args, '--output', str(output)]) == 0
    summary = _rows(output / 'undetermined_summary.csv')
    assert len(summary) == 10
    counts = {(r['category'], r['protocol']): tuple(int(r[k]) for k in ('flows', 'packets', 'bytes'))
              for r in summary}
    assert counts['one_known', 'udp'] == (1, 7, 700)
    assert counts['same_class', 'tcp'] == (1, 2, 201)
    assert counts['different_classes', 'udp'] == (1, 4, 402)
    assert counts['well_known', 'udp'] == (3, 4, 412)
    assert counts['other', 'udp'][:2] == (25, 525)
    assert counts['one_known', 'tcp'] == (0, 0, 0)
    pairs = _rows(output / 'undetermined_port_pairs.csv')
    udp_80 = next(row for row in pairs if (row['port_a'], row['port_b']) == ('80', '81'))
    assert (udp_80['protocol'], udp_80['class_a'], udp_80['other_protocol_class_a'], udp_80['iana_names_a'],
            udp_80['flows'], udp_80['packets']) == ('udp', '', 'web', 'http', '2', '3')
    assert not any(row['port_a'] == row['port_b'] for row in pairs)
    top = _rows(output / 'undetermined_top20.csv')
    assert sum(row['protocol'] == 'udp' and row['rank_by'] == 'bytes' for row in top) == 20
    assert next(row for row in top if row['protocol'] == 'udp' and row['rank_by'] == 'flows')['port_a'] == '80'
    assert next(row for row in top if row['protocol'] == 'udp' and row['rank_by'] == 'packets')['port_a'] == '50023'
    iana = {r['port']: r for r in _rows(output / 'tcp_only_iana.csv')}
    assert len(iana) == 25
    assert iana['80']['same_service'] == 'True'
    assert iana['143']['udp_status'] == 'reserved' and iana['143']['same_service'] == 'False'
    manifest = json.loads((output / 'summary.json').read_text())
    assert manifest['reclassification'] == {'protocol': 'udp', 'service_port': 3389,
                                            'from': 'other_registered', 'to': 'remote',
                                            'flows': 1, 'packets': 11, 'bytes': 1108}
    assert main([*args, '--output', str(output)]) == 1
    assert 'will not be overwritten' in capsys.readouterr().err


def test_audit_rejects_a_changed_canonical_source(audit_inputs, tmp_path, capsys):
    args, _, _, _, flows = audit_inputs
    with flows.open('a') as stream:
        stream.write('\n')
    output = tmp_path / 'invalid'
    assert main([*args, '--output', str(output)]) == 1
    assert 'canonical' in capsys.readouterr().err
    assert not output.exists()


def test_render_includes_optional_verified_audit(audit_inputs, tmp_path, font, capsys):
    args, composition, after, registry, _ = audit_inputs
    audit = tmp_path / 'audit'
    assert main([*args, '--output', str(audit)]) == 0
    render = ['render', '--input', str(after), '--font', font, '--dpi', '60']
    output = tmp_path / 'figures'
    assert main([*render, '--undetermined-audit', str(audit), '--output', str(output)]) == 1
    assert '--composition' in capsys.readouterr().err
    render += ['--composition', str(composition), '--iana-registry', str(registry)]
    assert main([*render, '--undetermined-audit', str(audit), '--output', str(output)]) == 0
    html = (output / 'dashboard.html').read_text()
    data = json.loads(html.split('id="port-detail-data" type="application/json">', 1)[1].split('</script>', 1)[0])
    assert len(data['undetermined']['categories']) == 10
    assert ['udp', 80, 'web', 'http'] in data['undetermined']['reference_ports']
    assert '追加診断は Overall のみ' in html
    latest = tmp_path / 'figures-without-audit'
    assert main([*render, '--output', str(latest)]) == 0
    old_html = (latest / 'dashboard.html').read_text()
    old_data = json.loads(old_html.split('id="port-detail-data" type="application/json">', 1)[1].split('</script>', 1)[0])
    assert 'undetermined' not in old_data
    invalid = tmp_path / 'figures-invalid'
    summary_path = audit / 'summary.json'
    raw_summary = summary_path.read_text()
    stale = json.loads(raw_summary)
    stale['inputs']['canonical_flows']['size_and_mtime']['mtime_ns'] -= 1
    summary_path.write_text(json.dumps(stale))
    assert main([*render, '--undetermined-audit', str(audit), '--output', str(invalid)]) == 1
    assert 'canonical flow provenance differs' in capsys.readouterr().err
    assert not invalid.exists()
    summary_path.write_text(raw_summary)
    for name in ('undetermined_top20.csv', 'undetermined_port_pairs.csv'):
        path = audit / name
        raw = path.read_bytes()
        path.write_bytes(raw + b'tampered')
        assert main([*render, '--undetermined-audit', str(audit), '--output', str(invalid)]) == 1
        assert name + ' missing or sha256 mismatch' in capsys.readouterr().err
        assert not invalid.exists()
        path.write_bytes(raw)
