"""Port detail and registry checks using saved synthetic bundles."""
from __future__ import annotations

import csv
import hashlib
import json

import pytest

from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.traffic_class import analysis
from mawi_global_analysis.traffic_class.iana_registry import SOURCE_URL, load_registry
from mawi_global_analysis.traffic_class.port_details import _read_ports, build_port_details, script_json

from test_traffic_class import A, B, ROOT, _bundles, _selection_run, saved  # noqa: F401


def _read(path):
    return json.loads(path.read_text())


def _write(path, value):
    path.write_text(json.dumps(value))


@pytest.fixture
def registry(tmp_path):
    path = tmp_path / 'iana.csv'
    path.write_text(
        'Service Name,Port Number,Transport Protocol,Description\n'
        'zero,0,tcp,Reserved for a special purpose\n'
        ',0,udp,Reserved\n'
        'example,443,tcp,Example TCP\n'
        'alternate,443,tcp,"Z description </script><em>alternate</em>"\n'
        'example-udp,443,udp,Example UDP\n'
        ',1000-1100,,Unassigned\n'
        ',1024,udp,Reserved\n'
        ',2000,tcp,De-registered\n'
        'legacy,4000-4001,,Protocol-unspecified name\n'
        'named-range,4100-4110,tcp,Assigned range\n'
        'named-single,4105,tcp,Overlapping entry\n'
        'no-port,,tcp,Ignore service-only registration\n',
        encoding='utf-8',
    )
    _write(path.with_suffix('.csv.json'), {
        'source_url': SOURCE_URL, 'retrieved_at': '2026-12-10T06:20:52Z', 'sha256': sha256_file(path),
    })
    return path


def test_registry_statuses_and_provenance(registry):
    snapshot = load_registry(registry)
    assert snapshot.provenance['sha256'] == sha256_file(registry)
    assert snapshot.provenance['source_url'] == SOURCE_URL
    assert snapshot.provenance['retrieved_at'] == '2026-12-10T06:20:52Z'
    assert snapshot.lookup('tcp', 0).status == 'reserved'
    assert snapshot.lookup('udp', 443).records == (('example-udp', 'Example UDP'),)
    assert snapshot.lookup('tcp', 443).records == (
        ('alternate', 'Z description </script><em>alternate</em>'), ('example', 'Example TCP'),
    )
    assert snapshot.lookup('tcp', 1024).status == 'unassigned'
    assert snapshot.lookup('udp', 1024).status == 'reserved'
    assert snapshot.lookup('tcp', 1100).status == 'unassigned'
    assert snapshot.lookup('tcp', 1101).status == 'not_listed'
    assert snapshot.lookup('tcp', 2000).status == 'other'
    assert snapshot.lookup('tcp', 4001).records == (('legacy', 'Protocol-unspecified name'),)
    assert snapshot.lookup('tcp', 4001).status == 'other'
    assert snapshot.lookup('tcp', 4105).records == (
        ('named-range', 'Assigned range'), ('named-single', 'Overlapping entry'),
    )
    assert snapshot.lookup('tcp', 49151).tier == 'user'
    assert snapshot.lookup('tcp', 49152).status == 'dynamic'
    assert snapshot.lookup('tcp', 65535).tier == 'dynamic'
    assert load_registry(None).lookup('udp', 53).status == 'unavailable'
    assert load_registry(None).lookup('tcp', None).status == 'undetermined'
    with registry.open('a') as stream:
        stream.write('tampered,23,tcp,No\n')
    with pytest.raises(ValueError, match='sha256 mismatch'):
        load_registry(registry)


@pytest.fixture
def bundles(saved, tmp_path):  # noqa: F811
    _selection_run(saved[0], prefixes=(A,))
    rule = tmp_path / 'saved.yaml'
    rule.write_text((ROOT / 'configs/traffic-classes.yaml').read_text().replace('name: web', 'name: web_saved'))
    traffic, comp = [], []
    for name, selection, method in [('main', None, 'volume'), ('fixed', 'top24-fixture', 'fixed_fixture')]:
        pc, ks = _bundles(saved, tmp_path, name, selection, method)
        comp.append(pc)
        traffic.append(analysis.export(analysis.classify(pc, ks, rule), tmp_path / f'tc-{name}'))
    rule.write_text('The original rule path is no longer readable as YAML.')
    return traffic, comp


def test_saved_rule_roles_and_shared_overall(bundles, registry):
    traffic, comp = bundles
    data, provenance = build_port_details([analysis.load_bundle(p) for p in traffic], comp[::-1], registry)
    assert 'web_saved' in data['classes'] and 'web' not in data['classes']
    assert len(data['targets']) == 4  # one Overall, two volume prefixes, one external prefix
    assert [list(method) for method in data['prefixes']] == [[A, B], [A]]
    assert data['prefixes'][0][A] != data['prefixes'][1][A]
    assert provenance['compositions'][0]['composition_sha256'] == sha256_file(comp[0] / 'composition.csv')
    assert provenance['iana_registry']['sha256'] == sha256_file(registry)
    ports = data['ports']
    keys = {(p[0], p[1]) for p in ports}
    assert ('tcp', None) in keys and ('udp', None) in keys and ('udp', 1000) in keys
    target = data['targets'][data['prefixes'][0][A]]
    rows = {tuple(ports[row[0]][:2]): tuple(row[1:]) for row in target}
    assert rows['tcp', 443][0] == 3  # server and client roles
    assert sum(row[1] for row in target) == 6
    assert all(ports[row[0]][2] != data['classes'].index('mail') for row in target)
    assert '</script>' not in script_json(data)
    assert json.loads(script_json(data)) == data


def _rebind_composition(traffic, comp):
    summary_path = comp / 'summary.json'
    summary = _read(summary_path)
    summary['files']['composition.csv']['sha256'] = sha256_file(comp / 'composition.csv')
    _write(summary_path, summary)
    path = traffic / 'summary.json'
    tc = _read(path)
    tc['inputs']['port_composition']['summary_sha256'] = sha256_file(summary_path)
    _write(path, tc)


def _edit_csv(path, edit):
    with path.open(newline='') as stream:
        reader = csv.DictReader(stream)
        rows = list(reader)
    edit(rows)
    with path.open('w', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=reader.fieldnames)
        writer.writeheader()
        writer.writerows(rows)


@pytest.mark.parametrize('field', ('dataset_id', 'run_name', 'selection_run', 'selection_method'))
def test_manifest_identity_mismatch(bundles, field):
    traffic, comp = bundles
    path = comp[0] / 'summary.json'
    record = _read(path)
    record[field] = 'different'
    _write(path, record)
    _rebind_composition(traffic[0], comp[0])
    with pytest.raises(ValueError, match='no matching port-composition bundle'):
        build_port_details([analysis.load_bundle(p) for p in traffic], comp)


@pytest.mark.parametrize('tamper', ('schema', 'manifest_hash', 'csv_hash', 'row_identity', 'rule', 'order'))
def test_provenance_validation(bundles, tamper):
    traffic, comp = bundles
    manifest = comp[0] / 'summary.json'
    expected = {'schema': 'port-composition-v2', 'manifest_hash': 'summary.json sha256',
                'csv_hash': 'composition.csv.*sha256', 'row_identity': 'row identifiers',
                'rule': 'class rule.*sha256', 'order': 'class rule order'}[tamper]
    if tamper in ('schema', 'manifest_hash'):
        data = _read(manifest)
        data.update(schema_version='port-composition-v1') if tamper == 'schema' else data.update(note='changed')
        _write(manifest, data)
    elif tamper == 'csv_hash':
        with (comp[0] / 'composition.csv').open('a') as stream:
            stream.write('tampered')
    elif tamper == 'row_identity':
        _edit_csv(comp[0] / 'composition.csv', lambda rows: rows[0].update(selection_method='fixed_fixture'))
        _rebind_composition(traffic[0], comp[0])
    else:
        path = traffic[0] / 'summary.json'
        tc = _read(path)
        if tamper == 'rule':
            tc['class_rule']['text'] += '\n# changed'
        else:
            tc['class_rule']['order'].reverse()
        _write(path, tc)
    with pytest.raises(ValueError, match=expected):
        build_port_details([analysis.load_bundle(traffic[0])], [comp[0]])


@pytest.mark.parametrize('field', ('flows', 'packets', 'bytes'))
def test_each_class_count_must_match(bundles, field):
    traffic, comp = bundles
    _edit_csv(comp[0] / 'composition.csv',
              lambda rows: rows[0].update({field: str(int(rows[0][field]) + 1)}))
    _rebind_composition(traffic[0], comp[0])
    with pytest.raises(ValueError, match='class_composition.csv.*flows/packets/bytes'):
        build_port_details([analysis.load_bundle(traffic[0])], [comp[0]])


def test_prefix_total_must_match(bundles):
    traffic, comp = bundles
    bundle = analysis.load_bundle(traffic[0])
    bundle['prefixes'].loc[bundle['prefixes'].prefix == B, 'bytes'] = '0'
    with pytest.raises(ValueError, match='prefix_classes.csv.*flows/packets/bytes'):
        build_port_details([bundle], [comp[0]])


def test_equal_overall_class_counts_do_not_hide_port_mismatch(bundles):
    traffic, comp = bundles

    def replace_port(rows):
        row = next(r for r in rows if r['prefix'] == 'overall_ipv4' and r['service_port'] == '1000')
        row['service_port'] = '1001'  # same fallback class and totals

    _edit_csv(comp[1] / 'composition.csv', replace_port)
    _rebind_composition(traffic[1], comp[1])
    with pytest.raises(ValueError, match='Overall protocol/service-port counts differ'):
        build_port_details([analysis.load_bundle(p) for p in traffic], comp)


@pytest.mark.parametrize('field', ('source_run_manifest_sha256', 'source_input_sha256', 'service_port_rule'))
def test_overall_must_share_source_and_service_port_rule(bundles, field):
    traffic, comp = bundles
    path = comp[1] / 'summary.json'
    summary = _read(path)
    if field == 'service_port_rule':
        text = summary[field]['text'].replace('otherwise: undetermined', 'otherwise: lower_port')
        summary[field].update(text=text, sha256=hashlib.sha256(text.encode()).hexdigest())
    else:
        summary['provenance'][field] = 'b' * 64
    _write(path, summary)
    _rebind_composition(traffic[1], comp[1])
    with pytest.raises(ValueError, match=field):
        build_port_details([analysis.load_bundle(p) for p in traffic], comp)


def test_safe_json_preserves_large_integer_representation():
    value = {'label': '</script>&', 'counts': [9007199254740991, '9007199254740993']}
    assert '<' not in script_json(value)
    assert json.loads(script_json(value)) == value


def test_aggregated_port_zero_is_distinct_from_blank(tmp_path):
    path = tmp_path / 'composition.csv'
    path.write_text('dataset,run,selection_run,selection_method,prefix,protocol,service_port,'
                    'prefix_role,flows,packets,bytes\n'
                    'fixture,run,,volume,overall_ipv4,tcp,0,,1,2,9007199254740993\n'
                    'fixture,run,,volume,overall_ipv4,tcp,,,2,3,4\n'
                    'fixture,run,,volume,overall_ipv4,udp,0,,3,4,5\n')
    ports = _read_ports(path, ('fixture', 'run', '', 'volume'), ['overall_ipv4'])
    assert ports['overall_ipv4'] == {
        ('tcp', 0): (1, 2, 9007199254740993), ('tcp', None): (2, 3, 4), ('udp', 0): (3, 4, 5),
    }
