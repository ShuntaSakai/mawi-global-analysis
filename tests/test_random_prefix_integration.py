import csv
import hashlib
from ipaddress import IPv4Network
import json
from pathlib import Path

import pytest

from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.random_prefix_selection import run
from test_random_prefix_validation import canonical, make_canonical, population_rows


def read_csv(path):
    with path.open(newline='') as stream:
        return list(csv.DictReader(stream))


@pytest.mark.parametrize('dataset', ['202604081400', 'caida-20240718-190000-dira'])
def test_random30_artifacts_and_independent_verify(tmp_path, dataset):
    flows = make_canonical(tmp_path, dataset, population_rows())
    path = run.run_random_selection(tmp_path, dataset, 'random', flows, chunksize=7)
    manifest = json.loads(path.read_text())
    artifacts = manifest['artifacts']
    rows = read_csv(path.parent / 'prefixes.csv')
    selected = {r['prefix'] for r in rows}
    assert len(rows) == len(selected) == 30
    assert tuple(rows[0]) == run.PREFIX_COLUMNS
    assert all(r['analysis_scope'] == 'native' and r['prefix_length'] == '24'
               and r['normalized_prefix_24'] == r['prefix'] and r['selected_for_analysis'] == 'True'
               for r in rows)
    assert [int(row['selection_rank']) for row in rows] == list(range(1, 31))
    assert all(int(row['observed_flow_count']) == 1 for row in rows)
    for row in rows:
        packets = 1 + int(row['prefix'].split('.')[2]) % 3
        assert int(row['observed_packet_count']) == packets
        assert int(row['observed_byte_count']) == 60 * packets
    population = read_csv(path.parent / 'selection_population.csv')
    assert [r['prefix'] for r in population] == [f'10.0.{i}.0/24' for i in range(40)]
    ranks = {r['prefix']: r['selection_rank'] for r in rows}
    assert all(r['selection_rank'] == ranks.get(r['prefix'], '') and
               r['selected_for_analysis'] == str(r['prefix'] in ranks) for r in population)
    assert not (path.parent / 'excluded_prefixes.csv').exists()
    assert manifest['schema_version'] == 'random-prefix-selection-run-v2'
    assert manifest['dataset_id'] == dataset
    assert manifest['population']['count'] == 40
    population_bytes = b''.join(IPv4Network(row['prefix']).network_address.packed for row in population)
    selected_bytes = b''.join(IPv4Network(row['prefix']).network_address.packed for row in rows)
    assert manifest['population']['population_sha256'] == hashlib.sha256(
        b'mawi-random24-set-v1\0' + population_bytes).hexdigest()
    assert manifest['selection']['sha256'] == hashlib.sha256(
        b'mawi-random24-selection-v1\0' + selected_bytes).hexdigest()
    assert manifest['input']['sha256'] == 'a' * 64
    assert manifest['validated_inputs']['source']['csv_sha256'] == sha256_file(flows)
    settings = manifest['config']['content']
    assert (settings['count'], settings['prefix_length'], settings['seed']) == (30, 24, 20260408)
    assert settings['algorithm_version'] == 1
    assert settings['replacement'] is settings['exclude_existing_selections'] is False
    assert settings['traffic_weighting'] is settings['scan_removal'] is False
    assert settings['minimum_traffic_thresholds'] == []
    assert set(artifacts) == {'prefixes', 'flow_prefix_membership', 'selection_population', 'selection_config'}
    for record in artifacts.values():
        assert sha256_file(Path(record['path'])) == record['sha256']
    assert manifest['implementation_sha256'] == run.implementation()
    assert 'git_commit' in manifest
    assert run.verify_run(path, chunksize=1)['status'] == 'valid'


def test_other_selections_are_not_read_or_excluded(canonical):
    root, flows = canonical
    before = run.run_random_selection(root, 'fixture', 'before', flows, chunksize=1)
    # One ledger overlaps the entire possible result. The other cannot be parsed.
    ledger = (before.parent / 'prefixes.csv').read_bytes()
    flow_run = before.parent.parent / 'flow'
    flow_run.mkdir()
    (flow_run / 'prefixes.csv').write_bytes(ledger)
    packet_run = before.parent.parent / 'packet'
    packet_run.mkdir()
    (packet_run / 'run_manifest.json').write_text('intentionally invalid')
    after = run.run_random_selection(root, 'fixture', 'after', flows, chunksize=13)
    previous, current = (json.loads(path.read_text()) for path in (before, after))
    for key in ('selection', 'population', 'validated_inputs'):
        assert current[key] == previous[key]
    for key, entry in current['artifacts'].items():
        assert entry['sha256'] == previous['artifacts'][key]['sha256']
    assert (flow_run / 'prefixes.csv').read_bytes() == ledger
    assert (packet_run / 'run_manifest.json').read_text() == 'intentionally invalid'


def test_selection_independent_of_row_order_and_endpoint_frequency(tmp_path):
    rows = population_rows()
    same_endpoints = [{**rows[0], 'src_port': 2000 + i} for i in range(45)]
    results = []
    for i, data in enumerate((rows, list(reversed(rows)), rows + same_endpoints)):
        root = tmp_path / str(i)
        flows = make_canonical(root, 'fixture', data)
        path = run.run_random_selection(root, 'fixture', 'random', flows, chunksize=i + 1)
        results.append(json.loads(path.read_text()))
    assert results[0]['selection'] == results[1]['selection'] == results[2]['selection']
    assert len({m['population']['population_sha256'] for m in results}) == 1
    assert results[2]['population']['audit']['included_flows'] == 85


@pytest.mark.parametrize('damage', ['prefixes', 'flow_prefix_membership', 'selection_population', 'selection_config'])
def test_tampered_output_rejected(canonical, damage):
    root, flows = canonical
    path = run.run_random_selection(root, 'fixture', 'tampered', flows)
    manifest = json.loads(path.read_text())
    entry = manifest['artifacts'][damage]
    artifact = Path(entry['path'])
    artifact.write_bytes(artifact.read_bytes() + b'bad\n')
    # Re-signing the file cannot bypass reconstruction.
    entry['sha256'] = sha256_file(artifact)
    path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match='artifact content/hash/count'):
        run.verify_run(path)


@pytest.mark.parametrize('target', ['flows.csv', 'flow_manifest.json'])
def test_verify_rejects_changes_to_source(canonical, target):
    root, flows = canonical
    path = run.run_random_selection(root, 'fixture', 'updated-input', flows)
    source = flows.with_name(target)
    source.write_bytes(source.read_bytes() + b'\n')
    with pytest.raises(ValueError, match='input changed'):
        run.verify_run(path)


def test_verify_pins_csv_even_when_flow_manifest_omits_hash(tmp_path):
    flows = make_canonical(tmp_path, 'fixture', population_rows(), record_csv_hash=False)
    path = run.run_random_selection(tmp_path, 'fixture', 'random', flows)
    flows.write_bytes(flows.read_bytes() + b'\n')
    with pytest.raises(ValueError, match='input changed'):
        run.verify_run(path)


def test_failure_before_publication_leaves_no_success(canonical, monkeypatch):
    root, flows = canonical

    def fail(*args, **kwargs):
        raise ValueError('intentional validation failure')

    monkeypatch.setattr(run, '_verify_staged', fail)
    with pytest.raises(ValueError, match='intentional'):
        run.run_random_selection(root, 'fixture', 'failed', flows)
    assert not (root / 'results/fixture/failed').exists()


def test_existing_run_directory_and_symlink_refused(canonical):
    root, flows = canonical
    existing = run.run_random_selection(root, 'fixture', 'exists', flows)
    before = {p: sha256_file(p) for p in existing.parent.iterdir()}
    parent = existing.parent.parent
    (parent / 'empty').mkdir()
    (parent / 'link').symlink_to(existing.parent, target_is_directory=True)
    for name in ('exists', 'empty', 'link'):
        with pytest.raises(FileExistsError):
            run.run_random_selection(root, 'fixture', name, flows)
    assert {p: sha256_file(p) for p in existing.parent.iterdir()} == before


def test_shortage_fails_without_success(tmp_path):
    flows = make_canonical(tmp_path, 'fixture', population_rows(29))
    with pytest.raises(ValueError, match='need 30, found 29'):
        run.run_random_selection(tmp_path, 'fixture', 'shortage', flows)
    assert not (tmp_path / 'results/fixture/shortage').exists()


def test_publication_link_failure_rolls_back_owned_files(canonical, monkeypatch):
    root, flows = canonical
    link = run.os.link

    def fail(src, dst):
        if Path(dst).name == 'run_manifest.json':
            assert (Path(dst).parent / 'selection_population.csv').is_file()
            raise OSError('intentional link failure')
        return link(src, dst)

    monkeypatch.setattr(run.os, 'link', fail)
    with pytest.raises(OSError, match='intentional'):
        run.run_random_selection(root, 'fixture', 'link-failed', flows)
    assert not (root / 'results/fixture/link-failed').exists()


def test_concurrent_destination_is_never_replaced(canonical, monkeypatch):
    root, flows = canonical
    publish = run.publish
    destination = root / 'results/fixture/concurrent'

    def race(work, output, completion):
        destination.mkdir()
        (destination / 'owner').write_text('another writer')
        return publish(work, output, completion)

    monkeypatch.setattr(run, 'publish', race)
    with pytest.raises(FileExistsError):
        run.run_random_selection(root, 'fixture', 'concurrent', flows)
    assert (destination / 'owner').read_text() == 'another writer'
    assert not (destination / 'run_manifest.json').exists()


@pytest.mark.parametrize('target', ['flows.csv', 'flow_manifest.json'])
def test_input_mutation_after_staged_validation_prevents_publication(canonical, monkeypatch, target):
    root, flows = canonical
    verify_staged = run._verify_staged
    source = flows.with_name(target)

    def change_after_check(*args, **kwargs):
        verify_staged(*args, **kwargs)
        source.write_bytes(source.read_bytes() + b'\n')

    monkeypatch.setattr(run, '_verify_staged', change_after_check)
    with pytest.raises(ValueError, match='input changed'):
        run.run_random_selection(root, 'fixture', 'changed-input', flows)
    assert not (root / 'results/fixture/changed-input').exists()


@pytest.mark.parametrize('change,error', [
    ({'schema_version': 'random-prefix-selection-run-v1'}, 'schema/status'),
    ({'status': 'running'}, 'schema/status'),
    ({'selection': {'count': 18, 'seed': 20260408}}, 'selection differs'),
    ({'selection': {'count': 30, 'seed': 9}}, 'selection differs'),
    ({'population': {'count': 999}}, 'population differs'),
])
def test_verify_rejects_incompatible_or_altered_manifest(canonical, change, error):
    root, flows = canonical
    path = run.run_random_selection(root, 'fixture', 'bad-manifest', flows)
    manifest = json.loads(path.read_text())
    manifest.update(change)
    path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match=error):
        run.verify_run(path)
