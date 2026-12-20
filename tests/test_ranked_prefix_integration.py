import csv
import hashlib
from ipaddress import IPv4Network
import json
from pathlib import Path

import pytest

from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.ranked_prefix_selection import run
from test_ranked_prefix_validation import canonical, make_canonical, population_rows


def read_csv(path):
    with path.open(newline='') as stream:
        return list(csv.DictReader(stream))


@pytest.mark.parametrize('dataset', ['202604081400', 'caida-20240718-190000-dira'])
def test_ranked30_artifacts_and_independent_verify(tmp_path, dataset):
    flows = make_canonical(tmp_path, dataset, population_rows())
    path = run.run_ranked_selection(tmp_path, dataset, 'ranked', flows, mode='flow', chunksize=7)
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
    assert manifest['schema_version'] == 'ranked-prefix-selection-run-v1'
    assert manifest['dataset_id'] == dataset
    assert manifest['population']['count'] == 40
    population_bytes = b''.join(IPv4Network(row['prefix']).network_address.packed for row in population)
    selected_bytes = b''.join(IPv4Network(row['prefix']).network_address.packed for row in rows)
    assert manifest['population']['population_sha256'] == hashlib.sha256(
        b'ranked24-addresses-v1\0' + population_bytes).hexdigest()
    assert manifest['selection']['sha256'] == hashlib.sha256(
        b'ipv4-24-exact-count-rank-v1\0flow\0' + selected_bytes).hexdigest()
    assert manifest['input']['sha256'] == 'a' * 64
    assert manifest['validated_inputs']['source']['csv_sha256'] == sha256_file(flows)
    settings = manifest['config']['content']
    assert (settings['count'], settings['prefix_length'], settings['mode']) == (30, 24, 'flow')
    assert settings['algorithm_version'] == 1
    assert not settings['exclude_existing_selections']
    assert not settings['scan_removal']
    assert settings['minimum_traffic_thresholds'] == []
    assert set(artifacts) == {'prefixes', 'flow_prefix_membership', 'selection_population', 'selection_config'}
    for record in artifacts.values():
        assert sha256_file(Path(record['path'])) == record['sha256']
    assert manifest['implementation_sha256'] == run.implementation()
    assert 'git_commit' in manifest
    assert run.verify_run(path, chunksize=1)['status'] == 'valid'


def test_other_selections_are_not_read_or_excluded(canonical):
    root, flows = canonical
    before = run.run_ranked_selection(root, 'fixture', 'before', flows, mode='flow', chunksize=1)
    # One ledger overlaps the entire possible result. The other cannot be parsed.
    ledger = (before.parent / 'prefixes.csv').read_bytes()
    flow_run = before.parent.parent / 'flow'
    flow_run.mkdir()
    (flow_run / 'prefixes.csv').write_bytes(ledger)
    packet_run = before.parent.parent / 'packet'
    packet_run.mkdir()
    (packet_run / 'run_manifest.json').write_text('intentionally invalid')
    after = run.run_ranked_selection(root, 'fixture', 'after', flows, mode='flow', chunksize=13)
    previous, current = (json.loads(path.read_text()) for path in (before, after))
    for key in ('selection', 'population', 'validated_inputs'):
        assert current[key] == previous[key]
    for key, entry in current['artifacts'].items():
        assert entry['sha256'] == previous['artifacts'][key]['sha256']
    assert (flow_run / 'prefixes.csv').read_bytes() == ledger
    assert (packet_run / 'run_manifest.json').read_text() == 'intentionally invalid'


def test_selection_independent_of_row_order_and_chunking(tmp_path):
    rows = population_rows()
    results = []
    for i, data in enumerate((rows, list(reversed(rows)), rows)):
        root = tmp_path / str(i)
        flows = make_canonical(root, 'fixture', data)
        path = run.run_ranked_selection(root, 'fixture', 'ranked', flows, mode='flow', chunksize=i + 1)
        results.append(json.loads(path.read_text()))
    assert results[0]['selection'] == results[1]['selection'] == results[2]['selection']
    assert len({m['population']['population_sha256'] for m in results}) == 1
    assert results[0]['population'] == results[1]['population'] == results[2]['population']


@pytest.mark.parametrize('damage', ['prefixes', 'flow_prefix_membership', 'selection_population', 'selection_config'])
def test_tampered_output_rejected(canonical, damage):
    root, flows = canonical
    path = run.run_ranked_selection(root, 'fixture', 'tampered', flows, mode='flow')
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
    path = run.run_ranked_selection(root, 'fixture', 'updated-input', flows, mode='flow')
    source = flows.with_name(target)
    source.write_bytes(source.read_bytes() + b'\n')
    with pytest.raises(ValueError, match='input changed'):
        run.verify_run(path)


def test_verify_pins_csv_even_when_flow_manifest_omits_hash(tmp_path):
    flows = make_canonical(tmp_path, 'fixture', population_rows(), record_csv_hash=False)
    path = run.run_ranked_selection(tmp_path, 'fixture', 'ranked', flows, mode='flow')
    flows.write_bytes(flows.read_bytes() + b'\n')
    with pytest.raises(ValueError, match='input changed'):
        run.verify_run(path)


def test_failure_before_publication_leaves_no_success(canonical, monkeypatch):
    root, flows = canonical

    def fail(*args, **kwargs):
        raise ValueError('intentional validation failure')

    monkeypatch.setattr(run, '_verify_staged', fail)
    with pytest.raises(ValueError, match='intentional'):
        run.run_ranked_selection(root, 'fixture', 'failed', flows, mode='flow')
    assert not (root / 'results/fixture/failed').exists()


def test_existing_run_directory_and_symlink_refused(canonical):
    root, flows = canonical
    existing = run.run_ranked_selection(root, 'fixture', 'exists', flows, mode='flow')
    before = {p: sha256_file(p) for p in existing.parent.iterdir()}
    parent = existing.parent.parent
    (parent / 'empty').mkdir()
    (parent / 'link').symlink_to(existing.parent, target_is_directory=True)
    for name in ('exists', 'empty', 'link'):
        with pytest.raises(FileExistsError):
            run.run_ranked_selection(root, 'fixture', name, flows, mode='flow')
    assert {p: sha256_file(p) for p in existing.parent.iterdir()} == before


def test_shortage_fails_without_success(tmp_path):
    flows = make_canonical(tmp_path, 'fixture', population_rows(29))
    with pytest.raises(ValueError, match='need 30, found 29'):
        run.run_ranked_selection(tmp_path, 'fixture', 'shortage', flows, mode='flow')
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
        run.run_ranked_selection(root, 'fixture', 'link-failed', flows, mode='flow')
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
        run.run_ranked_selection(root, 'fixture', 'concurrent', flows, mode='flow')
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
        run.run_ranked_selection(root, 'fixture', 'changed-input', flows, mode='flow')
    assert not (root / 'results/fixture/changed-input').exists()


@pytest.mark.parametrize('change,error', [
    ({'schema_version': 'random-prefix-selection-run-v2'}, 'schema/status'),
    ({'status': 'running'}, 'schema/status'),
    ({'selection': {'count': 18, 'mode': 'flow'}}, 'selection differs'),
    ({'selection': {'count': 30, 'mode': 'flow', 'prefixes': []}}, 'selection differs'),
    ({'population': {'count': 999}}, 'population differs'),
])
def test_verify_rejects_incompatible_or_altered_manifest(canonical, change, error):
    root, flows = canonical
    path = run.run_ranked_selection(root, 'fixture', 'bad-manifest', flows, mode='flow')
    manifest = json.loads(path.read_text())
    manifest.update(change)
    path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match=error):
        run.verify_run(path)


def test_batch_shares_one_population_and_membership_pass_per_generation(canonical, monkeypatch):
    root, flows = canonical
    calls = []
    for name in ('build_population', '_write_membership'):
        original = getattr(run, name)

        def counted(*args, name=name, original=original, **kwargs):
            calls.append(name)
            return original(*args, **kwargs)

        monkeypatch.setattr(run, name, counted)
    paths = run.run_ranked_selections(root, 'fixture', run.DEFAULT_RUNS, flows, chunksize=3)
    passes = ['build_population', '_write_membership']
    assert calls == passes * 2  # generation and independent staged verification
    assert set(run.verify_runs(list(paths.values()), chunksize=9)) == {'flow', 'packet', 'byte'}
    assert calls == passes * 3
    first, second, third = (json.loads(p.read_text()) for p in paths.values())
    assert first['population'] == second['population'] == third['population']
    assert first['selection']['prefixes'] != second['selection']['prefixes']
    columns = ('prefix', 'observed_flow_count', 'observed_packet_count', 'observed_byte_count',
               'flow_selection_rank', 'packet_selection_rank')
    ledgers = [[tuple(row[col] for col in columns) for row in read_csv(p.parent/'selection_population.csv')]
               for p in paths.values()]
    assert ledgers[0] == ledgers[1] == ledgers[2]
    assert sum(bool(row[-2]) for row in ledgers[0]) == sum(bool(row[-1]) for row in ledgers[0]) == 30


def test_joint_verification_rejects_distinct_inputs(tmp_path):
    runs = []
    for mode in ('flow', 'packet'):
        root = tmp_path/mode
        rows = population_rows(40 if mode == 'flow' else 41)
        flows = make_canonical(root, 'fixture', rows)
        runs.append(run.run_ranked_selection(root, 'fixture', mode, flows, mode=mode))
    with pytest.raises(ValueError, match='identical canonical input'):
        run.verify_runs(runs)


def test_membership_and_population_total_disagreement_prevents_publication(canonical, monkeypatch):
    root, flows = canonical
    write = run._write_membership

    def wrong_totals(*args, **kwargs):
        totals, counts = write(*args, **kwargs)
        next(iter(totals['packet'].values()))[1] += 1
        return totals, counts

    monkeypatch.setattr(run, '_write_membership', wrong_totals)
    with pytest.raises(ValueError, match='packet: membership totals differ'):
        run.run_ranked_selections(root, 'fixture', run.DEFAULT_RUNS, flows)
    assert all(not (root/'results/fixture'/name).exists() for name in run.DEFAULT_RUNS.values())


def test_ranks_and_totals_beyond_sqlite_integer_range(tmp_path):
    rows = population_rows()
    for i, count in ((0, 2**63), (1, 2**63 + 1)):
        for row in (rows[i], {**rows[i], 'src_port': 2000}):
            row.update(packet_count=count, byte_count=count * 100, frame_byte_count=count * 100)
            if row is not rows[i]:
                rows.append(row)
    flows = make_canonical(tmp_path, 'fixture', rows)
    paths = run.run_ranked_selections(tmp_path, 'fixture', run.DEFAULT_RUNS, flows, chunksize=2)
    top = read_csv(paths['packet'].parent/'prefixes.csv')[:2]
    assert [row['prefix'] for row in top] == ['10.0.1.0/24', '10.0.0.0/24']
    assert [int(row['observed_packet_count']) for row in top] == [2**64 + 2, 2**64]
    assert [int(row['observed_byte_count']) for row in top] == [(2**64 + 2) * 100, (2**64) * 100]
    assert read_csv(paths['byte'].parent/'prefixes.csv')[:2] == top
    assert run.verify_runs(list(paths.values()), chunksize=100)['packet']['status'] == 'valid'


def test_altered_rank_rejected_even_with_rehashed_ledger(canonical):
    root, flows = canonical
    path = run.run_ranked_selection(root, 'fixture', 'ranks', flows, mode='packet')
    manifest = json.loads(path.read_text())
    entry = manifest['artifacts']['prefixes']
    ledger = Path(entry['path'])
    with ledger.open(newline='') as stream:
        rows = list(csv.reader(stream))
    rank = rows[0].index('selection_rank')
    rows[1][rank], rows[2][rank] = rows[2][rank], rows[1][rank]
    with ledger.open('w', newline='') as stream:
        csv.writer(stream, lineterminator='\n').writerows(rows)
    entry['sha256'] = sha256_file(ledger)
    path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match='artifact content/hash/count mismatch: prefixes'):
        run.verify_run(path)
