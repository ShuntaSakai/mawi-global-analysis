"""Immutable ranked /24 runs and reconstructive verification."""
from __future__ import annotations

from contextlib import ExitStack, closing
import csv
from datetime import UTC, datetime
import hashlib
from ipaddress import IPv4Network
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile

import yaml

from mawi_global_analysis.aguri_two_stage.stage import publish, save
from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.membership import MEMBERSHIP_COLUMNS
from .population import build_population, endpoints24, included, iter_flow_chunks, iter_population
from .ranking import ALGORITHM, MODE_COLUMN, SCHEMA, SELECTION_COUNT, select_prefixes, selection_hash
from .validation import check_name, recheck_inputs, validate_inputs

DEFAULT_RUNS = {mode: f'top24-{mode}-n30' for mode in MODE_COLUMN}
PREFIX_COLUMNS = ('prefix', 'prefix_length', 'normalized_prefix_24', 'selected_for_analysis',
                  'analysis_scope', 'selection_rank', 'observed_flow_count',
                  'observed_packet_count', 'observed_byte_count')
POPULATION_COLUMNS = ('prefix', 'observed_flow_count', 'observed_packet_count', 'observed_byte_count',
                      'selected_for_analysis', 'selection_rank', 'flow_selection_rank', 'packet_selection_rank')
OUTPUTS = {'prefixes': 'prefixes.csv', 'flow_prefix_membership': 'flow_prefix_membership.csv',
           'selection_population': 'selection_population.csv',
           'selection_config': 'selection_config.yaml'}


def implementation() -> dict:
    package = Path(__file__).resolve().parent
    shared = package.parent
    paths = [*package.glob('*.py'), *(shared / name for name in
             ('membership.py', 'hashing.py', 'config.py', 'flow_stage.py', 'aguri_two_stage/stage.py'))]
    return {str(p.relative_to(shared)): sha256_file(p) for p in sorted(paths)}


def config(mode: str) -> dict:
    return dict(mode=mode, algorithm=ALGORITHM, algorithm_version=1,
                count=SELECTION_COUNT, prefix_length=24,
                ranking=f'observed_{mode}_count descending',
                tie_break='IPv4 network address numeric ascending',
                population='distinct observed /24 networks of canonical IPv4 TCP/UDP src and dst endpoints',
                membership='src_ip OR dst_ip; count each flow once per prefix',
                totals='canonical flow count, sum(packet_count), sum(byte_count)',
                exclude_existing_selections=False, minimum_traffic_thresholds=[], scan_removal=False,
                canonical_byte_definition='sum of original Ethernet frame lengths (PCAP orig_len); byte_count = frame_byte_count')


def _cidr(address: int) -> str:
    return str(IPv4Network((address, 24)))


def _flush(stream) -> None:
    stream.flush()
    os.fsync(stream.fileno())


def _writer(stack: ExitStack, path: Path, columns: tuple):
    stream = stack.enter_context(path.open('w', newline='', encoding='utf-8'))
    writer = csv.writer(stream, lineterminator='\n')
    writer.writerow(columns)
    return stream, writer


def _write_csv(path: Path, columns: tuple, rows) -> None:
    with ExitStack() as stack:
        stream, writer = _writer(stack, path, columns)
        writer.writerows(rows)
        _flush(stream)


def _write_population(work: dict[str, Path], db: sqlite3.Connection, selected: dict) -> tuple[dict, dict]:
    # Preserve the original population CSV for flow and packet, including in all mode.
    columns = {mode: POPULATION_COLUMNS + (('byte_selection_rank',) if mode == 'byte' else ())
               for mode in work}
    ranks = {mode: {address: rank for rank, address in enumerate(addresses, 1)}
             for mode, addresses in selected.items()}
    selected_totals = {address: () for addresses in selected.values() for address in addresses}
    addresses_hash = hashlib.sha256(b'ranked24-addresses-v1\0')
    totals_hash = hashlib.sha256(b'ranked24-totals-v1\0')
    with ExitStack() as stack:
        outputs = {mode: _writer(stack, folder/OUTPUTS['selection_population'], columns[mode])
                   for mode, folder in work.items()}
        for address, flows, packets, size in iter_population(db):
            addresses_hash.update(address.to_bytes(4, 'big'))
            totals_hash.update(f'{address},{flows},{packets},{size}\n'.encode('ascii'))
            cidr = _cidr(address)
            if address in selected_totals:
                selected_totals[address] = (flows, packets, size)
            for mode, (_, writer) in outputs.items():
                rank = ranks[mode].get(address, '')
                writer.writerow((cidr, flows, packets, size, bool(rank), rank,
                                 ranks['flow'].get(address, ''), ranks['packet'].get(address, ''),
                                 *((rank,) if mode == 'byte' else ())))
        for stream, _ in outputs.values():
            _flush(stream)
    return selected_totals, dict(population_sha256=addresses_hash.hexdigest(),
                                 totals_sha256=totals_hash.hexdigest())


def _write_membership(flows: Path, work: dict[str, Path], selected: dict, *,
                      chunksize: int) -> tuple[dict, dict]:
    # The population pass has checked global flow-ID and tuple uniqueness. The
    # input checksums bind that pass and this pass to the same canonical CSV.
    counts = {mode: {address: [0, 0, 0] for address in selected[mode]} for mode in work}
    matched_prefixes = {mode: {address: _cidr(address) for address in counts[mode]} for mode in work}
    edge_counts = dict.fromkeys(work, 0)
    with ExitStack() as stack:
        outputs = {mode: _writer(stack, folder/OUTPUTS['flow_prefix_membership'], MEMBERSHIP_COLUMNS)
                   for mode, folder in work.items()}
        for chunk in iter_flow_chunks(flows, chunksize):
            for row in chunk:
                if not included(row):
                    continue
                src, dst = endpoints24(row)
                candidates = (src,) if src == dst else (src, dst)
                for mode, (_, writer) in outputs.items():
                    for address in candidates:
                        prefix = matched_prefixes[mode].get(address)
                        if prefix is None:
                            continue
                        for scope in ('native', 'normalized_24'):
                            writer.writerow((row['flow_id'], scope, prefix, src == address, dst == address))
                        edge_counts[mode] += 2
                        totals = counts[mode][address]
                        totals[0] += 1
                        totals[1] += row['packet_count']
                        totals[2] += row['byte_count']
        for stream, _ in outputs.values():
            _flush(stream)
    return counts, edge_counts


def _produce(work: dict[str, Path], validated: dict, chunksize: int) -> dict:
    flows = Path(validated['source']['path'])
    with tempfile.TemporaryDirectory(prefix='.ranked-population-', dir=next(iter(work.values())).parent) as temp:
        with closing(sqlite3.connect(Path(temp)/'population.sqlite')) as db:
            audit = build_population(flows, db, chunksize=chunksize)
            count = audit['population_count']
            if audit['input_rows'] != validated['source']['row_count']:
                raise ValueError('canonical row count mismatch')
            selected = select_prefixes(db, count, MODE_COLUMN if 'byte' in work else ('flow', 'packet'))
            totals, hashes = _write_population(work, db, selected)
    counts, edges = _write_membership(flows, work, selected, chunksize=chunksize)
    results = {}
    for mode, folder in work.items():
        addresses = selected[mode]
        if any(tuple(counts[mode][address]) != totals[address] for address in addresses):
            raise ValueError(f'{mode}: membership totals differ from population totals')
        prefixes = list(map(_cidr, addresses))
        _write_csv(folder/OUTPUTS['prefixes'], PREFIX_COLUMNS,
                   ((prefix, 24, prefix, True, 'native', rank, *totals[address])
                    for rank, (prefix, address) in enumerate(zip(prefixes, addresses), 1)))
        settings = config(mode)
        text = yaml.safe_dump(settings, sort_keys=True)
        config_path = folder/OUTPUTS['selection_config']
        with config_path.open('w', encoding='utf-8') as stream:
            stream.write(text)
            _flush(stream)
        results[mode] = dict(
            config=dict(content=settings, text=text, hash=sha256_file(config_path)),
            population=dict(count=count, audit=audit, **hashes),
            selection=dict(mode=mode, count=SELECTION_COUNT, algorithm=ALGORITHM, algorithm_version=1,
                           prefixes=prefixes, sha256=selection_hash(mode, addresses)),
            row_counts=dict(selection_population=count, flow_prefix_membership=edges[mode],
                            prefixes=SELECTION_COUNT, selection_config=1))
    return results


def _check_manifest_schema(manifest: dict) -> str:
    if not isinstance(manifest, dict) or manifest.get('schema_version') != SCHEMA or manifest.get('status') != 'success':
        raise ValueError('invalid ranked run schema/status')
    mode = manifest.get('selection', {}).get('mode')
    if mode not in MODE_COLUMN:
        raise ValueError('invalid ranked selection mode')
    return mode


def _verify_staged(work: dict[str, Path], manifests: dict, validated: dict, *, chunksize: int) -> None:
    code = implementation()
    for mode, manifest in manifests.items():
        if _check_manifest_schema(manifest) != mode:
            raise ValueError('ranked selection mode mismatch')
        if manifest.get('input') != {'sha256': validated['source']['capture_sha256']}:
            raise ValueError('ranked input capture identity mismatch')
        if manifest.get('validated_inputs') != validated:
            raise ValueError('ranked source identity mismatch')
        if manifest.get('implementation_sha256') != code:
            raise ValueError('ranked implementation identity mismatch')
        if set(manifest.get('artifacts', {})) != set(OUTPUTS):
            raise ValueError('ranked artifact inventory mismatch')
    with tempfile.TemporaryDirectory(prefix='.ranked-verify-', dir=next(iter(work.values())).parent) as temp:
        expected = {mode: Path(temp)/mode for mode in work}
        for folder in expected.values():
            folder.mkdir()
        results = _produce(expected, validated, chunksize)
        for mode, manifest in manifests.items():
            result = results[mode]
            for key in ('config', 'population', 'selection'):
                if manifest.get(key) != result[key]:
                    raise ValueError(f'ranked {key} differs from reconstructed selection')
            for key, name in OUTPUTS.items():
                entry = manifest['artifacts'][key]
                digest = sha256_file(work[mode]/name)
                if (digest != entry.get('sha256') or digest != sha256_file(expected[mode]/name)
                        or entry.get('row_count') != result['row_counts'][key]):
                    raise ValueError(f'ranked artifact content/hash/count mismatch: {key}')
    recheck_inputs(validated['tracked_inputs'])
    if implementation() != code:
        raise ValueError('implementation changed during verification')


def _git_commit() -> str | None:
    try:
        repo = Path(__file__).resolve().parents[3]
        return subprocess.check_output(['git', '-C', str(repo), 'rev-parse', 'HEAD'], text=True,
                                       stderr=subprocess.DEVNULL, timeout=10).strip()
    except (OSError, subprocess.SubprocessError):
        return None


def run_ranked_selections(root: Path, dataset_id: str, run_names: dict[str, str], flows: Path, *,
                          chunksize: int = 100000) -> dict[str, Path]:
    root = Path(root).expanduser().resolve()
    check_name(dataset_id)
    if not run_names or set(run_names) - MODE_COLUMN.keys():
        raise ValueError('expected flow, packet or byte selection mode')
    for name in run_names.values():
        check_name(name)
    if len(set(run_names.values())) != len(run_names):
        raise ValueError('selection modes require distinct run names')
    if type(chunksize) is not int or chunksize < 1:
        raise ValueError('chunksize must be positive')
    parent = root/'results'/dataset_id
    destinations = {mode: parent/name for mode, name in run_names.items()}
    for run in destinations.values():
        if run.exists() or run.is_symlink():
            raise FileExistsError(run)
    if any(path.is_symlink() for path in (root/'results', parent)):
        raise ValueError('output parent symlink not accepted')
    code = implementation()
    validated = validate_inputs(root, dataset_id, flows)
    commit = _git_commit()
    parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='.ranked-run-', dir=parent) as temp:
        work = {mode: Path(temp)/mode for mode in destinations}
        for folder in work.values():
            folder.mkdir()
        results = _produce(work, validated, chunksize)
        manifests = {}
        for mode, run in destinations.items():
            result = results[mode]
            artifacts = {key: dict(path=str(run/name), row_count=result['row_counts'][key],
                                   sha256=sha256_file(work[mode]/name)) for key, name in OUTPUTS.items()}
            manifests[mode] = dict(
                schema_version=SCHEMA, status='success', dataset_id=dataset_id, run_name=run.name,
                input={'sha256': validated['source']['capture_sha256']}, validated_inputs=validated,
                implementation_sha256=code, git_commit=commit, created_at=datetime.now(UTC).isoformat(),
                evidence_level='saved canonical selection; capture identity from flow manifest',
                stages=[dict(name='canonical_flows', status='reused'), dict(name='selection', status='completed'),
                        dict(name='membership', status='completed')],
                **{k: result[k] for k in ('config', 'population', 'selection')}, artifacts=artifacts)
        _verify_staged(work, manifests, validated, chunksize=chunksize)
        for mode, manifest in manifests.items():
            save(work[mode]/'run_manifest.json', manifest)
        recheck_inputs(validated['tracked_inputs'])
        if implementation() != code:
            raise ValueError('implementation changed during processing')
        for mode, run in destinations.items():
            publish(work[mode], run, 'run_manifest.json')
    return {mode: run/'run_manifest.json' for mode, run in destinations.items()}


def run_ranked_selection(root: Path, dataset_id: str, run_name: str, flows: Path, *,
                         mode: str, chunksize: int = 100000) -> Path:
    return run_ranked_selections(root, dataset_id, {mode: run_name}, flows, chunksize=chunksize)[mode]


def verify_runs(paths: list[Path], *, chunksize: int = 100000) -> dict[str, dict]:
    work, manifests = {}, {}
    saved_identity = None
    for path in paths:
        path = Path(path).expanduser().resolve()
        manifest = json.loads(path.read_text(encoding='utf-8'))
        mode = _check_manifest_schema(manifest)
        if mode in manifests:
            raise ValueError('verify accepts at most one manifest per selection mode')
        check_name(manifest['dataset_id'])
        check_name(manifest['run_name'])
        saved = manifest['validated_inputs']
        root = Path(saved['root'])
        expected = root/'results'/manifest['dataset_id']/manifest['run_name']/'run_manifest.json'
        if path != expected:
            raise ValueError('ranked manifest path/name mismatch')
        flows = Path(saved['source']['path'])
        source_paths = {str(flows), str(flows.with_name('flow_manifest.json').resolve())}
        if set(saved['tracked_inputs']) != source_paths:
            raise ValueError('ranked input inventory mismatch')
        if saved_identity is not None and (saved != saved_identity or manifest['dataset_id'] != saved_identity['dataset_id']):
            raise ValueError('joint verification requires identical canonical input and dataset')
        saved_identity = saved
        if set(manifest.get('artifacts', {})) != set(OUTPUTS):
            raise ValueError('ranked artifact inventory mismatch')
        for key, name in OUTPUTS.items():
            if manifest['artifacts'][key]['path'] != str(path.parent/name):
                raise ValueError('ranked artifact path mismatch')
        work[mode], manifests[mode] = path.parent, manifest
    if not manifests:
        raise ValueError('verify requires at least one manifest')
    recheck_inputs(saved_identity['tracked_inputs'])
    validated = validate_inputs(root, manifest['dataset_id'], flows)
    _verify_staged(work, manifests, validated, chunksize=chunksize)
    return {mode: dict(status='valid', manifest=str(work[mode]/'run_manifest.json'),
                       selected_count=data['selection']['count'], selection_sha256=data['selection']['sha256'])
            for mode, data in manifests.items()}


def verify_run(path: Path, *, chunksize: int = 100000) -> dict:
    return next(iter(verify_runs([path], chunksize=chunksize).values()))
