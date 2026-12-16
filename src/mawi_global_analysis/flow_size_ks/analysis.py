"""Exact per-prefix flow-size frequencies and KS distance versus Overall IPv4.

Reads only saved, manifest-recorded artifacts of one successful corrected
baseline run (``run_pipeline.py``; Aguri3 with its default packet/byte
selection). Never reads a PCAP and never modifies an input.

Semantics (see ``docs/guide/flow-size-ks.md``):

* Flow size is the canonical ``packet_count`` of a bidirectional TCP/UDP flow.
* Overall is every canonical IPv4 TCP/UDP flow of the run (IPv6 flows are
  excluded).
* Each selected **native** prefix (``selected_for_analysis``; no /24
  normalization) contains the IPv4 flows whose ``src_ip OR dst_ip`` lies in it.
  The population is recomputed from canonical endpoints and must agree with the
  saved native membership edges (count and order-independent flow_id
  fingerprint per prefix).
* KS is the exact descriptive distance of :mod:`.metrics`; no p-value.

With ``selection_run`` the selected native prefixes come instead from another
run's hash-verified ``prefixes.csv`` (e.g. a two-stage Aguri or ranked /24
run), while Overall and every flow still come from the main run. Each
recomputed population must have the same flow count as that run's native
membership edges; whether the flow IDs also agree is recorded.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable
import csv
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import tempfile
from typing import Any

import numpy as np
import pandas as pd

from mawi_global_analysis.flow_length import Inspection, _bools, _chunks, _integers, inspect_run
from mawi_global_analysis.flow_stage import FLOW_COLUMNS
from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.ranked_prefix_selection.ranking import (
    ALGORITHM as RANKED_ALGORITHM, SCHEMA as RANKED_SCHEMA, SELECTION_COUNT, SELECTION_METHODS, selection_hash,
)
from mawi_global_analysis.membership import MEMBERSHIP_COLUMNS

from .metrics import KsResult, ks_exact, ks_numpy

SCHEMA = 'flow-size-ks-v1'
OVERALL = 'overall_ipv4'
FREQUENCY_COLUMNS = ('distribution', 'packet_count', 'frequency')
STATS_COLUMNS = (
    'prefix', 'prefix_length', 'flow_count', 'packet_count_total', 'byte_count_total',
    'ks_distance', 'ks_numerator', 'ks_denominator', 'x_star',
    'overall_cdf_at_x_star', 'prefix_cdf_at_x_star',
)
FLOW_USE = ('flow_id', 'ip_version', 'protocol', 'src_ip', 'dst_ip', 'packet_count', 'byte_count')
_OCTET = r'(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)'  # no leading zeros, like ipaddress
_IPV4 = rf'{_OCTET}\.{_OCTET}\.{_OCTET}\.{_OCTET}'
_CROSS_CHECK_TOLERANCE = 1e-12


@dataclass
class Population:
    """Exact integer description of one flow population."""

    flow_count: int = 0
    packet_total: int = 0
    byte_total: int = 0
    frequencies: dict[int, int] = field(default_factory=dict)

    def add(self, packets: np.ndarray, byte_counts: np.ndarray) -> None:
        if not len(packets):
            return
        self.flow_count += int(len(packets))
        # Summed as Python ints, so totals can never overflow int64.
        self.packet_total += int(packets.astype(object).sum())
        self.byte_total += int(byte_counts.astype(object).sum())
        values, counts = np.unique(packets, return_counts=True)
        for value, count in zip(values.tolist(), counts.tolist()):
            self.frequencies[value] = self.frequencies.get(value, 0) + count


@dataclass
class PrefixResult:
    prefix: str
    prefix_length: int
    population: Population
    ks: KsResult | None  # None only for an empty population


@dataclass
class FlowBatch:
    """One chunk of IPv4 flows exactly as the KS populations see them.

    ``frame`` holds the IPv4 rows (index reset) with :data:`FLOW_USE` and any
    requested extra columns as strings; the arrays are aligned with it.
    ``src_in``/``dst_in`` give per selected prefix whether each endpoint lies
    in it; a flow belongs to the prefix iff ``src_in | dst_in``.
    """

    frame: pd.DataFrame
    src: np.ndarray
    dst: np.ndarray
    packets: np.ndarray
    byte_counts: np.ndarray
    src_in: dict[str, np.ndarray]
    dst_in: dict[str, np.ndarray]


@dataclass
class AnalysisResult:
    dataset_id: str
    run_name: str
    overall: Population
    prefixes: list[PrefixResult]
    audit: dict[str, int]
    provenance: dict[str, Any]


def _ipv4_to_int(values: pd.Series, label: str) -> np.ndarray:
    if not values.str.fullmatch(_IPV4).all():
        raise ValueError(f'{label}: invalid IPv4 address')
    octets = values.str.split('.', expand=True).astype(np.int64).to_numpy()
    if (octets > 255).any():
        raise ValueError(f'{label}: invalid IPv4 address')
    return (octets[:, 0] << 24) | (octets[:, 1] << 16) | (octets[:, 2] << 8) | octets[:, 3]


def _fingerprint(flow_ids: pd.Series) -> int:
    """Order-independent 64-bit multiset fingerprint of flow IDs (sum of hashes)."""
    if not len(flow_ids):
        return 0
    hashes = pd.util.hash_pandas_object(flow_ids.reset_index(drop=True), index=False)
    return int(hashes.to_numpy(np.uint64).sum(dtype=np.uint64))


def _file_state(paths: dict[str, Path]) -> dict[str, tuple[int, int]]:
    return {name: (path.stat().st_size, path.stat().st_mtime_ns) for name, path in paths.items()}


def _input_paths(root: Path, dataset_id: str, run_name: str) -> dict[str, Path]:
    """Resolve the manifest and its consumed artifacts *before* inspection.

    The snapshot taken from these paths is compared after inspection and after
    the full read, so a change at any time during the analysis is detected.
    """
    manifest_path = root / 'results' / dataset_id / run_name / 'run_manifest.json'
    paths = {'run_manifest': manifest_path}
    try:
        artifacts = json.loads(manifest_path.read_text(encoding='utf-8')).get('artifacts', {})
    except (OSError, ValueError, AttributeError):
        return paths  # inspect_run reports the precise error
    for name, aliases in (('flows', ('flows', 'flows_csv')), ('prefixes', ('prefixes',)),
                          ('flow_prefix_membership', ('flow_prefix_membership',))):
        entry = next((artifacts[a] for a in aliases if isinstance(artifacts, dict) and a in artifacts), None)
        if isinstance(entry, dict) and isinstance(entry.get('path'), str) and entry['path']:
            path = Path(entry['path'])
            paths[name] = path if path.is_absolute() else root / path
    return paths


def _true(values: pd.Series) -> pd.Series:
    return values.astype(str).str.strip().str.lower().isin(['true', '1'])


def _selection_manifest_path(root: Path, dataset_id: str, run_name: str) -> Path:
    if not run_name or Path(run_name).name != run_name or run_name in ('.', '..'):
        raise ValueError('selection run name must be a single non-empty name')
    return root / 'results' / dataset_id / run_name / 'run_manifest.json'


def _selection_manifest_missing(root: Path, dataset_id: str, run_name: str) -> bool:
    manifest = _selection_manifest_path(root, dataset_id, run_name)
    # Only an absent entry under a real directory qualifies for reuse. A
    # dangling symlink in the path must still fail on the direct path.
    for path in (manifest, *manifest.parents):
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        return path != manifest and path.is_dir()
    return False


def _native_prefixes(values: Iterable[str]) -> list[str]:
    selected = []
    for value in values:
        network = ipaddress.ip_network(value, strict=True)
        if network.version != 4 or str(network) != value:
            raise ValueError(f'selection run: invalid IPv4 native prefix: {value}')
        if value in selected:
            raise ValueError(f'selection run: duplicate selected prefix: {value}')
        selected.append(value)
    if not selected:
        raise ValueError('selection run has no selected native prefix')
    return selected


def _selection_from_run(root: Path, dataset_id: str, run_name: str, *, chunksize: int,
                        verify_content_hashes: bool) -> tuple[list[str], dict[str, tuple[int, int]],
                                                              dict[str, Any], dict[str, Path],
                                                              dict[str, tuple[int, int]]]:
    """Read only the selected native prefixes (and their native edges) of another run.

    Ranked /24 selections carry the hash of the canonical population used for ranking.
    The ledger is always verified against its recorded SHA-256.
    """
    manifest_path = _selection_manifest_path(root, dataset_id, run_name)
    try:
        manifest_before = _file_state({'selection_run_manifest': manifest_path})
        manifest_bytes = manifest_path.read_bytes()
        manifest = json.loads(manifest_bytes.decode('utf-8'))
    except (OSError, ValueError) as error:
        raise ValueError(f'selection run manifest unreadable: {manifest_path}: {error}') from error
    if not isinstance(manifest, dict) or manifest.get('status') != 'success':
        raise ValueError(f'selection run status must be success: {manifest_path}')
    if manifest.get('dataset_id') != dataset_id:
        raise ValueError(f'selection run dataset mismatch: {manifest.get("dataset_id")} != {dataset_id}')
    if manifest.get('run_name', run_name) != run_name:
        raise ValueError(f'selection run name mismatch: {manifest["run_name"]} != {run_name}')
    artifacts = manifest.get('artifacts')
    paths, recorded = {'selection_run_manifest': manifest_path}, {}
    for key in ('prefixes', 'flow_prefix_membership'):
        entry = artifacts.get(key) if isinstance(artifacts, dict) else None
        if not (isinstance(entry, dict) and isinstance(entry.get('path'), str) and entry['path']
                and isinstance(entry.get('sha256'), str)):
            raise ValueError(f'selection run artifact {key} needs a recorded path and sha256')
        path = Path(entry['path'])
        paths[f'selection_{key}'] = path if path.is_absolute() else root / path
        recorded[key] = entry['sha256']
    before = _file_state(paths)
    if before['selection_run_manifest'] != manifest_before['selection_run_manifest']:
        raise ValueError('a selection run artifact changed during analysis; rerun on a stable run')
    for key, digest in recorded.items():
        if (key == 'prefixes' or verify_content_hashes) and sha256_file(paths[f'selection_{key}']) != digest:
            raise ValueError(f'selection run {key}: sha256 mismatch: {paths[f"selection_{key}"]}')

    ledger = pd.read_csv(paths['selection_prefixes'], dtype=str, keep_default_na=False)
    if not {'prefix', 'selected_for_analysis'}.issubset(ledger.columns):
        raise ValueError('selection run prefixes.csv needs prefix and selected_for_analysis')
    chosen = ledger.loc[_true(ledger.selected_for_analysis)]
    if 'analysis_scope' in chosen.columns and not chosen.analysis_scope.eq('native').all():
        raise ValueError('selection run: selected prefixes must have native scope')
    selected = _native_prefixes(chosen.prefix)

    saved = {prefix: [0, 0] for prefix in selected}
    native_rows = 0
    for chunk in pd.read_csv(paths['selection_flow_prefix_membership'], dtype=str, keep_default_na=False,
                             usecols=list(MEMBERSHIP_COLUMNS), chunksize=chunksize):
        native = chunk.loc[chunk.analysis_scope.eq('native')]
        unknown = set(native.analysis_prefix) - saved.keys()
        if unknown:
            raise ValueError(f'selection run: native edge for unselected prefix: {sorted(unknown)[0]}')
        native_rows += len(native)
        for prefix, rows in native.groupby('analysis_prefix', sort=False):
            saved[prefix][0] += len(rows)
            saved[prefix][1] = (saved[prefix][1] + _fingerprint(rows.flow_id)) % 2**64
    provenance = {
        'run_name': run_name,
        'manifest': str(manifest_path.relative_to(root) if manifest_path.is_relative_to(root) else manifest_path),
        'manifest_sha256': hashlib.sha256(manifest_bytes).hexdigest(),
        'schema_version': manifest.get('schema_version'),
        'selection': manifest.get('selection'),
        'prefixes_sha256': recorded['prefixes'],
        'flow_prefix_membership_sha256': recorded['flow_prefix_membership'],
        'membership_content_hash_verified': bool(verify_content_hashes),
        'native_membership_rows': native_rows,
        'selected_prefixes': selected,
    }
    if provenance['schema_version'] == RANKED_SCHEMA:
        selection = provenance['selection']
        if (not isinstance(selection, dict) or selection.get('algorithm') != RANKED_ALGORITHM
                or selection.get('mode') not in SELECTION_METHODS or selection.get('count') != SELECTION_COUNT
                or selection.get('prefixes') != selected or len(selected) != SELECTION_COUNT
                or any(not prefix.endswith('/24') for prefix in selected)):
            raise ValueError('ranked selection run has invalid mode or ranked /24 ledger')
        addresses = (int(ipaddress.IPv4Network(prefix).network_address) for prefix in selected)
        if selection.get('sha256') != selection_hash(selection['mode'], addresses):
            raise ValueError('ranked selection mode or rank checksum differs from the ledger')
        provenance['canonical_flows_sha256'] = manifest['validated_inputs']['source']['csv_sha256']
        provenance['capture_sha256'] = manifest['input']['sha256']
    return selected, {k: (c, f) for k, (c, f) in saved.items()}, provenance, paths, before


def _git_identity(repository: Path) -> dict[str, Any]:
    try:
        commit = subprocess.run(['git', '-C', str(repository), 'rev-parse', 'HEAD'],
                                capture_output=True, text=True, check=True, timeout=10).stdout.strip()
        dirty = subprocess.run(['git', '-C', str(repository), 'status', '--porcelain'],
                               capture_output=True, text=True, check=True, timeout=10).stdout != ''
        return {'commit': commit, 'working_tree_dirty': dirty}
    except (OSError, subprocess.SubprocessError):
        return {'commit': None, 'working_tree_dirty': None}


def code_identity() -> dict[str, Any]:
    package = Path(__file__).resolve().parent
    files = {path.name: sha256_file(path) for path in sorted(package.glob('*.py'))}
    # Imported logic that decides validation and membership semantics.
    for name in ('flow_length.py', 'hashing.py', 'membership.py', 'config.py',
                 'ranked_prefix_selection/ranking.py'):
        files[f'../{name}'] = sha256_file(package.parent / name)
    return {'module_sha256': files, 'git': _git_identity(package.parents[2])}


def _membership_check(info: Inspection, selected: list[str], size: int,
                      progress: Callable[[str, int], None] | None) -> dict[str, tuple[int, int]]:
    """Return saved native (count, fingerprint) per selected prefix."""
    saved = {prefix: [0, 0] for prefix in selected}
    for chunk in _chunks(info, 'flow_prefix_membership', MEMBERSHIP_COLUMNS, size, progress):
        scopes = chunk.analysis_scope
        if not scopes.isin(['native', 'normalized_24']).all():
            raise ValueError('membership: unknown analysis_scope')
        if not (_bools(chunk.src_match, 'membership.src_match')
                | _bools(chunk.dst_match, 'membership.dst_match')).all():
            raise ValueError('membership: src_match OR dst_match must be true')
        native = chunk.loc[scopes.eq('native')]
        unknown = set(native.analysis_prefix) - saved.keys()
        if unknown:
            raise ValueError(f'membership: native edge for unselected prefix: {sorted(unknown)[0]}')
        for prefix, rows in native.groupby('analysis_prefix', sort=False):
            saved[prefix][0] += len(rows)
            saved[prefix][1] = (saved[prefix][1] + _fingerprint(rows.flow_id)) % 2**64
    return {prefix: (count, fp) for prefix, (count, fp) in saved.items()}


def analyze_run(root: Path, dataset_id: str, run_name: str, *, chunksize: int = 500_000,
                verify_content_hashes: bool = True,
                progress: Callable[[str, int], None] | None = None,
                selection_run: str | None = None, extra_columns: tuple[str, ...] = (),
                on_chunk: Callable[[FlowBatch], None] | None = None,
                saved_selection_prefixes: tuple[str, ...] | None = None) -> AnalysisResult:
    """Validate the saved run and return exact frequencies and KS per native prefix.

    ``on_chunk`` receives every IPv4 chunk (:class:`FlowBatch`) with the same
    rows and prefix membership used for the KS populations, so other
    aggregations share this flow definition and validation. Its results are
    only trustworthy once this function returns without error.

    ``saved_selection_prefixes`` is for Phase 2 when a separate selection run's
    manifest is absent. The caller verifies the KS bundle that supplies the
    prefixes and checks the recomputed populations against its saved results.
    """
    if type(chunksize) is not int or chunksize < 1:
        raise ValueError('chunksize must be a positive integer')
    unknown = [c for c in extra_columns if c not in FLOW_COLUMNS]
    if unknown:
        raise ValueError(f'unknown flow column: {unknown[0]}')
    columns = FLOW_USE + tuple(dict.fromkeys(c for c in extra_columns if c not in FLOW_USE))
    root = Path(root).expanduser().resolve()
    reuse_selection = saved_selection_prefixes is not None
    if reuse_selection and (not selection_run or not verify_content_hashes or
                            not _selection_manifest_missing(root, dataset_id, selection_run)):
        raise ValueError('saved Prefixes require an absent selection run manifest and content hash verification')
    tracked = _input_paths(root, dataset_id, run_name)
    before = _file_state({k: v for k, v in tracked.items() if v.is_file()})
    info = inspect_run(root, dataset_id, run_name, raw_only=True,
                       verify_content_hashes=verify_content_hashes)
    consumed = {'run_manifest': info.manifest_path, **{k: info.paths[k] for k in
                ('flows', 'prefixes', 'flow_prefix_membership')}}
    if {k: v.resolve() for k, v in tracked.items()} != {k: v.resolve() for k, v in consumed.items()} \
            or _file_state(consumed) != before:
        raise ValueError('an input artifact changed during inspection; rerun on a stable run')
    selection = None
    if reuse_selection:
        selected = _native_prefixes(saved_selection_prefixes)
    elif selection_run is None:
        selected = list(info.selected_prefixes)
    else:
        selected, selection_saved, selection, selection_paths, selection_before = _selection_from_run(
            root, dataset_id, selection_run, chunksize=chunksize,
            verify_content_hashes=verify_content_hashes)
    if selection is not None and selection['schema_version'] == RANKED_SCHEMA:
        digest = info.entries['flows'].get('sha256') if verify_content_hashes else None
        if not digest:
            digest = sha256_file(info.paths['flows'])
        if (selection['canonical_flows_sha256'] != digest
                or selection['capture_sha256'] != info.manifest['input']['sha256']):
            raise ValueError('ranked selection must use the main run canonical CSV and capture identity')
    if not selected:
        raise ValueError('selected native prefix is empty; check the run ledger')
    networks = [ipaddress.ip_network(prefix) for prefix in selected]
    lows = [int(net.network_address) for net in networks]
    highs = [int(net.broadcast_address) for net in networks]

    overall = Population()
    populations = {prefix: Population() for prefix in selected}
    recomputed = {prefix: [0, 0] for prefix in selected}
    ipv6_flows = 0
    for chunk in _chunks(info, 'flows', columns, chunksize, progress):
        if chunk.flow_id.eq('').any():
            raise ValueError('flows: empty flow_id')
        version = _integers(chunk.ip_version, 'flows.ip_version')
        if not version.isin([4, 6]).all():
            raise ValueError('flows.ip_version must be 4 or 6')
        protocol = _integers(chunk.protocol, 'flows.protocol')
        if not protocol.isin([6, 17]).all():
            raise ValueError('flows.protocol must be TCP(6) or UDP(17)')
        packets = _integers(chunk.packet_count, 'flows.packet_count', 1)
        byte_counts = _integers(chunk.byte_count, 'flows.byte_count')
        v4 = version.eq(4).to_numpy()
        ipv6_flows += int((~v4).sum())
        if not v4.any():
            continue
        src = _ipv4_to_int(chunk.src_ip[v4], 'flows.src_ip')
        dst = _ipv4_to_int(chunk.dst_ip[v4], 'flows.dst_ip')
        packets4 = packets.to_numpy(np.int64)[v4]
        bytes4 = byte_counts.to_numpy(np.int64)[v4]
        ids4 = None if reuse_selection else chunk.flow_id[v4].reset_index(drop=True)
        overall.add(packets4, bytes4)
        src_in, dst_in = {}, {}
        for prefix, low, high in zip(selected, lows, highs):
            src_in[prefix] = (src >= low) & (src <= high)
            dst_in[prefix] = (dst >= low) & (dst <= high)
            mask = src_in[prefix] | dst_in[prefix]
            if mask.any():
                populations[prefix].add(packets4[mask], bytes4[mask])
                if ids4 is not None:
                    recomputed[prefix][0] += int(mask.sum())
                    recomputed[prefix][1] = (recomputed[prefix][1] + _fingerprint(ids4[mask])) % 2**64
        if on_chunk is not None:
            on_chunk(FlowBatch(chunk.loc[v4].reset_index(drop=True), src, dst, packets4, bytes4,
                               src_in, dst_in))

    if reuse_selection:
        if not _selection_manifest_missing(root, dataset_id, selection_run):
            raise ValueError('selection run manifest appeared during analysis; rerun using the original selection')
    elif selection is None:
        saved = _membership_check(info, selected, chunksize, progress)
        for prefix in selected:
            if tuple(recomputed[prefix]) != saved[prefix]:
                raise ValueError(
                    f'native membership disagrees with canonical src OR dst endpoints: {prefix}: '
                    f'recomputed={recomputed[prefix][0]} flows, saved={saved[prefix][0]} edges')
    else:
        for prefix in selected:
            if recomputed[prefix][0] != selection_saved[prefix][0]:
                raise ValueError(
                    f'selection run membership disagrees with the main run flows: {prefix}: '
                    f'main run={recomputed[prefix][0]} flows, selection run={selection_saved[prefix][0]} '
                    'native edges (different flow populations; check both flow caches)')
        selection['membership_flow_counts_match'] = True
        selection['membership_flow_ids_match'] = all(
            recomputed[p][1] == selection_saved[p][1] for p in selected)
        if selection['schema_version'] == RANKED_SCHEMA and not selection['membership_flow_ids_match']:
            raise ValueError('ranked selection membership flow IDs disagree with the canonical flows')
        if _file_state(selection_paths) != selection_before:
            raise ValueError('a selection run artifact changed during analysis; rerun on a stable run')
    if _file_state(consumed) != before:
        raise ValueError('an input artifact changed during analysis; rerun on a stable run')
    if overall.flow_count == 0:
        raise ValueError('Overall IPv4 has no flows')

    results = []
    for prefix, network in zip(selected, networks):
        population = populations[prefix]
        ks = None
        if population.flow_count:
            ks = ks_exact(overall.frequencies, population.frequencies)
            check = ks_numpy(overall.frequencies, population.frequencies)
            if abs(check - ks.value) > _CROSS_CHECK_TOLERANCE:
                raise RuntimeError(f'KS cross-check failed for {prefix}: {ks.value} != {check}')
        results.append(PrefixResult(prefix, network.prefixlen, population, ks))

    manifest = info.manifest
    provenance = {
        'source_run_manifest': str(info.manifest_path.relative_to(root)
                                   if info.manifest_path.is_relative_to(root) else info.manifest_path),
        'source_run_manifest_sha256': sha256_file(info.manifest_path),
        'source_config_hash': manifest['config']['hash'],
        'source_input_sha256': manifest['input']['sha256'],
        'source_evidence_level': manifest.get('evidence_level'),
        'source_file_state': {name: {'size': size, 'mtime_ns': mtime}
                              for name, (size, mtime) in before.items()},
        'source_artifacts': {
            name: {'path': entry.get('path'), 'row_count': entry.get('row_count'),
                   'recorded_sha256': entry.get('sha256'),
                   'content_hash_verified': bool(verify_content_hashes and entry.get('sha256'))}
            for name, entry in info.entries.items()},
        'selection': ('prefixes.csv selected_for_analysis (native CIDR, no /24 normalization)'
                      if selection is None else
                      f'selected native prefixes of run {selection_run} (prefixes.csv selected_for_analysis)'),
        'membership_rule': ('IPv4 src_ip OR dst_ip in native prefix; recomputed and matched to saved native edges'
                            if selection is None else
                            "IPv4 src_ip OR dst_ip in native prefix over the main run's flows; per-prefix "
                            "flow counts matched to the selection run's native edges"),
        'overall_definition': 'all canonical IPv4 TCP/UDP flows of the run',
        'flow_size': 'canonical packet_count',
        'ks': 'exact descriptive sup |F_overall - F_prefix| over the union support; x_star = smallest arg max; no p-value',
    }
    if selection is not None:
        provenance['selection_run'] = selection
    if reuse_selection:
        provenance['selection'] = f'selected native prefixes of run {selection_run}, supplied from saved KS'
        provenance['membership_rule'] = 'IPv4 src_ip OR dst_ip in native prefix over the main run flows'
    audit = {'flow_rows': info.entries['flows']['row_count'], 'ipv4_flows': overall.flow_count,
             'ipv6_flows_excluded': ipv6_flows, 'selected_prefix_count': len(selected),
             'membership_rows': info.entries['flow_prefix_membership']['row_count']}
    return AnalysisResult(dataset_id, run_name, overall, results, audit, provenance)


def _write_csv(path: Path, columns: tuple[str, ...], rows) -> None:
    with path.open('w', encoding='utf-8', newline='') as stream:
        writer = csv.writer(stream, lineterminator='\n')
        writer.writerow(columns)
        writer.writerows(rows)


def stats_rows(result: AnalysisResult):
    for item in result.prefixes:
        pop, ks = item.population, item.ks
        yield (item.prefix, item.prefix_length, pop.flow_count, pop.packet_total, pop.byte_total,
               repr(ks.value) if ks else '', ks.distance.numerator if ks else '',
               ks.distance.denominator if ks else '', ks.x_star if ks else '',
               f'{ks.left_cdf.numerator}/{ks.left_cdf.denominator}' if ks else '',
               f'{ks.right_cdf.numerator}/{ks.right_cdf.denominator}' if ks else '')


def export_results(result: AnalysisResult, output_dir: Path) -> Path:
    """Publish a new directory with frequencies.csv, prefix_stats.csv and summary.json.

    The directory is assembled in a sibling temporary directory and renamed into
    place, so a partially written output is never visible. Existing paths are
    never overwritten.
    """
    output = Path(output_dir).expanduser()
    if output.exists() or output.is_symlink():
        raise FileExistsError(f'output already exists and will not be overwritten: {output}')
    output = output.resolve()
    if not output.parent.is_dir():
        raise FileNotFoundError(f'output parent directory does not exist: {output.parent}')
    with tempfile.TemporaryDirectory(prefix='.flow-size-ks-', dir=output.parent) as temporary:
        work = Path(temporary) / 'bundle'
        work.mkdir()
        frequency_rows = [(OVERALL, size, count) for size, count in sorted(result.overall.frequencies.items())]
        for item in result.prefixes:
            frequency_rows.extend((item.prefix, size, count)
                                  for size, count in sorted(item.population.frequencies.items()))
        _write_csv(work / 'frequencies.csv', FREQUENCY_COLUMNS, frequency_rows)
        _write_csv(work / 'prefix_stats.csv', STATS_COLUMNS, stats_rows(result))
        overall = result.overall
        summary = {
            'schema_version': SCHEMA,
            'created_at': datetime.now(timezone.utc).isoformat(timespec='seconds'),
            'dataset_id': result.dataset_id,
            'run_name': result.run_name,
            'evidence_note': 'Exact aggregation of saved run artifacts. Passing synthetic tests is not real-data validation.',
            'overall': {'distribution': OVERALL, 'flow_count': overall.flow_count,
                        'packet_count_total': overall.packet_total, 'byte_count_total': overall.byte_total},
            'selected_prefixes': [item.prefix for item in result.prefixes],
            'audit': result.audit,
            'provenance': result.provenance,
            'code': code_identity(),
            'files': {name: {'sha256': sha256_file(work / name),
                             'row_count': len(rows)}
                      for name, rows in (('frequencies.csv', frequency_rows),
                                         ('prefix_stats.csv', result.prefixes))},
        }
        (work / 'summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2) + '\n',
                                           encoding='utf-8')
        os.rename(work, output)
    return output
