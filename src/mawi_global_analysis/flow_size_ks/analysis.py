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
"""
from __future__ import annotations

from collections.abc import Callable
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
from mawi_global_analysis.hashing import sha256_file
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
    for name in ('flow_length.py', 'hashing.py', 'membership.py', 'config.py'):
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
                progress: Callable[[str, int], None] | None = None) -> AnalysisResult:
    """Validate the saved run and return exact frequencies and KS per native prefix."""
    if type(chunksize) is not int or chunksize < 1:
        raise ValueError('chunksize must be a positive integer')
    root = Path(root).expanduser().resolve()
    tracked = _input_paths(root, dataset_id, run_name)
    before = _file_state({k: v for k, v in tracked.items() if v.is_file()})
    info = inspect_run(root, dataset_id, run_name, raw_only=True,
                       verify_content_hashes=verify_content_hashes)
    consumed = {'run_manifest': info.manifest_path, **{k: info.paths[k] for k in
                ('flows', 'prefixes', 'flow_prefix_membership')}}
    if {k: v.resolve() for k, v in tracked.items()} != {k: v.resolve() for k, v in consumed.items()} \
            or _file_state(consumed) != before:
        raise ValueError('an input artifact changed during inspection; rerun on a stable run')
    selected = list(info.selected_prefixes)
    if not selected:
        raise ValueError('selected native prefix is empty; check the run ledger')
    networks = [ipaddress.ip_network(prefix) for prefix in selected]
    lows = [int(net.network_address) for net in networks]
    highs = [int(net.broadcast_address) for net in networks]

    overall = Population()
    populations = {prefix: Population() for prefix in selected}
    recomputed = {prefix: [0, 0] for prefix in selected}
    ipv6_flows = 0
    for chunk in _chunks(info, 'flows', FLOW_USE, chunksize, progress):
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
        ids4 = chunk.flow_id[v4].reset_index(drop=True)
        overall.add(packets4, bytes4)
        for prefix, low, high in zip(selected, lows, highs):
            mask = ((src >= low) & (src <= high)) | ((dst >= low) & (dst <= high))
            if mask.any():
                populations[prefix].add(packets4[mask], bytes4[mask])
                recomputed[prefix][0] += int(mask.sum())
                recomputed[prefix][1] = (recomputed[prefix][1] + _fingerprint(ids4[mask])) % 2**64

    saved = _membership_check(info, selected, chunksize, progress)
    for prefix in selected:
        if tuple(recomputed[prefix]) != saved[prefix]:
            raise ValueError(
                f'native membership disagrees with canonical src OR dst endpoints: {prefix}: '
                f'recomputed={recomputed[prefix][0]} flows, saved={saved[prefix][0]} edges')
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
        'selection': 'prefixes.csv selected_for_analysis (native CIDR, no /24 normalization)',
        'membership_rule': 'IPv4 src_ip OR dst_ip in native prefix; recomputed and matched to saved native edges',
        'overall_definition': 'all canonical IPv4 TCP/UDP flows of the run',
        'flow_size': 'canonical packet_count',
        'ks': 'exact descriptive sup |F_overall - F_prefix| over the union support; x_star = smallest arg max; no p-value',
    }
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
