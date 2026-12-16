"""Read-only validation and provenance for the canonical CSV and its manifest."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from mawi_global_analysis.config import FlowConfig
from mawi_global_analysis.flow_stage import FLOW_SCHEMA_VERSION, _validate_cached_flows, _validate_flow_manifest
from mawi_global_analysis.hashing import flow_fingerprint, flow_generation_config, sha256_file


def check_name(value: str) -> None:
    if not isinstance(value, str) or not value or Path(value).name != value or value in ('.', '..'):
        raise ValueError('dataset/run must be a single nonempty name')


def recheck_inputs(tracked: dict[str, str]) -> None:
    for path, digest in tracked.items():
        if sha256_file(Path(path)) != digest:
            raise ValueError(f'input changed during processing: {path}')


def validate_inputs(root: Path, dataset_id: str, flows: Path) -> dict:
    check_name(dataset_id)
    root = Path(root).expanduser().resolve()
    flows = Path(flows).expanduser().resolve()
    manifest_path = flows.with_name('flow_manifest.json').resolve()
    manifest_bytes = manifest_path.read_bytes()
    manifest = json.loads(manifest_bytes)
    if not isinstance(manifest, dict):
        raise ValueError('flow manifest must be a JSON object')
    if 'dataset_id' in manifest and manifest['dataset_id'] != dataset_id:
        raise ValueError('canonical flow manifest dataset mismatch')
    capture = manifest.get('input_sha256')
    if (not isinstance(capture, str) or len(capture) != 64
            or any(c not in '0123456789abcdef' for c in capture)):
        raise ValueError('invalid canonical input capture checksum')
    try:
        flow = FlowConfig.model_validate(manifest.get('flow_config'))
    except ValueError as exc:
        raise ValueError(f'invalid canonical flow_config: {exc}') from exc
    settings = flow_generation_config(flow)
    fingerprint = flow_fingerprint(capture, flow, FLOW_SCHEMA_VERSION)
    count = _validate_flow_manifest(manifest, manifest_path, input_sha256=capture,
                                    fingerprint=fingerprint, flow_config=settings)

    if settings['inactive_timeout_seconds'] is not None:
        raise ValueError('ranked selection requires canonical flows without an inactive timeout')

    csv_hash = sha256_file(flows)
    has_recorded_hash = 'flows_sha256' in manifest
    if has_recorded_hash and manifest['flows_sha256'] != csv_hash:
        raise ValueError('canonical flow checksum mismatch')
    tracked = {str(flows): csv_hash, str(manifest_path): hashlib.sha256(manifest_bytes).hexdigest()}
    _validate_cached_flows(flows, count)
    recheck_inputs(tracked)
    source = dict(path=str(flows), csv_sha256=csv_hash, manifest_path=str(manifest_path),
                  manifest_sha256=tracked[str(manifest_path)], flow_fingerprint=fingerprint,
                  row_count=count, capture_sha256=capture, schema_version=FLOW_SCHEMA_VERSION,
                  flow_config=settings, flow_key='bidirectional 5-tuple',
                  endpoint_orientation='first observed packet',
                  skipped_packet_counts=manifest['skipped_packet_counts'])
    return dict(status='valid', dataset_id=dataset_id, root=str(root), source=source,
                tracked_inputs=tracked,
                input_identity=dict(csv_hash_verified_against_flow_manifest=has_recorded_hash,
                                    pcap_bytes_verified=False))
