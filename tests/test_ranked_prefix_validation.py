"""Tests for saved canonical CSV and flow-manifest identity."""
import json

import pytest

from mawi_global_analysis.config import FlowConfig
from mawi_global_analysis.flow_stage import FLOW_SCHEMA_VERSION
from mawi_global_analysis.hashing import flow_fingerprint, sha256_file, stable_json_hash
from mawi_global_analysis.ranked_prefix_selection.validation import validate_inputs
from test_ranked_prefix_population import write_flows


def population_rows(count=40):
    return [
        dict(src_ip=f'10.0.{i}.1', dst_ip=f'10.0.{i}.2', packets_from_src=1 + i % 3,
             packets_from_dst=0, packet_count=1 + i % 3, protocol=17 if i % 2 else 6,
             byte_count=60 * (1 + i % 3), frame_byte_count=60 * (1 + i % 3))
        for i in range(count)
    ]


def make_canonical(root, dataset, rows, *, record_csv_hash=True):
    directory = root / 'data' / dataset / 'processed' / 'flows' / 'fixture'
    directory.mkdir(parents=True)
    flows = write_flows(directory / 'flows.csv', rows)
    identity = dict(input_sha256='a' * 64, schema_version=FLOW_SCHEMA_VERSION,
                    flow_config=dict(protocols=['tcp', 'udp'], inactive_timeout_seconds=None))
    manifest = dict(**identity, fingerprint=stable_json_hash(identity), row_count=len(rows),
                    skipped_packet_counts={})
    if record_csv_hash:
        manifest['flows_sha256'] = sha256_file(flows)
    (directory / 'flow_manifest.json').write_text(json.dumps(manifest))
    return flows


@pytest.fixture
def canonical(tmp_path):
    return tmp_path, make_canonical(tmp_path, 'fixture', population_rows())


@pytest.mark.parametrize('record_csv_hash', [True, False])
def test_validate_saved_csv_and_flow_manifest(tmp_path, record_csv_hash):
    flows = make_canonical(tmp_path, 'fixture', population_rows(), record_csv_hash=record_csv_hash)
    validated = validate_inputs(tmp_path, 'fixture', flows)
    source = validated['source']
    manifest_path = flows.with_name('flow_manifest.json')
    manifest = json.loads(manifest_path.read_text())
    assert validated['dataset_id'] == 'fixture'
    assert source['path'] == str(flows)
    assert source['csv_sha256'] == sha256_file(flows)
    assert source['manifest_path'] == str(manifest_path)
    assert source['manifest_sha256'] == sha256_file(manifest_path)
    assert source['flow_fingerprint'] == manifest['fingerprint']
    assert source['row_count'] == manifest['row_count']
    assert source['capture_sha256'] == manifest['input_sha256']
    assert source['flow_config'] == manifest['flow_config']
    assert source['schema_version'] == FLOW_SCHEMA_VERSION
    assert validated['input_identity']['csv_hash_verified_against_flow_manifest'] is record_csv_hash
    assert validated['input_identity']['pcap_bytes_verified'] is False
    assert validated['tracked_inputs'] == {
        str(flows): sha256_file(flows), str(manifest_path): sha256_file(manifest_path),
    }


@pytest.mark.parametrize('key,value,error', [
    ('fingerprint', 'b' * 64, 'fingerprint'),
    ('input_sha256', 'bad capture hash', 'capture checksum'),
    ('flow_config', {'protocols': ['not-a-transport']}, 'flow_config'),
    ('flow_config', {'protocols': ['tcp', 'udp'], 'inactive_timeout_seconds': 5}, 'fingerprint'),
    ('schema_version', 'flows-v3', 'schema_version'),
    ('row_count', 0, 'row count'),
    ('skipped_packet_counts', None, 'skip provenance'),
    ('flows_sha256', 'b' * 64, 'flow checksum'),
    ('dataset_id', 'other-dataset', 'dataset'),
])
def test_altered_canonical_manifest_rejected(canonical, key, value, error):
    root, flows = canonical
    path = flows.with_name('flow_manifest.json')
    manifest = json.loads(path.read_text())
    manifest[key] = value
    path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match=error):
        validate_inputs(root, 'fixture', flows)


def test_csv_without_adjacent_manifest_rejected(canonical, tmp_path):
    root, flows = canonical
    copy = tmp_path / 'flows.csv'
    copy.write_bytes(flows.read_bytes())
    with pytest.raises(OSError, match='flow_manifest.json'):
        validate_inputs(root, 'fixture', copy)


def test_csv_mutation_during_input_validation_is_detected(canonical, monkeypatch):
    from mawi_global_analysis.ranked_prefix_selection import validation

    root, flows = canonical
    validate_csv = validation._validate_cached_flows

    def mutate_after_validation(path, count):
        validate_csv(path, count)
        path.write_bytes(path.read_bytes() + b'\n')

    monkeypatch.setattr(validation, '_validate_cached_flows', mutate_after_validation)
    with pytest.raises(ValueError, match='input changed'):
        validate_inputs(root, 'fixture', flows)


def test_matching_fingerprint_still_rejects_inactive_timeout(canonical):
    root, flows = canonical
    path = flows.with_name('flow_manifest.json')
    manifest = json.loads(path.read_text())
    manifest['flow_config']['inactive_timeout_seconds'] = 30.0
    manifest['fingerprint'] = flow_fingerprint(manifest['input_sha256'], FlowConfig.model_validate(manifest['flow_config']),
                                               manifest['schema_version'])
    path.write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match='without an inactive timeout'):
        validate_inputs(root, 'fixture', flows)
