"""Partitioned flow generation must reproduce single-process flows byte for byte."""

from __future__ import annotations

import gzip
import json
import random
import struct
from pathlib import Path

import pytest

from mawi_global_analysis.flow import parse_pcap_accumulators_with_provenance
from mawi_global_analysis.flow_partition import (
    FlowPartitionError,
    build_partitioned_flows,
    combine_skipped_counts,
    iter_record_indices,
    parse_partition,
    partition_capture,
    partition_of,
)
from mawi_global_analysis.flow_stage import _add_observed_pattern, _write_csv_atomically

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "pcaps"
PROTOCOLS = (6, 17)
MAC = b"\x02" * 6 + b"\x04" * 6


def _single_process(capture: Path, output: Path) -> tuple[bytes, dict[str, int]]:
    result = parse_pcap_accumulators_with_provenance(capture, timeout=None, protocols=PROTOCOLS)
    _write_csv_atomically(output, (_add_observed_pattern(f.as_row()) for f in result.flows))
    return output.read_bytes(), result.skipped_packet_counts


def _ipv4(src: bytes, dst: bytes, proto: int, sport: int, dport: int, flags: int,
          *, frag: int = 0, payload: int = 0) -> bytes:
    transport = (struct.pack("!HHIIBBHHH", sport, dport, 7, 9, 0x50, flags, 512, 0, 0)
                 if proto == 6 else struct.pack("!HHHH", sport, dport, 8 + payload, 0))
    body = b"" if frag & 0x1FFF else transport
    total = 20 + len(body) + payload
    return struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, 1, frag, 64, proto, 0, src, dst) \
        + body + b"\x00" * payload


def _ipv6(src: bytes, dst: bytes, proto: int, sport: int, dport: int, flags: int) -> bytes:
    transport = (struct.pack("!HHIIBBHHH", sport, dport, 7, 9, 0x50, flags, 512, 0, 0)
                 if proto == 6 else struct.pack("!HHHH", sport, dport, 8, 0))
    return struct.pack("!IHBB16s16s", 6 << 28, len(transport), proto, 64, src, dst) + transport


def _mixed_capture(path: Path, packets: int, seed: int) -> None:
    rng = random.Random(seed)
    hosts4 = [bytes([10, 0, rng.randrange(4), rng.randrange(256)]) for _ in range(40)]
    hosts6 = [b"\x20\x01" + bytes(13) + bytes([rng.randrange(256)]) for _ in range(10)]
    ports = [53, 80, 443, 1234, 40000, 40001, 50000]
    records = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
    second, micro = 1_700_000_000, 0
    for _ in range(packets):
        if rng.random() < 0.7:          # many identical timestamps
            micro += rng.choice((0, 0, 1))
        kind = rng.random()
        proto = rng.choice((6, 6, 17))
        sport, dport, flags = rng.choice(ports), rng.choice(ports), rng.choice((0x02, 0x12, 0x10, 0x04, 0x18))
        if kind < 0.55:
            a, b = rng.sample(hosts4, 2)
            frame = MAC + b"\x08\x00" + _ipv4(a, b, proto, sport, dport, flags, payload=rng.choice((0, 0, 100)))
        elif kind < 0.65:
            a, b = rng.sample(hosts4, 2)
            frame = MAC + b"\x81\x00\x00\x07\x08\x00" + _ipv4(a, b, proto, sport, dport, flags)
        elif kind < 0.73:
            a, b = rng.sample(hosts4, 2)
            label = struct.pack("!I", (16 << 12) | (1 << 8) | 64)
            frame = MAC + b"\x88\x47" + label + _ipv4(a, b, proto, sport, dport, flags)
        elif kind < 0.83:
            a, b = rng.sample(hosts6, 2)
            frame = MAC + b"\x86\xdd" + _ipv6(a, b, proto, sport, dport, flags)
        elif kind < 0.88:
            a, b = rng.sample(hosts4, 2)
            frame = MAC + b"\x08\x00" + _ipv4(a, b, 17, 0, 0, 0, frag=rng.choice((0x2000, 185)))
        elif kind < 0.92:
            a, b = rng.sample(hosts4, 2)
            frame = MAC + b"\x08\x00" + _ipv4(a, b, 1, 0, 0, 0)[:20] + b"\x08\x00\x00\x00"
        elif kind < 0.95:
            frame = MAC + b"\x08\x06" + b"\x00" * 28            # ARP
        else:
            a, b = rng.sample(hosts4, 2)
            whole = MAC + b"\x08\x00" + _ipv4(a, b, proto, sport, dport, flags)
            cut = rng.choice((14, 30, 34))
            records += struct.pack("<IIII", second, micro, cut, len(whole) + 900) + whole[:cut]
            continue
        original = len(frame) + rng.choice((0, 0, 1400))
        records += struct.pack("<IIII", second, micro, len(frame), original) + frame
    path.write_bytes(gzip.compress(bytes(records)))


@pytest.mark.parametrize("partitions,workers", [(1, 1), (3, 2), (7, 3)])
def test_mixed_capture_is_byte_identical(tmp_path: Path, partitions: int, workers: int) -> None:
    capture = tmp_path / "mixed.pcap.gz"
    _mixed_capture(capture, 4000, seed=partitions)
    expected, expected_skips = _single_process(capture, tmp_path / "single.csv")

    output = tmp_path / "partitioned.csv"
    row_count, skips = build_partitioned_flows(
        capture, output, scratch_dir=tmp_path / "scratch", partitions=partitions,
        workers=workers, protocols=PROTOCOLS)

    assert output.read_bytes() == expected
    assert row_count == expected.count(b"\r\n") - 1
    assert json.dumps(skips) == json.dumps(expected_skips)   # same keys, values and order
    assert not (tmp_path / "scratch").exists()


@pytest.mark.parametrize("fixture", ["tcp_patterns.pcap", "tcp_patterns.pcap.gz",
                                     "capture_truncated_ipv6_fragment.pcap"])
def test_repository_fixtures_are_byte_identical(tmp_path: Path, fixture: str) -> None:
    expected, expected_skips = _single_process(FIXTURES / fixture, tmp_path / "single.csv")
    output = tmp_path / "partitioned.csv"
    _, skips = build_partitioned_flows(
        FIXTURES / fixture, output, scratch_dir=tmp_path / "scratch", partitions=4,
        workers=2, protocols=PROTOCOLS)
    assert output.read_bytes() == expected
    assert json.dumps(skips) == json.dumps(expected_skips)


def test_parsed_partition_inputs_are_deleted_unless_scratch_is_kept(tmp_path: Path) -> None:
    """Deleting a parsed partition's files frees scratch space without changing rows."""
    capture = tmp_path / "mixed.pcap.gz"
    _mixed_capture(capture, 800, seed=17)
    partition_capture(capture, tmp_path / "parts", 3)
    pcap = tmp_path / "parts" / "part-0001.pcap.gz"
    index = tmp_path / "parts" / "part-0001.idx.gz"

    kept = parse_partition(pcap, index, tmp_path / "kept.csv", PROTOCOLS)
    assert pcap.exists() and index.exists()
    deleted = parse_partition(pcap, index, tmp_path / "deleted.csv", PROTOCOLS, delete_inputs=True)
    assert not pcap.exists() and not index.exists()
    assert deleted == kept
    assert (tmp_path / "deleted.csv").read_bytes() == (tmp_path / "kept.csv").read_bytes()

    expected, _ = _single_process(capture, tmp_path / "single.csv")
    output = tmp_path / "partitioned.csv"
    build_partitioned_flows(capture, output, scratch_dir=tmp_path / "scratch", partitions=3,
                            workers=2, protocols=PROTOCOLS, keep_scratch=True)
    assert output.read_bytes() == expected
    assert sorted(p.name for p in (tmp_path / "scratch" / "partitions").glob("part-*")) == [
        f"part-{i:04d}.{kind}" for i in range(3) for kind in ("idx.gz", "pcap.gz")
    ]


def test_partitions_keep_record_order_and_original_indices(tmp_path: Path) -> None:
    capture = tmp_path / "mixed.pcap.gz"
    _mixed_capture(capture, 500, seed=11)
    manifest = partition_capture(capture, tmp_path / "parts", 5)

    seen: list[int] = []
    for i in range(5):
        indices = list(iter_record_indices(tmp_path / "parts" / f"part-{i:04d}.idx.gz"))
        assert indices == sorted(indices)
        assert len(indices) == manifest.records_per_partition[i]
        seen += indices
    assert sorted(seen) == list(range(1, manifest.record_count + 1))
    assert manifest.record_count == 500 and sum(manifest.records_per_partition) == 500


def test_both_directions_and_encapsulations_share_a_partition() -> None:
    a, b = bytes([192, 0, 2, 1]), bytes([198, 51, 100, 9])
    forward = MAC + b"\x08\x00" + _ipv4(a, b, 6, 40000, 443, 0x02)
    reverse = MAC + b"\x08\x00" + _ipv4(b, a, 6, 443, 40000, 0x12)
    tagged = MAC + b"\x81\x00\x00\x07\x08\x00" + _ipv4(b, a, 6, 443, 40000, 0x10)
    labelled = MAC + b"\x88\x47" + struct.pack("!I", (16 << 12) | (1 << 8) | 64) \
        + _ipv4(a, b, 6, 40000, 443, 0x10)
    for partitions in (2, 13, 128):
        expected = partition_of(forward, partitions)
        assert {partition_of(f, partitions) for f in (reverse, tagged, labelled)} == {expected}


def test_index_stream_must_match_the_capture(tmp_path: Path) -> None:
    from mawi_global_analysis.flow import PcapParseError

    capture = tmp_path / "mixed.pcap.gz"
    _mixed_capture(capture, 50, seed=3)
    with pytest.raises(PcapParseError, match="ended"):
        parse_pcap_accumulators_with_provenance(capture, None, PROTOCOLS, record_indices=iter([1, 2]))
    with pytest.raises(PcapParseError, match="longer"):
        parse_pcap_accumulators_with_provenance(capture, None, PROTOCOLS,
                                                record_indices=iter(range(1, 1000)))
    with pytest.raises(ValueError, match="timeout"):
        parse_pcap_accumulators_with_provenance(capture, 30.0, PROTOCOLS, record_indices=iter([]))


def test_refuses_existing_scratch_and_non_ethernet(tmp_path: Path) -> None:
    capture = tmp_path / "mixed.pcap.gz"
    _mixed_capture(capture, 10, seed=4)
    (tmp_path / "scratch").mkdir()
    with pytest.raises(FlowPartitionError, match="already exists"):
        build_partitioned_flows(capture, tmp_path / "o.csv", scratch_dir=tmp_path / "scratch",
                                partitions=2, workers=1, protocols=PROTOCOLS)
    raw = tmp_path / "raw.pcap"
    raw.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
    with pytest.raises(FlowPartitionError, match="link type"):
        partition_capture(raw, tmp_path / "rawparts", 2)


def test_combined_skip_order_follows_first_occurrence() -> None:
    results = [
        {"skipped_packet_counts": {"b": 2, "a": 1}, "skip_first_record_indices": {"b": 9, "a": 12}},
        {"skipped_packet_counts": {"a": 4}, "skip_first_record_indices": {"a": 3}},
    ]
    assert list(combine_skipped_counts(results).items()) == [("a", 5), ("b", 2)]


def test_flow_stage_partitioned_cache_is_byte_identical(tmp_path: Path, monkeypatch) -> None:
    """The pipeline's flow stage writes the same flows.csv and manifest either way."""
    from mawi_global_analysis.config import load_config
    from mawi_global_analysis.flow_partition import run_partitioned_flow_stage
    from mawi_global_analysis.flow_stage import run_flow_stage
    from mawi_global_analysis.hashing import sha256_file
    from mawi_global_analysis.models import InputContext

    capture = tmp_path / "mixed.pcap.gz"
    _mixed_capture(capture, 3000, seed=21)
    context = InputContext(dataset_id="mixed", path=capture, sha256=sha256_file(capture),
                           size_bytes=capture.stat().st_size)
    config = load_config(Path(__file__).resolve().parents[2] / "configs" / "baseline.yaml")

    single_root, partitioned_root = tmp_path / "single", tmp_path / "partitioned"
    single_root.mkdir(), partitioned_root.mkdir()
    monkeypatch.chdir(single_root)
    single = run_flow_stage(context, config)
    monkeypatch.chdir(partitioned_root)
    partitioned = run_partitioned_flow_stage(context, config, partitions=5, workers=2)

    assert partitioned.read_bytes() == single.read_bytes()
    assert (partitioned.parent / "flow_manifest.json").read_bytes() == \
        (single.parent / "flow_manifest.json").read_bytes()
    record = json.loads((partitioned.parent / "flow_partition_run.json").read_text())
    assert record["partitions"] == 5 and record["routing_version"] == "ip-pair-crc32-v1"
    assert not any(p.name.startswith(".partition-scratch") for p in partitioned.parent.parent.iterdir())
    # The partitioned cache is reused as an ordinary cache by a later default run.
    assert run_flow_stage(context, config) == partitioned


def _load_cli():
    """Load the repository's ``run_pipeline.py`` entry point as a module."""
    import importlib.util

    path = Path(__file__).resolve().parents[2] / "run_pipeline.py"
    spec = importlib.util.spec_from_file_location("_run_pipeline_cli", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_cli_flow_partitions_writes_the_single_process_cache(tmp_path: Path, monkeypatch) -> None:
    """``run_pipeline.py --flow-partitions`` writes the same flow cache as the default CLI."""
    cli = _load_cli()
    capture = tmp_path / "mixed.pcap.gz"
    _mixed_capture(capture, 3000, seed=33)
    config = Path(__file__).resolve().parents[2] / "configs" / "baseline.yaml"
    common = ["--input", str(capture), "--dataset-id", "mixed", "--config", str(config),
              "--to", "flows"]
    scratch = tmp_path / "scratch"
    runs = {
        "single": [],
        "partitioned": ["--flow-partitions", "4", "--flow-workers", "2",
                        "--flow-scratch", str(scratch)],
    }

    caches: dict[str, Path] = {}
    for name, extra in runs.items():
        root = tmp_path / name
        root.mkdir()
        monkeypatch.chdir(root)
        assert cli.main([*common, *extra]) == 0
        (flows,) = (root / "data" / "mixed" / "processed" / "flows").glob("*/flows.csv")
        caches[name] = flows.parent

    single, partitioned = caches["single"], caches["partitioned"]
    assert partitioned.name == single.name          # same profile and fingerprint
    for artifact in ("flows.csv", "flow_manifest.json"):
        assert (partitioned / artifact).read_bytes() == (single / artifact).read_bytes()
    assert not (single / "flow_partition_run.json").exists()
    record = json.loads((partitioned / "flow_partition_run.json").read_text())
    assert (record["partitions"], record["workers"]) == (4, 2)
    assert not scratch.exists()
