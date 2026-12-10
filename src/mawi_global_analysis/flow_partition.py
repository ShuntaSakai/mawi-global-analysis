"""Partitioned canonical flow generation with output identical to one process.

A no-timeout canonical flow is identified by its bidirectional 5-tuple, so all
packets of a flow share one unordered IP address pair.  Routing every record by
that pair splits a capture into independent partitions whose flows can be
aggregated in parallel by the unchanged ``flow.py`` parser.  Each partition
keeps its records in original order and carries the 1-based index of every
record in the original capture; the parser reports the index of the record
that created each flow, and a k-way merge on that index restores the exact
creation order of a single-process run, so ``flow_id`` and every row are
byte-identical.  Memory per worker is the flow table of one partition.

Steps: ``partition_capture`` (one sequential pass), ``parse_partition`` (one
worker per partition), ``merge_partition_flows``; ``build_partitioned_flows``
runs all three.
"""

from __future__ import annotations

import csv
import gzip
import heapq
import io
import json
import os
import shutil
import struct
import tempfile
import zlib
from array import array
from concurrent.futures import ProcessPoolExecutor
from dataclasses import asdict, dataclass
from multiprocessing import get_context
from pathlib import Path
from typing import BinaryIO, Iterator

import dpkt

from mawi_global_analysis.hashing import sha256_file

ROUTING_VERSION = "ip-pair-crc32-v1"
FIRST_RECORD_COLUMN = "__first_record"
_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
    b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">",
}
_GZIP_MAGIC = b"\x1f\x8b"
_VLAN_TYPES = (b"\x81\x00", b"\x88\xa8")
_IPV4 = b"\x08\x00"
_IPV6 = b"\x86\xdd"
_FLUSH_BYTES = 1 << 20


class FlowPartitionError(ValueError):
    """Raised when partitioned flow generation cannot reproduce the canonical output."""


@dataclass(frozen=True, slots=True)
class PartitionManifest:
    routing_version: str
    source_capture_path: str
    source_sha256: str
    partitions: int
    record_count: int
    records_per_partition: list[int]


def partition_of(frame: bytes, partitions: int) -> int:
    """Partition of one Ethernet frame: CRC32 of its unordered IP address pair.

    Frames without a decodable IP header go to partition 0; they can never
    become TCP/UDP flows, so their placement only affects skip counters,
    which are summed across partitions.
    """
    caplen = len(frame)
    ethertype = frame[12:14]
    offset = 14
    while ethertype in _VLAN_TYPES and caplen >= offset + 4:
        ethertype = frame[offset + 2:offset + 4]
        offset += 4
    if ethertype == _IPV4 and caplen >= offset + 20:
        a, b = frame[offset + 12:offset + 16], frame[offset + 16:offset + 20]
    elif ethertype == _IPV6 and caplen >= offset + 40:
        a, b = frame[offset + 8:offset + 24], frame[offset + 24:offset + 40]
    else:
        # Anything else (MPLS, PPPoE, LLC/SNAP, short frames) is routed by
        # exactly what dpkt decodes, the same decoder the flow parser uses.
        try:
            network = dpkt.ethernet.Ethernet(frame).data
        except (dpkt.dpkt.Error, ValueError, IndexError, struct.error):
            return 0
        if not isinstance(network, (dpkt.ip.IP, dpkt.ip6.IP6)):
            return 0
        a, b = bytes(network.src), bytes(network.dst)
    if a > b:
        a, b = b, a
    return zlib.crc32(a + b) % partitions


def _read_exact(stream: BinaryIO, size: int) -> bytes:
    data = stream.read(size)
    while len(data) < size:
        more = stream.read(size - len(data))
        if not more:
            break
        data += more
    return data


def _open_maybe_gzip(path: Path) -> BinaryIO:
    raw = path.open("rb")
    buffered = io.BufferedReader(raw, buffer_size=1 << 20)  # type: ignore[arg-type]
    if buffered.peek(2)[:2] == _GZIP_MAGIC:
        return gzip.GzipFile(fileobj=buffered, mode="rb")  # type: ignore[return-value]
    return buffered  # type: ignore[return-value]


def partition_capture(
    source: Path, output_dir: Path, partitions: int, *, compresslevel: int = 1
) -> PartitionManifest:
    """Split a classic Ethernet PCAP into ``partitions`` order-preserving parts.

    Writes ``part-NNNN.pcap.gz`` (records byte-for-byte), ``part-NNNN.idx.gz``
    (little-endian uint64 deltas of the original 1-based record indices) and
    ``partition_manifest.json`` into a new or empty ``output_dir``.
    """
    if partitions < 1:
        raise FlowPartitionError("partitions must be at least 1")
    source = Path(source)
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    if any(output_dir.iterdir()):
        raise FlowPartitionError(f"partition directory is not empty: {output_dir}")

    pcap_writers = [
        gzip.GzipFile(output_dir / f"part-{i:04d}.pcap.gz", "wb", compresslevel=compresslevel, mtime=0)
        for i in range(partitions)
    ]
    index_writers = [
        gzip.GzipFile(output_dir / f"part-{i:04d}.idx.gz", "wb", compresslevel=compresslevel, mtime=0)
        for i in range(partitions)
    ]
    pending: list[list[bytes]] = [[] for _ in range(partitions)]
    pending_bytes = [0] * partitions
    pending_index = [array("Q") for _ in range(partitions)]
    last_index = [0] * partitions
    counts = [0] * partitions
    record_count = 0
    try:
        with _open_maybe_gzip(source) as capture:
            header = _read_exact(capture, 24)
            if len(header) < 24 or header[:4] not in _PCAP_MAGICS:
                raise FlowPartitionError(
                    "partitioned flow generation needs a classic PCAP (not PCAPNG)")
            endian = _PCAP_MAGICS[header[:4]]
            linktype = struct.unpack(endian + "I", header[20:24])[0] & 0x0FFFFFFF
            if linktype != 1:
                raise FlowPartitionError(f"only Ethernet link type 1 is supported, got {linktype}")
            for writer in pcap_writers:
                writer.write(header)
            caplen_struct = struct.Struct(endian + "I")
            read = capture.read
            while True:
                record_header = read(16)
                if not record_header:
                    break
                if len(record_header) < 16:
                    record_header += _read_exact(capture, 16 - len(record_header))
                    if len(record_header) < 16:
                        raise FlowPartitionError(
                            f"truncated record header after record {record_count}")
                caplen = caplen_struct.unpack_from(record_header, 8)[0]
                frame = read(caplen)
                if len(frame) < caplen:
                    frame += _read_exact(capture, caplen - len(frame))
                    if len(frame) < caplen:
                        raise FlowPartitionError(
                            f"truncated record body after record {record_count}")
                record_count += 1
                part = partition_of(frame, partitions)
                pending[part].append(record_header)
                pending[part].append(frame)
                pending_index[part].append(record_count - last_index[part])
                last_index[part] = record_count
                counts[part] += 1
                pending_bytes[part] += 16 + caplen
                if pending_bytes[part] >= _FLUSH_BYTES:
                    _flush(part, pcap_writers, index_writers, pending, pending_index, pending_bytes)
        for part in range(partitions):
            _flush(part, pcap_writers, index_writers, pending, pending_index, pending_bytes)
    finally:
        for writer in (*pcap_writers, *index_writers):
            writer.close()

    manifest = PartitionManifest(
        routing_version=ROUTING_VERSION,
        source_capture_path=str(source),
        source_sha256=sha256_file(source),
        partitions=partitions,
        record_count=record_count,
        records_per_partition=counts,
    )
    (output_dir / "partition_manifest.json").write_text(
        json.dumps(asdict(manifest), indent=2) + "\n", encoding="utf-8")
    return manifest


def _flush(part, pcap_writers, index_writers, pending, pending_index, pending_bytes) -> None:
    if pending[part]:
        pcap_writers[part].write(b"".join(pending[part]))
        pending[part].clear()
    if pending_index[part]:
        index = pending_index[part]
        if struct.pack("=H", 1) != struct.pack("<H", 1):
            index.byteswap()
        index_writers[part].write(index.tobytes())
        pending_index[part] = array("Q")
    pending_bytes[part] = 0


def iter_record_indices(path: Path) -> Iterator[int]:
    """Yield the original 1-based record indices stored as uint64 deltas."""
    current = 0
    little = struct.pack("=H", 1) == struct.pack("<H", 1)
    with gzip.open(path, "rb") as stream:
        while chunk := stream.read(8 << 20):
            if len(chunk) % 8:
                raise FlowPartitionError(f"corrupt index file: {path}")
            deltas = array("Q")
            deltas.frombytes(chunk)
            if not little:
                deltas.byteswap()
            for delta in deltas:
                current += delta
                yield current


def parse_partition(
    capture_path: Path,
    index_path: Path,
    output_csv: Path,
    protocols: tuple[int, ...],
    *,
    delete_inputs: bool = False,
) -> dict:
    """Aggregate one partition and write its rows with their creating record index.

    With ``delete_inputs`` the partition's capture and index files are removed
    once its rows are written, so the scratch space held by partitions shrinks
    as workers finish (the rows are unchanged).
    """
    from mawi_global_analysis.flow import parse_pcap_accumulators_with_provenance
    from mawi_global_analysis.flow_stage import FLOW_COLUMNS, _add_observed_pattern

    result = parse_pcap_accumulators_with_provenance(
        capture_path, timeout=None, protocols=protocols,
        record_indices=iter_record_indices(index_path),
    )
    assert result.first_record_indices is not None
    with output_csv.open("w", encoding="utf-8", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=(FIRST_RECORD_COLUMN, *FLOW_COLUMNS))
        for first_record, flow in zip(result.first_record_indices, result.flows, strict=True):
            row = _add_observed_pattern(flow.as_row())
            row[FIRST_RECORD_COLUMN] = first_record
            writer.writerow(row)
    if delete_inputs:
        Path(capture_path).unlink()
        Path(index_path).unlink()
    return {
        "row_count": len(result.flows),
        "skipped_packet_counts": result.skipped_packet_counts,
        "skip_first_record_indices": result.skip_first_record_indices,
    }


def _partition_rows(path: Path) -> Iterator[tuple[int, str]]:
    with path.open("r", encoding="utf-8", newline="") as stream:
        for line in stream:
            first, _local_id, rest = line.split(",", 2)
            yield int(first), rest


def merge_partition_flows(partition_csvs: list[Path], output_csv: Path) -> int:
    """Merge partition rows by creating record index and renumber ``flow_id`` from 1."""
    from mawi_global_analysis.flow_stage import FLOW_COLUMNS

    row_count = 0
    previous = 0
    with output_csv.open("w", encoding="utf-8", newline="") as output:
        csv.writer(output).writerow(FLOW_COLUMNS)
        for first, rest in heapq.merge(*(_partition_rows(p) for p in partition_csvs)):
            if first <= previous:
                raise FlowPartitionError("creating record indices are not strictly increasing")
            previous = first
            row_count += 1
            output.write(f"{row_count},{rest}")
        output.flush()
        os.fsync(output.fileno())
    return row_count


def combine_skipped_counts(results: list[dict]) -> dict[str, int]:
    """Sum skip counters in the key order a single pass would have produced."""
    first_seen: dict[str, int] = {}
    totals: dict[str, int] = {}
    for result in results:
        for key, count in result["skipped_packet_counts"].items():
            totals[key] = totals.get(key, 0) + count
            index = result["skip_first_record_indices"][key]
            first_seen[key] = min(first_seen.get(key, index), index)
    return {key: totals[key] for key in sorted(totals, key=first_seen.__getitem__)}


def build_partitioned_flows(
    capture_path: Path,
    output_csv: Path,
    *,
    scratch_dir: Path,
    partitions: int,
    workers: int,
    protocols: tuple[int, ...],
    keep_scratch: bool = False,
) -> tuple[int, dict[str, int]]:
    """Write ``output_csv`` exactly as single-process no-timeout flow generation would.

    Returns the row count and the combined skip counters.  ``scratch_dir`` must
    not exist yet; it holds the partitions and per-partition rows.
    """
    if workers < 1:
        raise FlowPartitionError("workers must be at least 1")
    scratch_dir = Path(scratch_dir)
    if scratch_dir.exists():
        raise FlowPartitionError(f"scratch directory already exists: {scratch_dir}")
    try:
        manifest = partition_capture(capture_path, scratch_dir / "partitions", partitions)
        rows_dir = scratch_dir / "rows"
        rows_dir.mkdir()
        jobs = [
            (scratch_dir / "partitions" / f"part-{i:04d}.pcap.gz",
             scratch_dir / "partitions" / f"part-{i:04d}.idx.gz",
             rows_dir / f"part-{i:04d}.csv")
            for i in range(manifest.partitions)
        ]
        with ProcessPoolExecutor(max_workers=workers, mp_context=get_context("spawn")) as pool:
            futures = [
                pool.submit(parse_partition, pcap, idx, out, protocols,
                            delete_inputs=not keep_scratch)
                for pcap, idx, out in jobs
            ]
            results = [future.result() for future in futures]
        descriptor, temporary_name = tempfile.mkstemp(
            dir=output_csv.parent, prefix=f".{output_csv.name}.", suffix=".tmp")
        os.close(descriptor)
        temporary = Path(temporary_name)
        try:
            row_count = merge_partition_flows([out for _, _, out in jobs], temporary)
            if row_count != sum(r["row_count"] for r in results):
                raise FlowPartitionError("merged row count differs from partition row counts")
            temporary.replace(output_csv)
        finally:
            temporary.unlink(missing_ok=True)
        return row_count, combine_skipped_counts(results)
    finally:
        if not keep_scratch:
            shutil.rmtree(scratch_dir, ignore_errors=True)


def run_partitioned_flow_stage(
    ctx,
    cfg,
    force: bool = False,
    *,
    partitions: int,
    workers: int | None = None,
    scratch_dir: Path | None = None,
) -> Path:
    """Partitioned counterpart of ``flow_stage.run_flow_stage`` (no-timeout profiles only).

    Uses the same cache directory, reuse validation and manifest as the single
    process stage; ``flows.csv`` and ``flow_manifest.json`` are byte-identical,
    so the cache identity is unchanged.  ``flow_partition_run.json`` records how
    the cache was made.  ``flow_stage.py`` itself is deliberately left untouched
    because its checksum is part of recorded implementation identities.
    """
    from mawi_global_analysis import flow_stage
    from mawi_global_analysis.hashing import flow_fingerprint, flow_generation_config

    fingerprint = flow_fingerprint(ctx.sha256, cfg, flow_stage.FLOW_SCHEMA_VERSION)
    flow_config = flow_generation_config(cfg)
    stage_dir = (
        Path.cwd()
        / "data"
        / ctx.dataset_id
        / "processed"
        / "flows"
        / f"{flow_stage._flow_profile(flow_config)}-{fingerprint[:10]}"
    )
    flows_path = stage_dir / "flows.csv"
    manifest_path = stage_dir / "flow_manifest.json"

    if not force and (flows_path.exists() or manifest_path.exists()):
        if not flows_path.exists() or not manifest_path.exists():
            raise flow_stage.FlowCacheValidationError(
                f"incomplete flow cache at {stage_dir}; use force=True to rebuild it"
            )
        expected_row_count = flow_stage._validate_cache_manifest(
            manifest_path,
            input_sha256=ctx.sha256,
            fingerprint=fingerprint,
            flow_config=flow_config,
        )
        flow_stage._validate_cached_flows(flows_path, expected_row_count)
        return flows_path

    if cfg.flow.inactive_timeout_seconds is not None:
        raise ValueError("partitioned flow generation supports only inactive_timeout_seconds: null")
    protocols = tuple(flow_stage._PROTOCOL_NUMBERS[name] for name in flow_config["protocols"])
    stage_dir.mkdir(parents=True, exist_ok=True)
    worker_count = workers or min(partitions, os.cpu_count() or 1)
    scratch = Path(scratch_dir) if scratch_dir is not None else (
        stage_dir.parent / f".partition-scratch-{fingerprint[:10]}")
    row_count, skipped_packet_counts = build_partitioned_flows(
        ctx.path, flows_path, scratch_dir=scratch, partitions=partitions,
        workers=worker_count, protocols=protocols,
    )
    flow_stage._write_json_atomically(
        manifest_path,
        {
            "input_sha256": ctx.sha256,
            "fingerprint": fingerprint,
            "row_count": row_count,
            "skipped_packet_counts": skipped_packet_counts,
            "flow_config": flow_config,
            "schema_version": flow_stage.FLOW_SCHEMA_VERSION,
        },
    )
    flow_stage._write_json_atomically(
        stage_dir / "flow_partition_run.json",
        {
            "routing_version": ROUTING_VERSION,
            "partitions": partitions,
            "workers": worker_count,
            "row_count": row_count,
            "note": "rows and manifest are byte-identical to single-process generation",
        },
    )
    return flows_path
