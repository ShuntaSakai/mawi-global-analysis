"""Streaming removal of MPLS label stacks in front of IP packets.

Some backbone traces (e.g. CAIDA 2024) carry part of their IP traffic inside
MPLS.  The canonical flow parser (dpkt) and Aguri3 with its
``ip and (tcp or udp)`` BPF would otherwise see those packets differently.
This preprocessing step rewrites each Ethernet frame whose MPLS label stack
ends in front of an IPv4 or IPv6 header into a plain Ethernet IPv4/IPv6 frame,
so every downstream stage sees the same packets without any change to the
pipeline, Aguri3 or the BPF.

Rules, per record of a classic PCAP with Ethernet link type:

* EtherType 0x8847/0x8848: walk the label stack to the bottom-of-stack bit.
  If the next nibble is 4 or 6, drop the labels, set EtherType 0x0800 or
  0x86DD, and subtract the removed label bytes only from the captured length.
  Preserve the source record's original length (including MPLS) for traffic
  volume accounting. The output is a derived analysis capture, not a record
  of the actual unlabelled wire frame.
* Any other MPLS payload (pseudowire control word, inner Ethernet), a stack
  cut by the snaplen, and every non-MPLS frame are written unchanged.
* Record timestamps, their resolution, record order and the original length
  of all records are preserved.  An optional ``[start, end)`` window
  keeps only records inside it.

Only the standard library is used on the per-packet path for throughput.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import struct
import tempfile
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO

TOOL_VERSION = "mpls-decap-v2"
ETHERNET_LINKTYPE = 1
ETHERNET_HEADER_BYTES = 14
MPLS_ETHERTYPES = (b"\x88\x47", b"\x88\x48")
IPV4_ETHERTYPE = b"\x08\x00"
IPV6_ETHERTYPE = b"\x86\xdd"
MPLS_LABEL_BYTES = 4
_FLUSH_BYTES = 8 * 1024 * 1024
_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000),  # microsecond, little endian
    b"\xa1\xb2\xc3\xd4": (">", 1_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1),      # nanosecond
    b"\xa1\xb2\x3c\x4d": (">", 1),
}
_GZIP_MAGIC = b"\x1f\x8b"


class MplsDecapError(ValueError):
    """Raised when the source capture or the requested output is unusable."""


@dataclass(frozen=True, slots=True)
class MplsDecapManifest:
    """Provenance and counts recorded next to one decapsulated capture."""

    tool_version: str
    original_length_policy: str
    source_capture_path: str
    source_sha256: str
    output_path: str
    output_sha256: str
    window_start: str | None
    window_end: str | None
    stop_at_window_end: bool
    packets_read: int
    packets_written: int
    packets_outside_window: int
    mpls_to_ipv4: int
    mpls_to_ipv6: int
    mpls_other_payload_unchanged: int
    mpls_stack_cut_unchanged: int
    label_bytes_removed: int
    label_depth_counts: dict[str, int]


class _HashingReader(io.RawIOBase):
    def __init__(self, raw: BinaryIO) -> None:
        self._raw = raw
        self.digest = hashlib.sha256()

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:  # type: ignore[override]
        count = self._raw.readinto(buffer)
        if count:
            self.digest.update(memoryview(buffer)[:count])
        return count or 0


class _HashingWriter(io.RawIOBase):
    def __init__(self, raw: BinaryIO) -> None:
        self._raw = raw
        self.digest = hashlib.sha256()

    def writable(self) -> bool:
        return True

    def write(self, data) -> int:  # type: ignore[override]
        self.digest.update(data)
        return self._raw.write(data)


def _epoch_ns(moment: datetime) -> int:
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise MplsDecapError("window bounds must be timezone-aware")
    delta = moment.astimezone(UTC) - datetime(1970, 1, 1, tzinfo=UTC)
    return (delta.days * 86_400 + delta.seconds) * 1_000_000_000 + delta.microseconds * 1_000


def _read_exact(stream: BinaryIO, size: int) -> bytes:
    data = stream.read(size)
    while len(data) < size:
        more = stream.read(size - len(data))
        if not more:
            break
        data += more
    return data


def decap_mpls(
    source_capture_path: Path,
    output_path: Path,
    *,
    window_start: datetime | None = None,
    window_end: datetime | None = None,
    stop_at_window_end: bool = False,
    compresslevel: int = 1,
) -> MplsDecapManifest:
    """Write ``source`` with MPLS stacks before IP removed; see module docstring.

    ``output_path`` ending in ``.gz`` is gzip-compressed.  The output and its
    ``<output>.mpls_decap.json`` manifest are published only after the whole
    input was read; neither may already exist.  ``stop_at_window_end`` stops at
    the first record at or after ``window_end`` and is safe only for captures
    in strict time order (it is recorded in the manifest).
    """
    source = Path(source_capture_path)
    destination = Path(output_path)
    manifest_path = destination.with_name(destination.name + ".mpls_decap.json")
    if (window_start is None) != (window_end is None):
        raise MplsDecapError("give both window_start and window_end, or neither")
    start_ns = _epoch_ns(window_start) if window_start is not None else None
    end_ns = _epoch_ns(window_end) if window_end is not None else None
    if start_ns is not None and end_ns is not None and start_ns >= end_ns:
        raise MplsDecapError("window_start must be before window_end")
    if stop_at_window_end and end_ns is None:
        raise MplsDecapError("stop_at_window_end needs a window")
    if source.resolve() == destination.resolve():
        raise MplsDecapError("source and output must differ")
    for existing in (destination, manifest_path):
        if existing.exists():
            raise MplsDecapError(f"refusing to overwrite: {existing}")
    destination.parent.mkdir(parents=True, exist_ok=True)

    descriptor, temporary_name = tempfile.mkstemp(
        dir=destination.parent, prefix=f".{destination.name}.", suffix=".tmp"
    )
    os.close(descriptor)
    temporary_capture = Path(temporary_name)
    counts = {
        "packets_read": 0, "packets_written": 0, "packets_outside_window": 0,
        "mpls_to_ipv4": 0, "mpls_to_ipv6": 0, "mpls_other_payload_unchanged": 0,
        "mpls_stack_cut_unchanged": 0, "label_bytes_removed": 0,
    }
    depth_counts: dict[str, int] = {}
    try:
        with source.open("rb") as raw_source, temporary_capture.open("wb") as raw_output:
            source_hasher = _HashingReader(raw_source)
            buffered_source = io.BufferedReader(source_hasher, buffer_size=1 << 20)
            if buffered_source.peek(2)[:2] == _GZIP_MAGIC:
                capture: BinaryIO = gzip.GzipFile(fileobj=buffered_source, mode="rb")
            else:
                capture = buffered_source
            output_hasher = _HashingWriter(raw_output)
            if destination.suffix.lower() == ".gz":
                sink: BinaryIO = gzip.GzipFile(
                    filename="", fileobj=output_hasher, mode="wb",
                    compresslevel=compresslevel, mtime=0,
                )
            else:
                sink = output_hasher
            try:
                _decap_stream(capture, sink, start_ns, end_ns, stop_at_window_end,
                              counts, depth_counts)
            except (OSError, EOFError, gzip.BadGzipFile) as exc:
                raise MplsDecapError(f"unreadable capture {source}: {exc}") from exc
            if sink is not output_hasher:
                sink.close()
            if stop_at_window_end:
                # The digest must cover the whole source file even when the
                # packet loop stopped early.
                while buffered_source.read(1 << 20):
                    pass
        os.replace(temporary_capture, destination)
        manifest = MplsDecapManifest(
            tool_version=TOOL_VERSION,
            original_length_policy="preserve_input_origlen_including_mpls",
            source_capture_path=str(source),
            source_sha256=source_hasher.digest.hexdigest(),
            output_path=str(destination),
            output_sha256=output_hasher.digest.hexdigest(),
            window_start=window_start.isoformat() if window_start else None,
            window_end=window_end.isoformat() if window_end else None,
            stop_at_window_end=stop_at_window_end,
            label_depth_counts=dict(sorted(depth_counts.items(), key=lambda kv: int(kv[0]))),
            **counts,
        )
        temporary_manifest = manifest_path.with_name(manifest_path.name + ".tmp")
        temporary_manifest.write_text(
            json.dumps(asdict(manifest), ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        os.replace(temporary_manifest, manifest_path)
        return manifest
    finally:
        temporary_capture.unlink(missing_ok=True)


def _decap_stream(
    capture: BinaryIO,
    sink: BinaryIO,
    start_ns: int | None,
    end_ns: int | None,
    stop_at_window_end: bool,
    counts: dict[str, int],
    depth_counts: dict[str, int],
) -> None:
    header = _read_exact(capture, 24)
    if len(header) < 24 or header[:4] not in _PCAP_MAGICS:
        raise MplsDecapError("source is not a classic PCAP (pcapng is not supported)")
    endian, ns_per_tick = _PCAP_MAGICS[header[:4]]
    linktype = struct.unpack(endian + "I", header[20:24])[0] & 0x0FFFFFFF
    if linktype != ETHERNET_LINKTYPE:
        raise MplsDecapError(f"only Ethernet link type 1 is supported, got {linktype}")
    record = struct.Struct(endian + "IIII")
    sink.write(header)
    pending: list[bytes] = []
    pending_bytes = 0
    windowed = start_ns is not None

    read = capture.read
    while True:
        raw_header = read(16)
        if not raw_header:
            break
        if len(raw_header) < 16:
            raw_header += _read_exact(capture, 16 - len(raw_header))
            if len(raw_header) < 16:
                raise MplsDecapError(
                    f"truncated record header after {counts['packets_read']} packets")
        seconds, fraction, caplen, origlen = record.unpack(raw_header)
        frame = read(caplen)
        if len(frame) < caplen:
            frame += _read_exact(capture, caplen - len(frame))
            if len(frame) < caplen:
                raise MplsDecapError(
                    f"truncated record body after {counts['packets_read']} packets")
        counts["packets_read"] += 1
        if windowed:
            timestamp_ns = seconds * 1_000_000_000 + fraction * ns_per_tick
            if timestamp_ns >= end_ns:  # type: ignore[operator]
                counts["packets_outside_window"] += 1
                if stop_at_window_end:
                    break
                continue
            if timestamp_ns < start_ns:  # type: ignore[operator]
                counts["packets_outside_window"] += 1
                continue

        if caplen >= ETHERNET_HEADER_BYTES and frame[12:14] in MPLS_ETHERTYPES:
            offset = ETHERNET_HEADER_BYTES
            bottom = False
            while offset + MPLS_LABEL_BYTES <= caplen:
                offset += MPLS_LABEL_BYTES
                if frame[offset - 2] & 0x01:
                    bottom = True
                    break
            if not bottom or offset >= caplen:
                counts["mpls_stack_cut_unchanged"] += 1
            else:
                version = frame[offset] >> 4
                if version == 4 or version == 6:
                    removed = offset - ETHERNET_HEADER_BYTES
                    frame = frame[:12] + (IPV4_ETHERTYPE if version == 4 else IPV6_ETHERTYPE) \
                        + frame[offset:]
                    caplen -= removed
                    # Preserve observed frame bytes for canonical flows and Aguri3.
                    raw_header = record.pack(seconds, fraction, caplen, origlen)
                    counts["mpls_to_ipv4" if version == 4 else "mpls_to_ipv6"] += 1
                    counts["label_bytes_removed"] += removed
                    depth = str(removed // MPLS_LABEL_BYTES)
                    depth_counts[depth] = depth_counts.get(depth, 0) + 1
                else:
                    counts["mpls_other_payload_unchanged"] += 1

        pending.append(raw_header)
        pending.append(frame)
        pending_bytes += 16 + caplen
        counts["packets_written"] += 1
        if pending_bytes >= _FLUSH_BYTES:
            sink.write(b"".join(pending))
            pending.clear()
            pending_bytes = 0
    if pending:
        sink.write(b"".join(pending))
