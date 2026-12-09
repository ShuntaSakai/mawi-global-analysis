"""Tests for MPLS label-stack removal before canonical flow extraction."""

from __future__ import annotations

import gzip
import json
import struct
from datetime import UTC, datetime
from pathlib import Path

import pytest

from mawi_global_analysis.flow import parse_pcap_with_provenance
from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.mpls_decap import MplsDecapError, decap_mpls

MAC = b"\x40\xde\xad\x97\xe5\x9b\xf0\x7c\xc7\x28\xaa\x5d"
A, B = bytes([192, 0, 2, 1]), bytes([198, 51, 100, 7])

# CAIDA 2024-07-18 sample packet 350: four labels, zero pseudowire control
# word, then the snaplen cut (caplen 34, original length 647).
PSEUDOWIRE_CUT = bytes.fromhex(
    "40dead97e59bf07cc728aa5d8847c91b54fe08f744fe7ff014ffe8ebf50000000000"
)


def _label(value: int, bottom: bool) -> bytes:
    return struct.pack("!I", (value << 12) | (2 << 9) | (int(bottom) << 8) | 254)


def _labels(depth: int) -> bytes:
    return b"".join(_label(1000 + i, i == depth - 1) for i in range(depth))


def _ipv4_tcp(src: bytes, dst: bytes, sport: int, dport: int, flags: int,
              total_length: int, ihl: int = 5) -> bytes:
    options = b"\x01" * ((ihl - 5) * 4)
    ip = struct.pack("!BBHHHBBH4s4s", 0x40 | ihl, 0, total_length, 0, 0, 64, 6, 0, src, dst)
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, flags, 1024, 0, 0)
    return ip + options + tcp


def _ipv6_udp() -> bytes:
    ip6 = struct.pack("!IHBB16s16s", 6 << 28, 8, 17, 64, b"\x20\x01" + b"\x00" * 14,
                      b"\x20\x01" + b"\x00" * 13 + b"\x01")
    return ip6 + struct.pack("!HHHH", 5353, 53, 8, 0)


def _write(path: Path, records: list[tuple[int, bytes, int]], *, nano: bool = False,
           gz: bool = False, linktype: int = 1) -> None:
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    data = bytearray(struct.pack("<IHHiIII", magic, 2, 4, 0, 0, 262144, linktype))
    for index, (seconds, frame, origlen) in enumerate(records):
        data += struct.pack("<IIII", seconds, index, len(frame), origlen) + frame
    path.write_bytes(gzip.compress(bytes(data)) if gz else bytes(data))


def _read(path: Path) -> list[tuple[int, int, bytes, int]]:
    data = path.read_bytes()
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    out, offset = [], 24
    while offset < len(data):
        seconds, fraction, caplen, origlen = struct.unpack_from("<IIII", data, offset)
        out.append((seconds, fraction, data[offset + 16:offset + 16 + caplen], origlen))
        offset += 16 + caplen
    return out


def _sample(tmp_path: Path) -> tuple[Path, list[bytes]]:
    plain_syn = MAC + b"\x08\x00" + _ipv4_tcp(A, B, 40000, 443, 0x02, 60)
    mpls_synack = MAC + b"\x88\x47" + _labels(2) + _ipv4_tcp(B, A, 443, 40000, 0x12, 60)
    mpls_options = MAC + b"\x88\x47" + _labels(4) + _ipv4_tcp(A, B, 40001, 80, 0x02, 64, ihl=6)
    mpls_ipv6 = MAC + b"\x88\x47" + _labels(1) + _ipv6_udp()
    stack_cut = MAC + b"\x88\x47" + _label(7, False)
    frames = [plain_syn, mpls_synack, mpls_options, mpls_ipv6, PSEUDOWIRE_CUT, stack_cut]
    source = tmp_path / "source.pcap"
    _write(source, [(10, plain_syn, 1514), (10, mpls_synack, 1522), (11, mpls_options, 600),
                    (11, mpls_ipv6, 90), (12, PSEUDOWIRE_CUT, 647), (12, stack_cut, 80)])
    return source, frames


def test_labels_before_ip_are_removed_but_original_lengths_preserved(tmp_path: Path) -> None:
    source, frames = _sample(tmp_path)
    output = tmp_path / "out" / "decap.pcap"

    manifest = decap_mpls(source, output)
    records = _read(output)

    assert [r[2] for r in records] == [
        frames[0],
        MAC + b"\x08\x00" + frames[1][14 + 8:],
        MAC + b"\x08\x00" + frames[2][14 + 16:],
        MAC + b"\x86\xdd" + frames[3][14 + 4:],
        PSEUDOWIRE_CUT,
        frames[5],
    ]
    assert [len(r[2]) for r in records] == [len(frame) - removed for frame, removed in
                                           zip(frames, (0, 8, 16, 4, 0, 0), strict=True)]
    assert [r[3] for r in records] == [1514, 1522, 600, 90, 647, 80]
    assert sum(r[3] for r in records) == sum(r[3] for r in _read(source))
    assert [(r[0], r[1]) for r in records] == [(10, 0), (10, 1), (11, 2), (11, 3), (12, 4), (12, 5)]
    assert (manifest.mpls_to_ipv4, manifest.mpls_to_ipv6) == (2, 1)
    assert manifest.mpls_other_payload_unchanged == 1
    assert manifest.mpls_stack_cut_unchanged == 1
    assert manifest.label_bytes_removed == 8 + 16 + 4
    assert manifest.label_depth_counts == {"1": 1, "2": 1, "4": 1}
    assert manifest.source_sha256 == sha256_file(source)
    assert manifest.output_sha256 == sha256_file(output)
    saved = json.loads((output.parent / "decap.pcap.mpls_decap.json").read_text())
    assert saved["packets_written"] == 6 and saved["tool_version"] == "mpls-decap-v2"
    assert saved["original_length_policy"] == "preserve_input_origlen_including_mpls"


def test_decapsulated_reverse_direction_joins_the_plain_flow(tmp_path: Path) -> None:
    """Without decapsulation dpkt would drop the IHL=6 packet; with it all IPv4 is seen."""
    source, _ = _sample(tmp_path)
    output = tmp_path / "decap.pcap"
    decap_mpls(source, output)

    result = parse_pcap_with_provenance(output, timeout=None)
    flows = {(row["src_port"], row["dst_port"]): row for row in result.rows}

    syn_flow = flows[(40000, 443)]
    assert syn_flow["packet_count"] == 2
    assert syn_flow["frame_byte_count"] == syn_flow["byte_count"] == 1514 + 1522
    assert (syn_flow["bytes_from_src"], syn_flow["bytes_from_dst"]) == (1514, 1522)
    assert syn_flow["ip_byte_count"] == 120
    assert flows[(40001, 80)]["byte_count"] == 600
    assert flows[(40001, 80)]["ip_byte_count"] == 64
    assert result.skipped_packet_counts == {"capture_truncated_undecodable": 2}


def test_gzip_nanosecond_input_window_and_gzip_output(tmp_path: Path) -> None:
    plain = MAC + b"\x08\x00" + _ipv4_tcp(A, B, 1, 2, 0x02, 40)
    source = tmp_path / "source.pcap.gz"
    _write(source, [(100, plain, 40), (101, plain, 40), (102, plain, 40), (103, plain, 40)],
           nano=True, gz=True)
    output = tmp_path / "window.pcap.gz"

    manifest = decap_mpls(
        source, output,
        window_start=datetime.fromtimestamp(101, UTC),
        window_end=datetime.fromtimestamp(103, UTC),
    )

    assert gzip.decompress(output.read_bytes())[:4] == struct.pack("<I", 0xA1B23C4D)
    assert [(r[0], r[1]) for r in _read(output)] == [(101, 1), (102, 2)]
    assert (manifest.packets_read, manifest.packets_outside_window) == (4, 2)
    assert manifest.source_sha256 == sha256_file(source)


def test_stop_at_window_end_still_hashes_the_whole_source(tmp_path: Path) -> None:
    plain = MAC + b"\x08\x00" + _ipv4_tcp(A, B, 1, 2, 0x02, 40)
    source = tmp_path / "source.pcap"
    _write(source, [(t, plain, 40) for t in (100, 101, 102, 103)])
    output = tmp_path / "early.pcap"

    manifest = decap_mpls(
        source, output, window_start=datetime.fromtimestamp(100, UTC),
        window_end=datetime.fromtimestamp(102, UTC), stop_at_window_end=True,
    )

    assert manifest.packets_written == 2 and manifest.packets_read == 3
    assert manifest.source_sha256 == sha256_file(source)


def test_refuses_overwrite_non_ethernet_and_bad_windows(tmp_path: Path) -> None:
    source, _ = _sample(tmp_path)
    existing = tmp_path / "exists.pcap"
    existing.write_bytes(b"")
    with pytest.raises(MplsDecapError, match="overwrite"):
        decap_mpls(source, existing)

    raw = tmp_path / "raw.pcap"
    _write(raw, [(1, _ipv4_tcp(A, B, 1, 2, 2, 40), 40)], linktype=101)
    with pytest.raises(MplsDecapError, match="link type"):
        decap_mpls(raw, tmp_path / "raw-out.pcap")
    assert not (tmp_path / "raw-out.pcap").exists()

    with pytest.raises(MplsDecapError, match="both"):
        decap_mpls(source, tmp_path / "a.pcap", window_start=datetime.now(UTC))
    with pytest.raises(MplsDecapError, match="timezone"):
        decap_mpls(source, tmp_path / "b.pcap", window_start=datetime(2024, 1, 1),
                   window_end=datetime(2024, 1, 2))


def test_truncated_record_is_fatal_and_publishes_nothing(tmp_path: Path) -> None:
    source, _ = _sample(tmp_path)
    broken = tmp_path / "broken.pcap"
    broken.write_bytes(source.read_bytes()[:-3])
    output = tmp_path / "never.pcap"
    with pytest.raises(MplsDecapError, match="truncated record"):
        decap_mpls(broken, output)
    assert not output.exists()
    assert list(tmp_path.glob(".never.pcap.*")) == []
