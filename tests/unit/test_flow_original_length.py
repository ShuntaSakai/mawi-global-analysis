"""Byte counts use original (pre-truncation) lengths, as MAWI removes payloads.

MAWI records keep headers only (``caplen < orig_len``). Frame bytes must come
from the PCAP record ``orig_len`` and IP bytes from the IP header's declared
length, so that they match the protocol repository's ``original_frame_bytes``
and ``ip_packet_bytes`` definitions. Transport payload bytes stay captured.
"""

from __future__ import annotations

import socket
import struct
from pathlib import Path

from mawi_global_analysis.flow import parse_pcap, parse_pcap_with_provenance
from mawi_global_analysis.flow_stage import FLOW_SCHEMA_VERSION


def _mac() -> bytes:
    return b"\x02\x00\x00\x00\x00\x01" + b"\x02\x00\x00\x00\x00\x02"


def _ipv4(src: str, dst: str, protocol: int, total_length: int, l4: bytes) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, total_length, 1, 0, 64, protocol, 0,
        socket.inet_aton(src), socket.inet_aton(dst),
    )
    return header + l4


def _udp(sport: int, dport: int, udp_length: int) -> bytes:
    return struct.pack("!HHHH", sport, dport, udp_length, 0)


def _tcp(sport: int, dport: int, flags: int) -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 5 << 4, flags, 65535, 0, 0)


def _ipv4_frame(ip_packet: bytes, *, vlan: int | None = None) -> bytes:
    if vlan is None:
        return _mac() + b"\x08\x00" + ip_packet
    return _mac() + b"\x81\x00" + struct.pack("!H", vlan) + b"\x08\x00" + ip_packet


def _ipv6_frame(src: str, dst: str, payload_length: int, l4: bytes) -> bytes:
    header = struct.pack("!IHBB16s16s", 6 << 28, payload_length, 17, 64,
                         socket.inet_pton(socket.AF_INET6, src),
                         socket.inet_pton(socket.AF_INET6, dst))
    return _mac() + b"\x86\xdd" + header + l4


def _write_pcap(path: Path, records: list[tuple[float, bytes, int]]) -> Path:
    """Write classic PCAP records ``(timestamp, captured frame, orig_len)``."""
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 96, 1))
    for timestamp, frame, original_length in records:
        assert original_length >= len(frame)
        seconds = int(timestamp)
        micros = round((timestamp - seconds) * 1_000_000)
        out += struct.pack("<IIII", seconds, micros, len(frame), original_length)
        out += frame
    path.write_bytes(bytes(out))
    return path


def test_truncated_udp_counts_original_frame_and_declared_ip_lengths(tmp_path: Path) -> None:
    # A MAWI-like record: 512-byte UDP payload removed, only 42 header bytes kept.
    ip_packet = _ipv4("198.51.100.1", "192.0.2.1", 17, 20 + 8 + 512, _udp(11238, 61720, 8 + 512))
    frame = _ipv4_frame(ip_packet)
    assert len(frame) == 42
    capture = _write_pcap(tmp_path / "udp.pcap", [(1.0, frame, 554), (2.0, frame, 554)])

    (row,) = parse_pcap(capture, timeout=None)

    assert row["packet_count"] == 2
    assert row["frame_byte_count"] == row["byte_count"] == 2 * 554
    assert row["ip_byte_count"] == 2 * 540
    assert row["bytes_from_src"] == 2 * 554 and row["bytes_from_dst"] == 0
    # Payload bytes are still the captured payload (none survived truncation).
    assert row["transport_payload_byte_count"] == 0


def test_truncated_tcp_both_directions_use_original_lengths(tmp_path: Path) -> None:
    syn = _ipv4_frame(_ipv4("198.51.100.1", "192.0.2.1", 6, 40, _tcp(40000, 443, 0x02)))
    data = _ipv4_frame(_ipv4("192.0.2.1", "198.51.100.1", 6, 1500, _tcp(443, 40000, 0x18)))
    capture = _write_pcap(tmp_path / "tcp.pcap", [(1.0, syn, 60), (1.1, data, 1514)])

    (row,) = parse_pcap(capture, timeout=None)

    assert row["frame_byte_count"] == 60 + 1514
    assert row["ip_byte_count"] == 40 + 1500
    assert (row["bytes_from_src"], row["bytes_from_dst"]) == (60, 1514)
    assert row["bytes_from_src"] + row["bytes_from_dst"] == row["byte_count"]


def test_vlan_header_is_part_of_the_link_header(tmp_path: Path) -> None:
    ip_packet = _ipv4("198.51.100.1", "192.0.2.1", 17, 28 + 100, _udp(5000, 6000, 8 + 100))
    frame = _ipv4_frame(ip_packet, vlan=10)
    # 18-byte VLAN Ethernet header + 128-byte IP packet fits exactly.
    capture = _write_pcap(tmp_path / "vlan.pcap", [(1.0, frame, 18 + 128)])

    result = parse_pcap_with_provenance(capture, timeout=None)

    assert result.skipped_packet_counts == {}
    (row,) = result.rows
    assert row["frame_byte_count"] == 146 and row["ip_byte_count"] == 128


def test_truncated_ipv6_uses_fixed_header_plus_payload_length(tmp_path: Path) -> None:
    frame = _ipv6_frame("2001:db8::1", "2001:db8::2", 8 + 200, _udp(53, 5353, 8 + 200))
    capture = _write_pcap(tmp_path / "v6.pcap", [(1.0, frame, 14 + 40 + 208)])

    (row,) = parse_pcap(capture, timeout=None)

    assert row["ip_byte_count"] == 40 + 208
    assert row["frame_byte_count"] == 14 + 40 + 208


def test_ip_length_beyond_original_frame_is_skipped_and_counted(tmp_path: Path) -> None:
    # Declares 1500 IP bytes but the original frame only had room for 100.
    bad = _ipv4_frame(_ipv4("198.51.100.1", "192.0.2.1", 17, 1500, _udp(1, 2, 1480)))
    good = _ipv4_frame(_ipv4("198.51.100.3", "192.0.2.3", 17, 28, _udp(3, 4, 8)))
    capture = _write_pcap(tmp_path / "bad.pcap", [(1.0, bad, 114), (2.0, good, 60)])

    result = parse_pcap_with_provenance(capture, timeout=None)

    assert result.skipped_packet_counts == {"ip_length_exceeds_original_frame": 1}
    (row,) = result.rows
    assert row["src_ip"] == "198.51.100.3"
    assert row["frame_byte_count"] == 60 and row["ip_byte_count"] == 28


def test_pcapng_records_report_the_original_frame_length(tmp_path: Path) -> None:
    import dpkt

    from mawi_global_analysis.flow import iter_capture_packet_records

    ip_packet = _ipv4("198.51.100.1", "192.0.2.1", 17, 20 + 8 + 512, _udp(11238, 61720, 8 + 512))
    frame = _ipv4_frame(ip_packet)  # 42 captured bytes of a 554-byte frame
    capture = tmp_path / "truncated.pcapng"
    with capture.open("wb") as output:
        dpkt.pcapng.Writer(output, snaplen=96).writepkt(frame, ts=1.0)
    # The writer records pkt_len = caplen; patch the EPB's original length (offset 24).
    contents = bytearray(capture.read_bytes())
    offset = 0
    while offset < len(contents):
        block_type, block_length = struct.unpack_from("<II", contents, offset)
        if block_type == dpkt.pcapng.PCAPNG_BT_EPB:
            struct.pack_into("<I", contents, offset + 24, 554)
        offset += block_length
    capture.write_bytes(bytes(contents))

    ((_, data, captured, original),) = list(iter_capture_packet_records(capture))
    assert (len(data), captured, original) == (42, 42, 554)
    (row,) = parse_pcap(capture, timeout=None)
    assert row["frame_byte_count"] == 554 and row["ip_byte_count"] == 540


def test_flow_schema_version_marks_the_original_length_byte_definition() -> None:
    assert FLOW_SCHEMA_VERSION == "flows-v4"
