"""Read-only verification of saved canonical Aguri records."""

import csv
import hashlib
import ipaddress
from pathlib import Path

from mawi_global_analysis.agurim_prime.input import RECORD, _REQUIRED, _integer, _timestamp


def verify_canonical_binary(flows: Path, binary: Path) -> dict:
    """Check record fields, order, and totals using the converter's ABI."""
    audit = dict(
        input_rows=0,
        included_flows=0,
        excluded_ipv6=0,
        excluded_protocol=0,
        included_packets=0,
        included_frame_bytes=0,
    )
    checksum = hashlib.sha256()
    with flows.open(newline="", encoding="utf-8") as source, binary.open("rb") as saved:
        reader = csv.DictReader(source, strict=True)
        fields = reader.fieldnames
        if not fields or len(set(fields)) != len(fields) or not _REQUIRED.issubset(fields):
            raise ValueError("canonical binary: invalid canonical header")

        for row in reader:
            audit["input_rows"] += 1
            if None in row or any(value is None for value in row.values()):
                raise ValueError("canonical binary: malformed canonical row")
            version = _integer(row["ip_version"], "ip_version", 4, 6)
            src = ipaddress.ip_address(row["src_ip"])
            dst = ipaddress.ip_address(row["dst_ip"])
            if src.version != version or dst.version != version:
                raise ValueError("canonical binary: endpoint version mismatch")

            protocol = _integer(row["protocol"], "protocol", 0, 255)
            src_port = _integer(row["src_port"], "src_port", 0, 65535)
            dst_port = _integer(row["dst_port"], "dst_port", 0, 65535)
            packets = _integer(row["packet_count"], "packet_count", 1, 2**32 - 1)
            size = _integer(row["byte_count"], "byte_count", 1, 2**32 - 1)
            first, first_second = _timestamp(row["start_time"])
            last, last_second = _timestamp(row["end_time"])
            if first > last:
                raise ValueError("canonical binary: reversed timestamps")
            if "frame_byte_count" in row:
                frame_bytes = _integer(row["frame_byte_count"], "frame_byte_count", 1, 2**32 - 1)
                if frame_bytes != size:
                    raise ValueError("canonical binary: frame byte count mismatch")
            if version != 4:
                audit["excluded_ipv6"] += 1
                continue
            if protocol not in (6, 17):
                audit["excluded_protocol"] += 1
                continue

            expected = RECORD.pack(
                src.packed.ljust(16, b"\0"), dst.packed.ljust(16, b"\0"),
                src_port, dst_port, 4, protocol, 0, packets, size, first_second, last_second,
            )
            if saved.read(RECORD.size) != expected:
                raise ValueError(f'canonical binary record differs from canonical flow: {row["flow_id"]}')
            checksum.update(expected)
            audit["included_flows"] += 1
            audit["included_packets"] += packets
            audit["included_frame_bytes"] += size

        if saved.read(1):
            raise ValueError("canonical binary: extra records/trailing bytes")
    return dict(
        audit=audit,
        record_size=RECORD.size,
        record_count=audit["included_flows"],
        expected_sha256=checksum.hexdigest(),
        verification="all saved fields/weights/order match canonical rows; no conversion executed",
    )
