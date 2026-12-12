"""Read-only verification of saved canonical Aguri records."""

import csv
import hashlib
import ipaddress
from pathlib import Path

from mawi_global_analysis.agurim_prime.input import BYTE_FIELD_MAX, RECORD, _REQUIRED, _integer, _timestamp


def verify_canonical_binary(flows: Path, binary: Path, *, saturate_byte_count: bool = False) -> dict:
    """Check record fields, order, and totals using the converter's ABI.

    ``saturate_byte_count`` must match the conversion (see ``convert_flows``).
    """
    audit = dict(
        input_rows=0,
        included_flows=0,
        excluded_ipv6=0,
        excluded_protocol=0,
        included_packets=0,
        included_frame_bytes=0,
    )
    if saturate_byte_count:
        audit.update(saturated_byte_flows=0, saturated_frame_bytes_excess=0)
    byte_limit = 2**64 - 1 if saturate_byte_count else BYTE_FIELD_MAX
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
            size = _integer(row["byte_count"], "byte_count", 1, byte_limit)
            first, first_second = _timestamp(row["start_time"])
            last, last_second = _timestamp(row["end_time"])
            if first > last:
                raise ValueError("canonical binary: reversed timestamps")
            if "frame_byte_count" in row:
                frame_bytes = _integer(row["frame_byte_count"], "frame_byte_count", 1, byte_limit)
                if frame_bytes != size:
                    raise ValueError("canonical binary: frame byte count mismatch")
            if version != 4:
                audit["excluded_ipv6"] += 1
                continue
            if protocol not in (6, 17):
                audit["excluded_protocol"] += 1
                continue

            recorded = min(size, BYTE_FIELD_MAX)
            if recorded != size:
                audit["saturated_byte_flows"] += 1
                audit["saturated_frame_bytes_excess"] += size - recorded
            expected = RECORD.pack(
                src.packed.ljust(16, b"\0"), dst.packed.ljust(16, b"\0"),
                src_port, dst_port, 4, protocol, 0, packets, recorded, first_second, last_second,
            )
            if saved.read(RECORD.size) != expected:
                raise ValueError(f'canonical binary record differs from canonical flow: {row["flow_id"]}')
            checksum.update(expected)
            audit["included_flows"] += 1
            audit["included_packets"] += packets
            audit["included_frame_bytes"] += recorded

        if saved.read(1):
            raise ValueError("canonical binary: extra records/trailing bytes")
    return dict(
        audit=audit,
        record_size=RECORD.size,
        record_count=audit["included_flows"],
        expected_sha256=checksum.hexdigest(),
        verification="all saved fields/weights/order match canonical rows; no conversion executed",
    )
