"""Remove MPLS label stacks in front of IPv4/IPv6 from a classic Ethernet PCAP.

Preserve the input record's original length, including MPLS label bytes.

Example (CAIDA, first minute only, gzip output):

    uv run python scripts/decap_mpls.py \\
      --input  ~/datasets/caida/15min/caida_20240718_1900_1915.pcap.gz \\
      --output ~/datasets/caida/decap/caida_20240718_1900_1901.decap.pcap.gz \\
      --start 2024-07-18T19:00:00+00:00 --end 2024-07-18T19:01:00+00:00

The manifest is written to ``<output>.mpls_decap.json``.
"""

from __future__ import annotations

import argparse
import json
from datetime import datetime
from pathlib import Path

from mawi_global_analysis.mpls_decap import MplsDecapError, decap_mpls


def _parse_timestamp(value: str) -> datetime:
    try:
        timestamp = datetime.fromisoformat(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid ISO-8601 timestamp: {value}") from exc
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise argparse.ArgumentTypeError(f"timestamp must include a timezone offset: {value}")
    return timestamp


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--input", required=True, type=Path, dest="source")
    parser.add_argument("--output", required=True, type=Path,
                        help="output PCAP; a .gz suffix writes gzip")
    parser.add_argument("--start", type=_parse_timestamp, help="window start (inclusive)")
    parser.add_argument("--end", type=_parse_timestamp, help="window end (exclusive)")
    parser.add_argument("--stop-at-end", action="store_true",
                        help="stop reading packets at the first record >= --end "
                             "(only for captures in strict time order)")
    parser.add_argument("--compresslevel", type=int, default=1, choices=range(1, 10))
    arguments = parser.parse_args(argv)

    try:
        manifest = decap_mpls(
            arguments.source, arguments.output,
            window_start=arguments.start, window_end=arguments.end,
            stop_at_window_end=arguments.stop_at_end,
            compresslevel=arguments.compresslevel,
        )
    except MplsDecapError as exc:
        parser.error(str(exc))
    summary = {key: getattr(manifest, key) for key in (
        "packets_read", "packets_written", "packets_outside_window", "mpls_to_ipv4",
        "mpls_to_ipv6", "mpls_other_payload_unchanged", "mpls_stack_cut_unchanged",
        "label_bytes_removed", "label_depth_counts")}
    print(json.dumps(summary, indent=2))
    print(f"wrote {manifest.output_path}; manifest {manifest.output_path}.mpls_decap.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
