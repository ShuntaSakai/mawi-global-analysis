"""Recompute a finished run's flow-wide artifacts with the chunked stages and compare bytes.

Real-data check for ``streaming_stages``: the membership, scan-stats and
scan-labels artifacts recorded by an existing successful run (written by the
former whole-table code) are rebuilt from the run's own flows, prefixes and
config into a new scratch directory, and compared by SHA-256.  Nothing in the
run or the caches is modified.

Example (MAWI baseline run):

    uv run python scripts/verify_streaming_stages.py \\
      --manifest results/202604081400/<run>/run_manifest.json \\
      --scratch  ~/verify/streaming-202604081400

``--whole-table`` additionally recomputes the artifacts with the unchanged
whole-table functions (``membership.py`` / ``scan_windows.py`` /
``scan_labels.py``); it loads every flow, so use it only where memory allows.
The report is printed and written to ``<scratch>/report.json``; the exit code
is 0 only when every compared artifact matches.
"""

from __future__ import annotations

import argparse
import json
import resource
import sys
import time
from pathlib import Path
from typing import Any

import pandas as pd

from mawi_global_analysis.config import parse_saved_config
from mawi_global_analysis.flow import capture_start_timestamp
from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.membership import build_membership
from mawi_global_analysis.scan_labels import build_flow_labels, build_pre_m5_flow_labels
from mawi_global_analysis.scan_windows import (
    build_source_scan_summary,
    build_source_scan_windows,
)
from mawi_global_analysis.streaming_stages import (
    DEFAULT_CHUNK_ROWS,
    DEFAULT_SCAN_BUCKETS,
    write_membership,
    write_scan_labels,
    write_scan_statistics,
)

ARTIFACTS = (
    "flow_prefix_membership",
    "source_scan_windows",
    "source_scan_summary",
    "flow_labels",
)


def _peak_rss_mib() -> float:
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return round(peak / (1 << 20) if sys.platform == "darwin" else peak / 1024, 1)


def _resolve(root: Path, value: str) -> Path:
    path = Path(value).expanduser()
    return path if path.is_absolute() else root / path


def _data_rows(path: Path) -> int:
    with path.open("rb") as stream:
        return sum(block.count(b"\n") for block in iter(lambda: stream.read(1 << 24), b"")) - 1


def _write_whole(frame: pd.DataFrame, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as output:
        frame.to_csv(output, index=False)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--manifest", required=True, type=Path, help="run_manifest.json of a successful run")
    parser.add_argument("--scratch", required=True, type=Path, help="new directory for recomputed files")
    parser.add_argument("--root", type=Path, default=Path.cwd(),
                        help="base for relative manifest paths (default: current directory)")
    parser.add_argument("--capture", type=Path,
                        help="input PCAP for the capture start (default: the manifest's input path)")
    parser.add_argument("--chunksize", type=int, default=DEFAULT_CHUNK_ROWS)
    parser.add_argument("--buckets", type=int, default=DEFAULT_SCAN_BUCKETS)
    parser.add_argument("--whole-table", action="store_true",
                        help="also recompute with the whole-table functions (loads every flow)")
    args = parser.parse_args(argv)

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    if manifest.get("status") != "success":
        parser.error(f"run is not successful: {manifest.get('status')}")
    root = args.root.expanduser().resolve()
    scratch = args.scratch.expanduser()
    if scratch.exists():
        parser.error(f"scratch directory already exists: {scratch}")
    scratch.mkdir(parents=True)

    config = parse_saved_config(manifest["config"]["text"])
    artifacts = manifest["artifacts"]
    recorded = {name: _resolve(root, artifacts[name]["path"]) for name in ARTIFACTS if name in artifacts}
    flows = _resolve(root, (artifacts.get("flows") or artifacts["flows_csv"])["path"])
    prefixes = _resolve(root, artifacts["prefixes"]["path"]) if "prefixes" in artifacts else None
    capture = args.capture.expanduser() if args.capture else _resolve(root, manifest["input"]["path"])
    flow_rows = _data_rows(flows)
    report: dict[str, Any] = {
        "manifest": str(args.manifest),
        "dataset_id": manifest["dataset_id"],
        "flows": {"path": str(flows), "rows": flow_rows,
                  "manifest_rows": (artifacts.get("flows") or artifacts["flows_csv"]).get("row_count")},
        "cache_records": {name: {k: v for k, v in (manifest.get("cache", {}).get(name) or {}).items()
                                 if k in ("schema_version", "fingerprint")}
                          for name in ("flows", "scan-stats", "scan-labels")},
        "chunksize": args.chunksize,
        "buckets": args.buckets,
        "steps": {},
        "artifacts": {},
    }

    def step(name: str, action) -> None:
        started = time.monotonic()
        action()
        report["steps"][name] = {"seconds": round(time.monotonic() - started, 1),
                                 "peak_rss_mib_so_far": _peak_rss_mib()}
        print(f"{name}: {report['steps'][name]}", file=sys.stderr, flush=True)

    chunked = scratch / "chunked"
    if "flow_prefix_membership" in recorded and prefixes is not None:
        step("membership", lambda: write_membership(
            flows, prefixes, chunked / "flow_prefix_membership.csv", chunksize=args.chunksize))
    capture_start = 0.0
    if {"source_scan_windows", "source_scan_summary"} <= recorded.keys():
        capture_start = capture_start_timestamp(capture)
        capture_start = 0.0 if capture_start is None else capture_start
        step("scan-stats", lambda: write_scan_statistics(
            flows, manifest["dataset_id"], config.scan.window_size_seconds,
            config.scan.window_step_seconds, capture_start,
            chunked / "source_scan_windows.csv", chunked / "source_scan_summary.csv",
            chunksize=args.chunksize, buckets=args.buckets))
    if "flow_labels" in recorded:
        windows = recorded.get("source_scan_windows", chunked / "source_scan_windows.csv")
        step("scan-labels", lambda: write_scan_labels(
            flows, windows, config, chunked / "flow_labels.csv", chunksize=args.chunksize))

    whole = scratch / "whole-table"
    if args.whole_table:
        def whole_table() -> None:
            table = pd.read_csv(flows)
            if (chunked / "flow_prefix_membership.csv").exists():
                _write_whole(build_membership(table, pd.read_csv(prefixes)),
                             whole / "flow_prefix_membership.csv")
            if (chunked / "source_scan_windows.csv").exists():
                _write_whole(build_source_scan_windows(
                    table, manifest["dataset_id"], config.scan.window_size_seconds,
                    config.scan.window_step_seconds, capture_start),
                    whole / "source_scan_windows.csv")
                _write_whole(build_source_scan_summary(table, manifest["dataset_id"]),
                             whole / "source_scan_summary.csv")
            if (chunked / "flow_labels.csv").exists():
                thresholded = config.scan.strict.enabled or config.scan.broad.enabled
                labels = (build_flow_labels(table, pd.read_csv(recorded["source_scan_windows"]), config)
                          if thresholded else build_pre_m5_flow_labels(table, config))
                _write_whole(labels, whole / "flow_labels.csv")
        step("whole-table", whole_table)

    matches = []
    for name, path in recorded.items():
        entry: dict[str, Any] = {"recorded": str(path), "recorded_sha256": sha256_file(path)}
        for label, directory in (("chunked", chunked), ("whole_table", whole)):
            candidate = directory / path.name
            if candidate.exists():
                digest = sha256_file(candidate)
                entry[f"{label}_sha256"] = digest
                entry[f"{label}_matches_recorded"] = digest == entry["recorded_sha256"]
                matches.append(entry[f"{label}_matches_recorded"])
        report["artifacts"][name] = entry

    report["all_match"] = bool(matches) and all(matches)
    text = json.dumps(report, indent=2, sort_keys=True)
    (scratch / "report.json").write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0 if report["all_match"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
