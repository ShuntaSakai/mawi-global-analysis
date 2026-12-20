"""Command line: ``aggregate`` (composition.csv, prefix_summary.csv, summary.json)."""
from __future__ import annotations

import argparse
from pathlib import Path
import sys


def _progress(name: str, count: int) -> None:
    print(f'  {name}: {count:,} rows', file=sys.stderr, flush=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog='python -m mawi_global_analysis.port_composition',
                                     description='per-prefix (protocol, service port) composition')
    commands = parser.add_subparsers(dest='command', required=True)
    aggregate = commands.add_parser('aggregate', help='aggregate a saved run into a new directory')
    aggregate.add_argument('--root', type=Path, default=Path('.'))
    aggregate.add_argument('--dataset', required=True)
    aggregate.add_argument('--run', default=None,
                           help='main run (flows and Overall); taken from --ks-bundle when omitted')
    aggregate.add_argument('--selection-run', default=None,
                           help='run supplying the selected prefixes; taken from --ks-bundle when omitted')
    aggregate.add_argument('--ks-bundle', type=Path, default=None,
                           help='flow-size KS output to match (run, selection run and every total must agree)')
    aggregate.add_argument('--selection-method', required=True,
                           help='label written to every row, e.g. volume, flow_count, top24_flow, top24_packet, top24_byte')
    aggregate.add_argument('--rule', type=Path, default=None,
                           help='legacy service-port rule YAML (default configs/port-composition.yaml)')
    aggregate.add_argument('--class-rule', type=Path,
                           help='traffic class table to bind to the improved v3 service-port rule')
    aggregate.add_argument('--compare-legacy', type=Path,
                           help='matching v2 composition to verify the Overall B to C comparison')
    aggregate.add_argument('--output', type=Path, required=True, help='new directory (never overwritten)')
    aggregate.add_argument('--flow-detail', action='store_true',
                           help='also write per-member-flow flow_detail.csv.gz (large)')
    aggregate.add_argument('--chunksize', type=int, default=500_000)
    aggregate.add_argument('--skip-content-hash', action='store_true',
                           help='skip sha256 of large input CSVs (row counts and membership are still checked)')
    aggregate.add_argument('--use-saved-selection', action='store_true',
                           help='allow a missing selection manifest or verify identical ledgers if its hash changed')
    args = parser.parse_args(argv)
    try:
        from .analysis import run_bundle
        path, result = run_bundle(
            args.root, args.dataset, args.run, args.output, selection_method=args.selection_method,
            selection_run=args.selection_run, rule_path=args.rule, ks_bundle=args.ks_bundle,
            class_rule_path=args.class_rule, compare_legacy=args.compare_legacy,
            flow_detail=args.flow_detail, chunksize=args.chunksize,
            verify_content_hashes=not args.skip_content_hash,
            use_saved_selection=args.use_saved_selection, progress=_progress)
        print(f'wrote {path} (run {result.run_name}, selection run {result.selection_run or "-"}, '
              f'{len(result.prefixes)} prefixes, Overall {result.ks.overall.flow_count:,} flows)')
    except (OSError, ValueError, RuntimeError) as error:
        print(f'error: {error}', file=sys.stderr)
        return 1
    return 0
