"""Select the 30 most observed /24s by flow or packet count from canonical CSV."""
import argparse
import csv
import json
from pathlib import Path
import sqlite3

from .run import DEFAULT_RUNS, run_ranked_selections, verify_runs
from .validation import validate_inputs


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    for command in ('run', 'audit-inputs'):
        p = commands.add_parser(command)
        p.add_argument('--root', type=Path, required=True)
        p.add_argument('--dataset', required=True)
        p.add_argument('--flows', type=Path, required=True, help='canonical CSV with an adjacent flow_manifest.json')
        p.add_argument('--json', action='store_true')
        if command == 'run':
            p.add_argument('--mode', choices=('flow', 'packet', 'both'), required=True)
            p.add_argument('--run', help='output run name for a single mode')
            p.add_argument('--flow-run', help=f'flow run name in both mode (default: {DEFAULT_RUNS["flow"]})')
            p.add_argument('--packet-run', help=f'packet run name in both mode (default: {DEFAULT_RUNS["packet"]})')
            p.add_argument('--chunksize', type=int, default=100000)
    p = commands.add_parser('verify')
    p.add_argument('manifest', type=Path, nargs='+', help='one or both run manifests from the same canonical input')
    p.add_argument('--chunksize', type=int, default=100000)
    p.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)
    try:
        if args.command == 'run':
            if args.mode == 'both':
                if args.run is not None:
                    parser.error('--run is for a single mode; use --flow-run and --packet-run in both mode')
                names = DEFAULT_RUNS.copy()
                for mode in names:
                    override = getattr(args, f'{mode}_run')
                    if override is not None:
                        names[mode] = override
            else:
                if args.flow_run is not None or args.packet_run is not None:
                    parser.error('--flow-run and --packet-run require --mode both')
                names = {args.mode: args.run if args.run is not None else DEFAULT_RUNS[args.mode]}
            paths = run_ranked_selections(args.root, args.dataset, names, args.flows, chunksize=args.chunksize)
            result = dict(status='success', run_manifests={mode: str(path) for mode, path in paths.items()})
            if len(paths) == 1:
                result['run_manifest'] = str(next(iter(paths.values())))
        elif args.command == 'audit-inputs':
            result = validate_inputs(args.root, args.dataset, args.flows)
        else:
            runs = verify_runs(args.manifest, chunksize=args.chunksize)
            result = next(iter(runs.values())) if len(runs) == 1 else dict(status='valid', runs=runs)
    except (ValueError, OSError, KeyError, TypeError, csv.Error, sqlite3.Error) as exc:
        parser.exit(2, f'Ranked /24 selection failed: {exc}\n')
    print(json.dumps(result, indent=2 if args.json else None, ensure_ascii=False, allow_nan=False))
    return 0
