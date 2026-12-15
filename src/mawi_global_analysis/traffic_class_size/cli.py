"""Aggregate canonical flow sizes and render a report from saved Phase 2 bundles."""
from __future__ import annotations

import argparse
from pathlib import Path
import sys


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog='python -m mawi_global_analysis.traffic_class_size',
                                     description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    aggregate = commands.add_parser('aggregate', help='aggregate one selection method')
    aggregate.add_argument('--root', type=Path, default=Path('.'), help='repository containing saved runs')
    aggregate.add_argument('--ks-bundle', type=Path, required=True)
    aggregate.add_argument('--composition', type=Path, required=True, help='port-composition v2 or v3 bundle')
    aggregate.add_argument('--traffic-class', type=Path, required=True, help='traffic-class-v1 bundle')
    aggregate.add_argument('--chunksize', type=int, default=500_000)
    aggregate.add_argument('--use-saved-selection', action='store_true',
                           help='allow a missing selection manifest or verify identical ledgers if its hash changed')
    render = commands.add_parser('render', help='compare saved Phase 2 bundles from a common source run')
    render.add_argument('--input', type=Path, action='append', required=True, help='repeat per selection method')
    render.add_argument('--method', help='selection_method for the two CDFs (default: first input containing Prefix)')
    render.add_argument('--prefix', help='native Prefix for the two CDFs (default: first nonempty Prefix)')
    render.add_argument('--traffic-class', help='class for the class CDF (default: most frequent in the Prefix)')
    render.add_argument('--font', help='font family for the SVG figures')
    render.add_argument('--font-file', help='installed or local font file for the SVG figures')
    comparison = commands.add_parser('compare-class', help='compare within-class flow sizes across datasets')
    comparison.add_argument('--input', type=Path, action='append', required=True, help='repeat per dataset')
    comparison.add_argument('--traffic-class', required=True)
    comparison.add_argument('--label', action='append', help='display name, one per input in the same order')
    comparison.add_argument('--x-max', type=float, help='CDF display limit in packets per flow')
    comparison.add_argument('--min-class-flows', type=int, default=1, help='minimum per Prefix (default: 1)')
    comparison.add_argument('--mean-log-x', action='store_true', help='use a logarithmic axis for the mean plot')
    comparison.add_argument('--dpi', type=int, default=300, help='PNG resolution (minimum and default: 300)')
    comparison.add_argument('--font', help='font family for the figures')
    comparison.add_argument('--font-file', help='installed or local font file for the figures')
    for command in (aggregate, render, comparison):
        command.add_argument('--output', type=Path, required=True, help='new directory (never overwritten)')
    args = parser.parse_args(argv)
    try:
        if args.command == 'aggregate':
            from .analysis import run_bundle
            path = run_bundle(args.root, args.ks_bundle, args.composition, args.traffic_class,
                              args.output, chunksize=args.chunksize,
                              use_saved_selection=args.use_saved_selection,
                              progress=lambda name, count: print(f'{name}: {count:,}', file=sys.stderr))
        elif args.command == 'render':
            from .report import render_report
            path = render_report(args.input, args.output, method=args.method, prefix=args.prefix,
                                 traffic_class=args.traffic_class, font=args.font, font_file=args.font_file)
        else:
            from .comparison import compare_class
            path = compare_class(args.input, args.output, traffic_class=args.traffic_class, labels=args.label,
                                 x_max=args.x_max, min_class_flows=args.min_class_flows, mean_log_x=args.mean_log_x,
                                 dpi=args.dpi, font=args.font, font_file=args.font_file)
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as error:
        print(f'error: {error}', file=sys.stderr)
        return 1
    print(f'wrote {path}')
    return 0
