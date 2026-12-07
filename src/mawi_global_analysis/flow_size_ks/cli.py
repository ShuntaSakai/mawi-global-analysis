"""Command line: ``aggregate`` (exact bundle), ``render`` (figures + dashboard) and
``overlay`` (KS vs flow count of several selections, staged)."""
from __future__ import annotations

import argparse
from pathlib import Path
import sys


def _progress(name: str, count: int) -> None:
    print(f'  {name}: {count:,} rows', file=sys.stderr, flush=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog='python -m mawi_global_analysis.flow_size_ks',
                                     description='Overall vs native prefix flow-size ECDF and exact KS')
    commands = parser.add_subparsers(dest='command', required=True)
    aggregate = commands.add_parser('aggregate', help='validate a saved baseline run and export exact statistics')
    aggregate.add_argument('--root', type=Path, default=Path('.'))
    aggregate.add_argument('--dataset', required=True)
    aggregate.add_argument('--run', required=True)
    aggregate.add_argument('--output', type=Path, required=True, help='new directory (never overwritten)')
    aggregate.add_argument('--chunksize', type=int, default=500_000)
    aggregate.add_argument('--selection-run', default=None,
                           help='take the selected native prefixes from this run (e.g. two-stage or Random); '
                                'Overall and flows still come from --run')
    aggregate.add_argument('--skip-content-hash', action='store_true',
                           help='skip sha256 of large input CSVs (row counts and membership are still checked)')
    render = commands.add_parser('render', help='render PDF/PNG for every sort key and the dashboard')
    render.add_argument('--input', type=Path, required=True, help='directory written by aggregate')
    render.add_argument('--figures', type=Path, default=None, help='new directory (default: <input>/figures)')
    render.add_argument('--font', default=None, help='matplotlib font family name')
    render.add_argument('--font-file', type=str, default=None, help='font file to register (e.g. HaranoAjiGothic-Regular.otf)')
    render.add_argument('--dpi', type=int, default=300)
    overlay = commands.add_parser(
        'overlay', help='KS value vs flow count of several selections on common axes, one figure per stage')
    overlay.add_argument('--series', action='append', required=True, metavar='LABEL=DIR',
                         help='label and aggregate directory of one selection; repeat in stage order '
                              '(stage k draws the first k)')
    overlay.add_argument('--output', type=Path, required=True, help='new directory (never overwritten)')
    overlay.add_argument('--single-packet-line', action='store_true',
                         help='draw D = 1 - F_Overall(1), the D of a prefix whose flows all have one packet')
    overlay.add_argument('--font', default=None, help='matplotlib font family name')
    overlay.add_argument('--font-file', type=str, default=None, help='font file to register')
    overlay.add_argument('--dpi', type=int, default=300)
    args = parser.parse_args(argv)
    try:
        if args.command == 'aggregate':
            from .analysis import analyze_run, export_results
            result = analyze_run(args.root, args.dataset, args.run, chunksize=args.chunksize,
                                 verify_content_hashes=not args.skip_content_hash, progress=_progress,
                                 selection_run=args.selection_run)
            path = export_results(result, args.output)
            print(f'wrote {path} ({len(result.prefixes)} prefixes, Overall {result.overall.flow_count:,} flows)')
        elif args.command == 'overlay':
            from .overlay import parse_series, render_overlay
            path = render_overlay([parse_series(text) for text in args.series], args.output,
                                  font=args.font, font_file=args.font_file, dpi=args.dpi,
                                  single_packet_line=args.single_packet_line)
            print(f'wrote {len(args.series)} stages to {path}')
        else:
            from .dashboard import render_all
            figures = render_all(args.input, args.figures, font=args.font,
                                 font_file=args.font_file, dpi=args.dpi)
            print(f'wrote figures and dashboard to {figures}')
    except (OSError, ValueError, RuntimeError) as error:
        print(f'error: {error}', file=sys.stderr)
        return 1
    return 0
