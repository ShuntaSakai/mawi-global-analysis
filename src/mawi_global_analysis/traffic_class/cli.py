"""Classify saved composition bundles, audit Overall, or render up to three methods."""
from __future__ import annotations

import argparse
from pathlib import Path
import sys


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog='python -m mawi_global_analysis.traffic_class',
                                     description='traffic classes per prefix from a port-composition bundle')
    commands = parser.add_subparsers(dest='command', required=True)
    classify = commands.add_parser('classify', help='classify one port-composition bundle')
    classify.add_argument('--composition', type=Path, required=True, help='port-composition v2 or v3 bundle')
    classify.add_argument('--ks-bundle', type=Path, required=True,
                          help='the flow-size KS bundle the composition was matched to')
    classify.add_argument('--rule', type=Path, default=None,
                          help='class table YAML (default configs/traffic-classes.yaml)')
    classify.add_argument('--output', type=Path, required=True, help='new directory (never overwritten)')
    audit = commands.add_parser('audit-undetermined', help='audit undetermined canonical IPv4 flows (Overall)')
    audit.add_argument('--before', type=Path, required=True, help='13-class bundle before the UDP/3389 change')
    audit.add_argument('--after', type=Path, required=True, help='13-class bundle after the UDP/3389 change')
    audit.add_argument('--composition', type=Path, required=True, help='port-composition bundle used by both')
    audit.add_argument('--root', type=Path, default=Path('.'), help='repository root for a recorded relative CSV path')
    audit.add_argument('--flows', type=Path, help='canonical flows.csv (default: the recorded artifact path)')
    audit.add_argument('--iana-registry', type=Path, required=True, help='local IANA CSV snapshot')
    audit.add_argument('--chunksize', type=int, default=500_000)
    audit.add_argument('--output', type=Path, required=True, help='new directory (never overwritten)')
    render = commands.add_parser('render', help='figures and scatter dashboard with optional port details')
    render.add_argument('--input', type=Path, action='append', required=True,
                        help='traffic-class bundle; repeat for up to three selection methods')
    render.add_argument('--composition', type=Path, action='append',
                        help='matching port-composition bundle; repeat once per input to enable port details')
    render.add_argument('--iana-registry', type=Path, help='local IANA CSV snapshot for port details')
    render.add_argument('--undetermined-audit', type=Path,
                        help='verified Overall audit bundle for the undetermined panel (requires --composition)')
    render.add_argument('--output', type=Path, required=True, help='new directory (never overwritten)')
    render.add_argument('--font', default=None)
    render.add_argument('--font-file', type=str, default=None)
    render.add_argument('--dpi', type=int, default=300)
    args = parser.parse_args(argv)
    try:
        if args.command == 'classify':
            from .analysis import classify as run, export
            path = export(run(args.composition, args.ks_bundle, args.rule), args.output)
            print(f'wrote {path}')
        elif args.command == 'audit-undetermined':
            from .undetermined import run_audit
            path = run_audit(args.before, args.after, args.composition, args.iana_registry, args.output,
                             root=args.root, flows=args.flows, chunksize=args.chunksize)
            print(f'wrote {path}')
        else:
            from .dashboard import render_all
            path = render_all(args.input, args.output, font=args.font, font_file=args.font_file, dpi=args.dpi,
                              compositions=args.composition, iana_registry=args.iana_registry,
                              undetermined_audit=args.undetermined_audit)
            print(f'wrote figures and dashboard to {path}')
    except (OSError, ValueError, RuntimeError) as error:
        print(f'error: {error}', file=sys.stderr)
        return 1
    return 0
