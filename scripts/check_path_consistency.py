"""Check whether each direction of a TCP flow keeps crossing the observed link (read-only).

Assumption under test: routers pick paths per flow (5-tuple hash), so if one
packet of a flow direction crosses the link, the other packets of that same
direction do too. Two checks on IPv4 TCP flows:

A. Handshake seen in both directions (initiator SYN and responder SYN-ACK both
   observed). If the responder later sent ordinary packets (non-SYN, non-RST; so
   the connection was established), did we also see ordinary packets from the
   initiator, and vice versa? Under the assumption both shares are ~100%.

B. Established-looking flows (at least one ordinary packet) that start well
   inside the window: share in which a SYN or SYN-ACK was observed, by
   start-offset bin and by whether one or both directions were seen. Caveat:
   long idle connections opened before the window can reappear mid-window
   without a SYN, so B gives a lower bound, not a clean test.

Usage (repo root on the Linux PC):
  uv run python scripts/check_path_consistency.py 202604081400 [--out DIR]
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from pathlib import Path

import numpy as np
import pandas as pd

from mawi_global_analysis.flow_size_ks.analysis import _input_paths

RUN = 'agurim-ipv4-tcp-udp-v4'
COLS = ['ip_version', 'protocol', 'src_ip', 'start_time', 'packet_count', 'packets_from_src',
        'packets_from_dst', 'syn_count', 'rst_count', 'initial_syn_sender_ip',
        'syn_from_initiator', 'syn_from_responder', 'synack_from_initiator',
        'synack_from_responder', 'rst_from_initiator', 'rst_from_responder']
NUM = [c for c in COLS if c not in ('ip_version', 'protocol', 'src_ip', 'initial_syn_sender_ip')]
OFFSETS = [0, 10, 60, 300, 600, 840, 901]


def chunks(flows: Path, size: int):
    with pd.read_csv(flows, usecols=COLS, chunksize=size, dtype=str, keep_default_na=False) as r:
        for c in r:
            f = c[(c.ip_version == '4') & (c.protocol == '6')].reset_index(drop=True)
            if f.empty:
                continue
            for k in NUM:
                f[k] = pd.to_numeric(f[k], errors='coerce').fillna(0)
            yield f


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument('dataset')
    ap.add_argument('--out', type=Path, default=None)
    ap.add_argument('--chunksize', type=int, default=1_000_000)
    a = ap.parse_args()
    out = a.out or Path(f'path-consistency-{a.dataset}')
    out.mkdir(parents=True, exist_ok=True)
    flows = _input_paths(Path.cwd(), a.dataset, RUN)['flows']

    t0 = min(float(f.start_time.min()) for f in chunks(flows, a.chunksize))
    print(f'flows: {flows}\nwindow start (earliest flow start): {t0:.6f}', flush=True)

    A = defaultdict(int)
    B = defaultdict(lambda: np.zeros(2, np.int64))  # flows, with SYN or SYN-ACK seen
    for f in chunks(flows, a.chunksize):
        init_is_src = (f.initial_syn_sender_ip != '') & (f.initial_syn_sender_ip == f.src_ip)
        init_pk = np.where(init_is_src, f.packets_from_src, f.packets_from_dst)
        resp_pk = np.where(init_is_src, f.packets_from_dst, f.packets_from_src)
        init_ord = init_pk - f.syn_from_initiator - f.synack_from_initiator - f.rst_from_initiator
        resp_ord = resp_pk - f.syn_from_responder - f.synack_from_responder - f.rst_from_responder
        hs = (f.initial_syn_sender_ip != '') & (f.syn_from_initiator > 0) & (f.synack_from_responder > 0)
        A['handshake_both_seen'] += int(hs.sum())
        r = hs & (resp_ord > 0)
        A['resp_ordinary_seen'] += int(r.sum())
        A['resp_ordinary_seen_and_init_ordinary_seen'] += int((r & (init_ord > 0)).sum())
        i = hs & (init_ord > 0)
        A['init_ordinary_seen'] += int(i.sum())
        A['init_ordinary_seen_and_resp_ordinary_seen'] += int((i & (resp_ord > 0)).sum())

        ordinary = (f.packet_count - f.syn_count - f.rst_count) > 0
        bidir = (f.packets_from_src > 0) & (f.packets_from_dst > 0)
        off = f.start_time - t0
        bins = pd.cut(off, OFFSETS, right=False, labels=[f'{a}-{b}s' for a, b in zip(OFFSETS, OFFSETS[1:])])
        g = pd.DataFrame({'bin': bins, 'bidir': bidir, 'syn': f.syn_count > 0})[ordinary.to_numpy()]
        for (b, d), t in g.groupby(['bin', 'bidir'], observed=True):
            B[b, bool(d)] += [len(t), int(t.syn.sum())]

    print('\n[A] Handshake seen in both directions')
    n = A['handshake_both_seen']
    print(f'  flows: {n:,}')
    for k, base in [('resp_ordinary_seen_and_init_ordinary_seen', 'resp_ordinary_seen'),
                    ('init_ordinary_seen_and_resp_ordinary_seen', 'init_ordinary_seen')]:
        print(f'  {k}: {A[k]:,} / {A[base]:,} = {A[k] / max(A[base], 1):.4f}')
    pd.Series(A).to_csv(out / 'handshake_both_seen.csv', header=['flows'])

    rows = [dict(start_offset=b, both_directions_seen=d, flows=v[0], syn_or_synack_seen=v[1],
                 share=v[1] / max(v[0], 1)) for (b, d), v in sorted(B.items())]
    T = pd.DataFrame(rows)
    T.to_csv(out / 'established_syn_seen_by_offset.csv', index=False)
    print('\n[B] Established-looking flows: share with SYN or SYN-ACK seen, by start offset')
    print(T.to_string(index=False))


if __name__ == '__main__':
    main()
