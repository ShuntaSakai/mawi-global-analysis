"""Count unestablished / response-only TCP flows over all Web12 classes (read-only).

Questions
1. How much of Overall (flows, and the 1-packet share F(1)) consists of TCP flows
   whose packets are all RST, all SYN, or only SYN/SYN-ACK (handshake never
   carried on), and in which Web12 traffic classes are they?
2. RST-only flows: which hosts receive them from many distinct senders
   ("event receivers"), and do the 1-packet RST-only flows go to the same hosts?
3. Between the event receivers and their RST senders, are any SYNs from the RST
   sender side visible? (If the RST senders were SYN-scanning the receivers, their
   SYNs would travel in the same direction as their RSTs.)
4. For each Web12 native prefix, what share of its flows falls in each category?

Categories (TCP only; flag counts are per flow, either direction):
  rst_only      every packet has RST
  syn_only      every packet is a plain SYN (no SYN-ACK)
  synack_only   every packet is a SYN-ACK
  handshake     every packet is SYN or SYN-ACK, both seen
  other_tcp     anything else (some non-SYN, non-RST packet seen)
  udp           UDP flows (not classified here)

Usage (repo root on the Linux PC):
  uv run python scripts/check_unestablished_flows.py 202604081400 [--out DIR]
  uv run python scripts/check_unestablished_flows.py caida-20240718-1900-15m

Reads results/<dataset>/agurim-ipv4-tcp-udp-v4 (flows.csv) and the Web12 prefix
lists; two passes over flows.csv; writes only small CSVs under --out.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from ipaddress import IPv4Network
import json
from pathlib import Path

import numpy as np
import pandas as pd

from mawi_global_analysis import service_port
from mawi_global_analysis.flow_size_ks.analysis import _input_paths, _ipv4_to_int
from mawi_global_analysis.port_composition.analysis import EXTRA_COLUMNS, classify_flow_service_ports
from mawi_global_analysis.traffic_class.analysis import load_rule

RUN = 'agurim-ipv4-tcp-udp-v4'
WEB12 = 'top24-service-port-v3-web12'
METHODS = ('volume', 'flow_count', 'top24_flow', 'top24_packet')
CLASS_HASH = '31ebaae15e589d6037ccfb3a4b3586aaf3c645ce3ee3fc89139f348fb64b22cd'
CATS = ('rst_only', 'syn_only', 'synack_only', 'handshake', 'other_tcp', 'udp')
EXCLUDE = ('rst_only', 'syn_only', 'synack_only', 'handshake')
COLUMNS = ['ip_version', 'protocol', 'src_ip', 'dst_ip', *EXTRA_COLUMNS, 'packet_count',
           'syn_count', 'syn_ack_count', 'rst_count']


def categorize(f: pd.DataFrame) -> np.ndarray:
    n = f.packet_count.to_numpy(np.int64)
    syn = f.syn_count.to_numpy(np.int64)
    sa = f.syn_ack_count.to_numpy(np.int64)
    rst = f.rst_count.to_numpy(np.int64)
    tcp = f.protocol.to_numpy() == '6'
    cat = np.full(len(f), 'other_tcp', dtype=object)
    cat[tcp & (syn == n) & (sa == 0)] = 'syn_only'
    cat[tcp & (sa == n)] = 'synack_only'
    cat[tcp & (syn == n) & (sa > 0) & (sa < n)] = 'handshake'
    cat[tcp & (rst == n)] = 'rst_only'
    cat[~tcp] = 'udp'
    return cat


def chunks(flows: Path, chunksize: int):
    with pd.read_csv(flows, usecols=COLUMNS, chunksize=chunksize, dtype=str,
                     keep_default_na=False) as reader:
        for chunk in reader:
            f = chunk.loc[chunk.ip_version == '4'].reset_index(drop=True)
            if f.empty:
                continue
            for c in ('packet_count', 'syn_count', 'syn_ack_count', 'rst_count'):
                f[c] = pd.to_numeric(f[c], errors='coerce').fillna(0).astype(np.int64)
            yield f


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument('dataset')
    ap.add_argument('--out', type=Path, default=None)
    ap.add_argument('--chunksize', type=int, default=500_000)
    ap.add_argument('--min-senders', type=int, default=1000,
                    help='RST-only receivers with at least this many distinct senders are event receivers')
    a = ap.parse_args()
    root = Path.cwd()
    out = a.out or Path(f'unestablished-check-{a.dataset}')
    out.mkdir(parents=True, exist_ok=True)

    rule, _, digest, _ = load_rule(root / 'configs' / 'traffic-classes.yaml')
    if digest != CLASS_HASH:
        raise SystemExit('traffic-classes.yaml differs from Web12')
    lookup = rule.port_lookup()
    order = list(rule.order)
    flows = _input_paths(root, a.dataset, RUN)['flows']
    prefixes = {}
    for m in METHODS:
        s = json.loads((root / 'results' / a.dataset / WEB12 / m / 'sizes' / 'summary.json').read_text())
        for p in s['selected_prefixes']:
            prefixes.setdefault(p, []).append(m)
    nets = {p: IPv4Network(p) for p in prefixes}
    print(f'flows: {flows}\nWeb12 native prefixes: {len(nets)}', flush=True)

    # ---- pass 1: class x category counts, RST-only receiver breadth ----
    counts = defaultdict(lambda: np.zeros(3, np.int64))  # flows, packets, one-packet flows
    rst_pairs: set[tuple[int, int]] = set()
    rst_recv = defaultdict(lambda: np.zeros(2, np.int64))  # flows >=2, flows ==1
    for f in chunks(flows, a.chunksize):
        ports = classify_flow_service_ports(f, service_port.V3_RULE, lookup)
        cls = np.array(order, dtype=object)[lookup.class_ids(ports.protocol, ports.service, ports.class_only)]
        cat = categorize(f)
        n = f.packet_count.to_numpy(np.int64)
        g = pd.DataFrame({'cls': cls, 'cat': cat, 'n': n, 'one': n == 1})
        for (c, k), t in g.groupby(['cls', 'cat']):
            counts[c, k] += [len(t), int(t.n.sum()), int(t.one.sum())]
        r = cat == 'rst_only'
        if r.any():
            src = _ipv4_to_int(f.src_ip[r], 'src_ip')
            dst = _ipv4_to_int(f.dst_ip[r], 'dst_ip')
            rst_pairs.update(zip(dst.tolist(), src.tolist()))
            for d, one in zip(dst.tolist(), (n[r] == 1).tolist()):
                rst_recv[d][1 if one else 0] += 1

    tab = pd.DataFrame([dict(cls=c, cat=k, flows=v[0], packets=v[1], one_packet_flows=v[2])
                        for (c, k), v in counts.items()])
    tab.to_csv(out / 'class_category_counts.csv', index=False)
    tot = tab.flows.sum()
    one = tab.one_packet_flows.sum()
    exc = tab[tab.cat.isin(EXCLUDE)]
    print(f'\n[1] Overall IPv4 flows: {tot:,}  F(1)={one / tot:.3f}')
    print(tab.groupby('cat')[['flows', 'one_packet_flows']].sum().assign(
        share=lambda t: t.flows / tot).reindex(CATS).to_string())
    keep = tab[~tab.cat.isin(EXCLUDE)]
    print(f'excluded categories: {exc.flows.sum() / tot:.1%} of flows; '
          f'after exclusion flows={keep.flows.sum():,}  F(1)={keep.one_packet_flows.sum() / keep.flows.sum():.3f}')
    pv = tab.pivot_table(index='cls', columns='cat', values='flows', aggfunc='sum', fill_value=0)
    pv = pv.reindex(index=order, columns=list(CATS), fill_value=0)
    pv['total'] = pv.sum(axis=1)
    pv['excluded_share'] = pv[list(EXCLUDE)].sum(axis=1) / pv.total
    print('\nflows by class and category'); print(pv.to_string())

    senders = defaultdict(int)
    for d, _ in rst_pairs:
        senders[d] += 1
    rec = pd.DataFrame([dict(receiver=d, senders=senders[d], flows_ge2=v[0], flows_1=v[1])
                        for d, v in rst_recv.items()]).sort_values('senders', ascending=False)
    rec['receiver_ip'] = [str(IPv4Network((int(x), 32)).network_address) for x in rec.receiver]
    event = set(rec[rec.senders >= a.min_senders].receiver.tolist())
    rec.head(200).to_csv(out / 'rst_only_receivers_top200.csv', index=False)
    ev = rec[rec.receiver.isin(event)]
    print(f'\n[2] RST-only receivers with >= {a.min_senders} distinct senders: {len(event)}')
    print(f'  RST-only flows to them: >=2 packets {ev.flows_ge2.sum():,} of {rec.flows_ge2.sum():,}; '
          f'1 packet {ev.flows_1.sum():,} of {rec.flows_1.sum():,}')
    event_senders = {s for d, s in rst_pairs if d in event}
    del rst_pairs

    # ---- pass 2: flows touching event receivers; per-prefix category shares ----
    ev_arr = np.array(sorted(event), dtype=np.int64)
    es_arr = np.array(sorted(event_senders), dtype=np.int64)
    touch = defaultdict(int)
    pref = defaultdict(lambda: defaultdict(int))
    for f in chunks(flows, a.chunksize):
        cat = categorize(f)
        src = _ipv4_to_int(f.src_ip, 'src_ip')
        dst = _ipv4_to_int(f.dst_ip, 'dst_ip')
        if len(ev_arr):
            s_ev, d_ev = np.isin(src, ev_arr), np.isin(dst, ev_arr)
            s_es, d_es = np.isin(src, es_arr), np.isin(dst, es_arr)
            pair = (s_ev & d_es) | (d_ev & s_es)
            if pair.any():
                syn = f.syn_count.to_numpy() > 0
                sa = f.syn_ack_count.to_numpy() > 0
                for k, has_syn, has_sa in zip(cat[pair], syn[pair], sa[pair]):
                    touch[k, bool(has_syn), bool(has_sa)] += 1
        for p, net in nets.items():
            lo, hi = int(net.network_address), int(net.broadcast_address)
            mem = ((lo <= src) & (src <= hi)) | ((lo <= dst) & (dst <= hi))
            if mem.any():
                ks, cs = np.unique(cat[mem], return_counts=True)
                for k, c in zip(ks, cs):
                    pref[p][k] += int(c)
    t = pd.DataFrame([dict(category=k, any_syn=s, any_synack=x, flows=v) for (k, s, x), v in touch.items()])
    t = t.sort_values('flows', ascending=False) if not t.empty else t
    t.to_csv(out / 'event_pair_flows.csv', index=False)
    print(f'\n[3] Flows between event receivers and their RST senders (any category): {t.flows.sum() if not t.empty else 0:,}')
    print(t.to_string(index=False) if not t.empty else '  none')
    rows = []
    for p, d in pref.items():
        total = sum(d.values())
        rows.append(dict(prefix=p, methods='|'.join(prefixes[p]), flows=total,
                         excluded_share=sum(d[k] for k in EXCLUDE) / total,
                         **{f'{k}_share': d[k] / total for k in CATS},
                         event_receiver_inside=any(int(IPv4Network(p).network_address) <= r <= int(IPv4Network(p).broadcast_address) for r in event),
                         event_sender_inside=bool(np.any((es_arr >= int(IPv4Network(p).network_address)) & (es_arr <= int(IPv4Network(p).broadcast_address))))))
    P = pd.DataFrame(rows).sort_values('excluded_share', ascending=False)
    P.to_csv(out / 'prefix_category_shares.csv', index=False)
    print('\n[4] Web12 native prefixes by excluded share (top 25)')
    print(P[['prefix', 'methods', 'flows', 'excluded_share', 'rst_only_share', 'syn_only_share',
             'event_receiver_inside', 'event_sender_inside']].head(25).to_string(index=False))
    print(f'\nprefixes containing an event receiver: {int(P.event_receiver_inside.sum())}, '
          f'an event sender: {int(P.event_sender_inside.sum())}')


if __name__ == '__main__':
    main()
