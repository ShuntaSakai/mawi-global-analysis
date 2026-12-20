"""Inspect TCP flag patterns of web-port TCP flows (read-only).

Questions
- Which flag patterns make up the 1-packet and the >=2-packet web flows?
- RST-only flows (only RSTs seen, nothing in reverse): rejections of ordinary
  connections, backscatter (one victim answering many spoofed sources), or
  answers to a scanner (many targets answering one host)?
- SYN-only flows: retries to one server, or one sender probing many hosts?

Usage (repo root on the Linux PC):
  uv run python scripts/check_web_control_flows.py --flows <path to flows.csv> [--out DIR]

Notes
- "web" here is an approximation: TCP with src or dst port in 80/443/8080/8443.
  It is NOT the service-port-v3 class used in Web12 (UDP/443 is left out on
  purpose, since the question is about TCP flags).
- transport_payload_byte_count is the captured payload; on header-only traces
  (MAWI) it is ~0 for every flow, so payload is not used here.
- src is the first observed side of a flow, not necessarily the initiator.
- Reads flows.csv in chunks; writes only small CSVs under --out.
"""
from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd

WEB_PORTS = {80, 443, 8080, 8443}
COLS = [
    "protocol", "src_ip", "src_port", "dst_ip", "dst_port", "packet_count",
    "duration", "packets_from_src", "packets_from_dst",
    "initial_syn_sender_ip", "initial_syn_receiver_ip",
    "initial_syn_receiver_port", "syn_count", "syn_ack_count", "ack_count",
    "rst_count",
]
PAT = ["packet_count", "syn_count", "syn_ack_count", "ack_count", "rst_count", "reverse_seen"]
BINS = [0, 1, 9, 99, 999, float("inf")]
LABELS = ["1", "2-9", "10-99", "100-999", ">=1000"]


def breadth(df: pd.DataFrame, who: str, other: str, title: str, out: Path) -> None:
    per = df.groupby(who).agg(flows=(other, "size"), peers=(other, "nunique"))
    per = per.sort_values("flows", ascending=False)
    per.to_csv(out)
    per["breadth"] = pd.cut(per.peers, bins=BINS, labels=LABELS)
    br = per.groupby("breadth", observed=False).agg(hosts=("flows", "size"), flows=("flows", "sum"))
    br["flow_share"] = br.flows / max(br.flows.sum(), 1)
    print(f"\n{title}")
    print(br.to_string())
    print("top 5:")
    print(per.head(5).to_string())


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--flows", required=True, type=Path)
    ap.add_argument("--out", type=Path, default=Path("web-control-check"))
    ap.add_argument("--chunksize", type=int, default=2_000_000)
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)

    one_pat: pd.Series | None = None
    keep = []
    n_web = 0
    for ch in pd.read_csv(a.flows, usecols=COLS, chunksize=a.chunksize, low_memory=False):
        ch = ch[ch.protocol == 6]
        web = ch[ch.src_port.isin(WEB_PORTS) | ch.dst_port.isin(WEB_PORTS)].copy()
        n_web += len(web)
        web["reverse_seen"] = web.packets_from_dst > 0
        one = web[web.packet_count == 1]
        c = one.groupby(PAT).size()
        one_pat = c if one_pat is None else one_pat.add(c, fill_value=0)
        keep.append(web[web.packet_count >= 2])
    d = pd.concat(keep, ignore_index=True)
    n_one = int(one_pat.sum()) if one_pat is not None else 0
    print(f"TCP web-port flows: {n_web:,}  1-packet: {n_one:,}  >=2 packets: {len(d):,}")

    # 0. 1-packet flows: which single packet?
    if one_pat is not None and n_one:
        p1 = one_pat.sort_values(ascending=False).rename("flows").reset_index()
        p1["share"] = p1.flows / n_one
        print("\n[0] 1-packet flows by flag counts")
        print(p1.head(10).to_string(index=False))
        p1.to_csv(a.out / "flag_patterns_1packet.csv", index=False)

    # 1. >=2-packet flows: flag patterns
    pat = d.groupby(PAT).size().sort_values(ascending=False).rename("flows").reset_index()
    pat["share"] = pat.flows / len(d)
    print("\n[1] >=2-packet flows by flag counts")
    print(pat.head(15).to_string(index=False))
    pat.to_csv(a.out / "flag_patterns.csv", index=False)

    # 2. RST-only flows (only RSTs, nothing in reverse)
    r = d[(d.rst_count == d.packet_count) & ~d.reverse_seen].copy()
    print(f"\n[2] RST-only flows (>=2 packets): {len(r):,} ({len(r) / max(len(d), 1):.1%} of >=2-packet)")
    if not r.empty:
        r["rst_from_web_port"] = r.src_port.isin(WEB_PORTS)
        print("RST sender uses a web port (src_port in 80/443/8080/8443):",
              f"{r.rst_from_web_port.mean():.1%}")
        print("duration by packet count (s):")
        print(r.groupby("packet_count").duration
               .describe(percentiles=[.25, .5, .75])[["count", "25%", "50%", "75%"]]
               .head(5).to_string())
        breadth(r, "src_ip", "dst_ip",
                "RST senders by number of distinct receivers (many -> backscatter-like)",
                a.out / "rst_only_senders.csv")
        breadth(r, "dst_ip", "src_ip",
                "RST receivers by number of distinct senders (many -> answers to a scanner)",
                a.out / "rst_only_receivers.csv")

    # 3. SYN-only flows
    s = d[(d.syn_count == d.packet_count) & (d.syn_ack_count == 0)].copy()
    print(f"\n[3] SYN-only flows (>=2 packets): {len(s):,} ({len(s) / max(len(d), 1):.1%} of >=2-packet)")
    if not s.empty:
        print("duration by packet count (s):")
        print(s.groupby("packet_count").duration
               .describe(percentiles=[.25, .5, .75])[["count", "25%", "50%", "75%"]]
               .head(6).to_string())
        s["sender"] = s.initial_syn_sender_ip.fillna(s.src_ip)
        s["receiver"] = s.initial_syn_receiver_ip.fillna(s.dst_ip)
        breadth(s, "sender", "receiver",
                "SYN senders by number of distinct receivers (many -> scan-like)",
                a.out / "syn_only_senders.csv")


if __name__ == "__main__":
    main()
