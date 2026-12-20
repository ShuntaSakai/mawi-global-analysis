"""Inspect web-port TCP flows that carry no payload (read-only).

Question: are the many "~3 packets, ~6 s, 54-byte" web flows in Overall
unanswered connection attempts (SYN retries to one server) or Scan-like
(one sender probing many receivers)?

Usage (repo root on the Linux PC):
  uv run python scripts/check_web_control_flows.py --flows <path to flows.csv> [--out DIR]

Notes
- "web" here is an approximation: TCP with src or dst port in 80/443/8080/8443.
  It is NOT the service-port-v3 class used in Web12 (UDP/443 is left out on
  purpose, since the question is about TCP flags).
- Reads flows.csv in chunks; writes nothing except small CSVs under --out.
"""
from __future__ import annotations

import argparse
from pathlib import Path

import pandas as pd

WEB_PORTS = {80, 443, 8080, 8443}
COLS = [
    "protocol", "src_ip", "src_port", "dst_ip", "dst_port", "packet_count",
    "duration", "transport_payload_byte_count", "packets_from_src",
    "packets_from_dst", "initial_syn_sender_ip", "initial_syn_receiver_ip",
    "initial_syn_receiver_port", "syn_count", "syn_ack_count", "ack_count",
    "rst_count",
]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--flows", required=True, type=Path)
    ap.add_argument("--out", type=Path, default=Path("web-control-check"))
    ap.add_argument("--chunksize", type=int, default=2_000_000)
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)

    keep = []
    n_web = n_web_ge2 = 0
    for ch in pd.read_csv(a.flows, usecols=COLS, chunksize=a.chunksize, low_memory=False):
        ch = ch[ch.protocol == 6]
        web = ch[ch.src_port.isin(WEB_PORTS) | ch.dst_port.isin(WEB_PORTS)]
        n_web += len(web)
        ge2 = web[web.packet_count >= 2]
        n_web_ge2 += len(ge2)
        keep.append(ge2[ge2.transport_payload_byte_count == 0])
    d = pd.concat(keep, ignore_index=True)
    print(f"TCP web-port flows: {n_web:,}  with >=2 packets: {n_web_ge2:,}  "
          f"of which no payload: {len(d):,} ({len(d) / max(n_web_ge2, 1):.1%})")

    # 1. Flag pattern of payload-free flows with >=2 packets
    d["reverse_seen"] = d.packets_from_dst > 0
    d["syn_only"] = (d.syn_count == d.packet_count) & (d.syn_ack_count == 0)
    pat = (d.groupby(["packet_count", "syn_count", "syn_ack_count", "ack_count",
                      "rst_count", "reverse_seen"]).size()
             .sort_values(ascending=False).rename("flows").reset_index())
    pat["share"] = pat.flows / len(d)
    print("\n[1] Top flag patterns (payload-free, >=2 packets)")
    print(pat.head(15).to_string(index=False))
    pat.to_csv(a.out / "flag_patterns.csv", index=False)

    s = d[d.syn_only].copy()
    print(f"\nSYN-only flows (all packets are SYN, no SYN-ACK): {len(s):,} "
          f"({len(s) / max(len(d), 1):.1%} of payload-free >=2-packet flows)")
    if s.empty:
        return

    # 2. Timing: does it look like SYN retransmission?
    print("\n[2] Duration of SYN-only flows by packet count (seconds)")
    print(s.groupby("packet_count").duration
           .describe(percentiles=[.25, .5, .75])[["count", "25%", "50%", "75%"]]
           .head(6).to_string())

    # 3. Sender breadth: retry to one server, or one sender to many receivers?
    snd = s.initial_syn_sender_ip.fillna(s.src_ip)
    rcv = s.initial_syn_receiver_ip.fillna(s.dst_ip)
    s["sender"], s["receiver"] = snd, rcv
    per = s.groupby("sender").agg(flows=("receiver", "size"),
                                  receivers=("receiver", "nunique"),
                                  ports=("initial_syn_receiver_port", "nunique"))
    per = per.sort_values("flows", ascending=False)
    per.to_csv(a.out / "syn_only_senders.csv")
    bins = [0, 1, 9, 99, 999, float("inf")]
    labels = ["1", "2-9", "10-99", "100-999", ">=1000"]
    per["breadth"] = pd.cut(per.receivers, bins=bins, labels=labels)
    br = per.groupby("breadth", observed=False).agg(senders=("flows", "size"), flows=("flows", "sum"))
    br["flow_share"] = br.flows / br.flows.sum()
    print("\n[3] SYN-only flows by how many distinct receivers their sender hit")
    print(br.to_string())
    print("\nTop 10 senders of SYN-only flows")
    print(per.head(10).to_string())


if __name__ == "__main__":
    main()
