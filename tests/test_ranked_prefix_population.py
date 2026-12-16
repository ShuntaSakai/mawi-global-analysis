"""Synthetic populations; no MAWI evidence."""
import csv
import importlib
import ipaddress
import sqlite3

import pytest
from mawi_global_analysis.flow_stage import FLOW_COLUMNS


def api():
    try:
        return importlib.import_module('mawi_global_analysis.ranked_prefix_selection.population')
    except ModuleNotFoundError:
        pytest.fail('ranked population module missing')


def write_flows(path, rows):
    defaults = dict.fromkeys(FLOW_COLUMNS, '')
    defaults.update(ip_version=4, protocol=6, src_port=1000, dst_port=80,
                    packet_count=2, byte_count=120, frame_byte_count=120,
                    start_time='1775624400', end_time='1775624401')
    with path.open('w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=FLOW_COLUMNS); w.writeheader()
        for i, row in enumerate(rows):
            w.writerow({**defaults, 'flow_id': str(i), **row})
    return path


def test_both_endpoints_deduplicated_ipv4_tcp_udp_only(tmp_path):
    p = write_flows(tmp_path/'flows.csv', [
        dict(src_ip='192.0.2.1', dst_ip='198.51.100.1'),
        dict(src_ip='192.0.2.2', dst_ip='192.0.2.3', protocol=17),
        dict(src_ip='203.0.113.1', dst_ip='203.0.114.1', protocol=1),
        dict(src_ip='2001:db8::1', dst_ip='2001:db8::2', ip_version=6),
    ])
    with sqlite3.connect(':memory:') as db:
        audit = api().build_population(p, db, chunksize=1)
        assert list(api().iter_population(db)) == [
            (int(ipaddress.IPv4Address('192.0.2.0')), 2, 4, 240),
            (int(ipaddress.IPv4Address('198.51.100.0')), 1, 2, 120),
        ]
        assert audit['input_rows'] == 4 and audit['included_flows'] == 2


@pytest.mark.parametrize('change', [dict(flow_id='0'), dict(src_ip='bad'), dict(byte_count=121), dict(packet_count=0)])
def test_invalid_flows_across_chunks_rejected(tmp_path, change):
    p = write_flows(tmp_path/'flows.csv', [dict(src_ip='192.0.2.1', dst_ip='198.51.100.1'), {'src_ip': '192.0.3.1', 'dst_ip': '198.51.100.2', **change}])
    with sqlite3.connect(':memory:') as db, pytest.raises(ValueError): api().build_population(p, db, chunksize=1)


def test_reversed_duplicate_tuple_rejected(tmp_path):
    p = write_flows(tmp_path/'flows.csv', [dict(src_ip='192.0.2.1', dst_ip='198.51.100.1'), dict(src_ip='198.51.100.1', dst_ip='192.0.2.1', src_port=80, dst_port=1000)])
    with sqlite3.connect(':memory:') as db, pytest.raises(ValueError, match='tuple'): api().build_population(p, db, chunksize=1)


def test_population_order_and_chunk_size_independent(tmp_path):
    rows=[dict(src_ip=f'10.0.{i}.1',dst_ip=f'10.1.{i}.2') for i in range(24)]
    outcomes=[]
    for i,(order,size) in enumerate([(rows,1),(list(reversed(rows)),7),(rows,100)]):
        p=write_flows(tmp_path/f'{i}.csv',order)
        with sqlite3.connect(':memory:') as db:
            api().build_population(p,db,chunksize=size)
            outcomes.append(list(api().iter_population(db)))
    assert outcomes[0]==outcomes[1]==outcomes[2] and len(outcomes[0])==48
