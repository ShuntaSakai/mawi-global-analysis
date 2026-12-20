import sqlite3

import pytest

from mawi_global_analysis.ranked_prefix_selection.population import build_population
from mawi_global_analysis.ranked_prefix_selection.ranking import select_prefixes
from test_ranked_prefix_validation import population_rows
from test_ranked_prefix_population import write_flows


def test_independent_top_30_with_cutoff_ties_and_overlap(tmp_path):
    rows = population_rows(32)
    rows.append({**rows[31], 'src_port': 42, 'packet_count': 1})
    rows[30]['packet_count'] = 2**65 + 1
    for i, row in enumerate(rows):
        value = 2**65 + 1 if i == 29 else 200
        row.update(byte_count=value, frame_byte_count=value)
    results = []
    for i, (order, size) in enumerate(((rows, 1), (list(reversed(rows)), 13), (rows, 500))):
        flows = write_flows(tmp_path/f'flows{i}.csv', order)
        with sqlite3.connect(':memory:') as db:
            audit = build_population(flows, db, chunksize=size)
            results.append(select_prefixes(db, audit['population_count'], ('flow', 'packet', 'byte')))
    assert results[0] == results[1] == results[2]
    flow = [address >> 8 & 255 for address in results[0]['flow']]
    packet = [address >> 8 & 255 for address in results[0]['packet']]
    expected_packet = sorted(range(32), key=lambda i: (
        -(2**65 + 1 if i == 30 else 3 if i == 31 else 1 + i % 3), i))[:30]
    byte = [address >> 8 & 255 for address in results[0]['byte']]
    assert byte == [29, 31, *range(28)]
    assert set(byte) != set(packet)
    assert flow == [31, *range(29)]
    assert packet == expected_packet
    assert 0 in flow and 0 in packet and set(flow) != set(packet)


@pytest.mark.parametrize('count', [0, 29, 30])
def test_population_size_boundary(tmp_path, count):
    flows = write_flows(tmp_path/'flows.csv', population_rows(count))
    with sqlite3.connect(':memory:') as db:
        audit = build_population(flows, db, chunksize=10)
        if count == 30:
            result = select_prefixes(db, audit['population_count'], ('flow', 'packet', 'byte'))
            assert set(result['flow']) == set(result['packet'])
            assert len(result['flow']) == 30
        else:
            with pytest.raises(ValueError, match=f'need 30, found {count}'):
                select_prefixes(db, audit['population_count'], ('flow', 'packet', 'byte'))
