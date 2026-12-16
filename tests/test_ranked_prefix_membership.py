from ipaddress import IPv4Address

from mawi_global_analysis.ranked_prefix_selection.run import _write_membership
from test_ranked_prefix_integration import read_csv
from test_ranked_prefix_population import write_flows


def test_shared_or_membership_and_exact_counts(tmp_path):
    flows = write_flows(tmp_path/'flows.csv', [
        dict(src_ip='192.0.2.1', dst_ip='192.0.2.2'),
        dict(src_ip='192.0.2.3', dst_ip='198.51.100.1'),
        dict(src_ip='203.0.113.1', dst_ip='198.51.100.2', protocol=17),
        dict(src_ip='192.0.2.9', dst_ip='198.51.100.9', protocol=1),
        dict(src_ip='2001:db8::1', dst_ip='2001:db8::2', ip_version=6),
    ])
    a = int(IPv4Address('192.0.2.0'))
    b = int(IPv4Address('198.51.100.0'))
    work = {mode: tmp_path/mode for mode in ('flow', 'packet')}
    for folder in work.values():
        folder.mkdir()
    counts, edges = _write_membership(flows, work, {'flow': (a, b), 'packet': (b,)}, chunksize=1)
    assert counts == {'flow': {a: [2, 4, 240], b: [2, 4, 240]}, 'packet': {b: [2, 4, 240]}}
    assert edges == {'flow': 8, 'packet': 4}
    rows = read_csv(work['flow']/'flow_prefix_membership.csv')
    native = {(r['flow_id'], r['analysis_prefix'], r['src_match'], r['dst_match'])
              for r in rows if r['analysis_scope'] == 'native'}
    assert native == {
        ('0', '192.0.2.0/24', 'True', 'True'),
        ('1', '192.0.2.0/24', 'True', 'False'),
        ('1', '198.51.100.0/24', 'False', 'True'),
        ('2', '198.51.100.0/24', 'False', 'True'),
    }
    assert native == {(r['flow_id'], r['analysis_prefix'], r['src_match'], r['dst_match'])
                      for r in rows if r['analysis_scope'] == 'normalized_24'}
