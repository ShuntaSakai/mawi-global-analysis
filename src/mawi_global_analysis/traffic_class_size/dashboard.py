"""Validate saved distributions and embed the data for the offline report."""
from __future__ import annotations

from fractions import Fraction
from html import escape
from ipaddress import IPv4Network
from itertools import accumulate
from pathlib import Path
from string import Template

from mawi_global_analysis.flow_size_ks.analysis import OVERALL
from mawi_global_analysis.flow_size_ks.metrics import ks_exact
from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.traffic_class.port_details import browser_integer, script_json

from .metrics import DISTANCES, median, mixture_frequencies, pooled

ASSETS = ('dashboard.html', 'dashboard.js')


def _number_matches(saved, expected):
    return saved == '' if expected is None else saved != '' and float(saved) == expected


def _share(count, total):
    return count / total if total else None


def validate_class_stats(row, table, overall, n, total, label):
    """Check the saved class statistics against the exact packet-count support."""
    packets = sum(size * count for size, count in table.items())
    if (n, packets) != (int(row['flows']), int(row['packets'])):
        raise ValueError(f'{label}: class flow or packet counts differ from saved statistics')
    if any(count > overall.get(size, 0) for size, count in table.items()):
        raise ValueError(f'{label}: Prefix frequency exceeds the Overall class frequency')
    one = table.get(1, 0)
    short = one + table.get(2, 0) + table.get(3, 0)
    shares = {'flow_share': _share(n, total), 'mean': _share(packets, n),
              'single_packet_share': _share(one, n), 'le3_packet_share': _share(short, n)}
    if any(not _number_matches(row[key], value) for key, value in shares.items()) or \
            (int(row['single_packet_flows']), int(row['le3_packet_flows'])) != (one, short) or \
            row['median'] != (median(table, n) if n else ''):
        raise ValueError(f'{label}: class size statistics differ from saved frequencies')
    result = ks_exact(overall, table) if n else None
    if (not _number_matches(row['ks_distance'], result.value if result else None) or
            (int(row['x_star']) if row['x_star'] else None) != (result.x_star if result else None)):
        raise ValueError(f'{label}: class KS distance or x* disagrees with the saved statistics')


def _class_data(bundle, prefix, tables, overall):
    counts = {name: sum(table.values()) for name, table in tables.items()}
    total = sum(counts.values())
    stats = []
    for name in bundle.order:
        row = bundle.classes[prefix, name]
        n = counts[name]
        validate_class_stats(row, tables[name], overall[name], n, total, f'{bundle.method} {prefix} {name}')
        stats.append({'flows': browser_integer(n), 'share': row['flow_share'], 'mean': row['mean'],
                      'median': row['median'], 'single': row['single_packet_share'],
                      'short': row['le3_packet_share'], 'ks': row['ks_distance'],
                      'x': browser_integer(int(row['x_star'])) if row['x_star'] else None})
    return stats, counts


def _frequencies(order, tables):
    return [[[browser_integer(size), browser_integer(count)] for size, count in table.items()]
            for table in (tables[name] for name in order)]


def _cdf_values(table):
    """Round exact integer cumulative masses only when emitting plot ordinates."""
    total = sum(table.values())
    return [count / total for count in accumulate(table[size] for size in sorted(table))]


def _prefix_data(bundle, prefix, tables, overall, original):
    row = bundle.prefixes[prefix]
    network = IPv4Network(prefix)
    if str(network) != prefix or network.prefixlen != int(row['prefix_length']):
        raise ValueError(f'{bundle.method} {prefix}: invalid native Prefix or Prefix length')
    stats, counts = _class_data(bundle, prefix, tables, overall)
    observed = pooled(tables)
    n, packets = sum(counts.values()), sum(size * count for size, count in observed.items())
    label = f'{bundle.method} {prefix}'
    if (n, packets) != (int(row['flows']), int(row['packets'])):
        raise ValueError(f'{label}: Prefix flow or packet counts differ from saved totals')
    one = observed.get(1, 0)
    short = one + observed.get(2, 0) + observed.get(3, 0)
    for key, value in (('mean', _share(packets, n)), ('single_packet_share', _share(one, n)),
                       ('le3_packet_share', _share(short, n))):
        if not _number_matches(row[key], value):
            raise ValueError(f'{label}: {key} disagrees with the saved Prefix statistics')

    adjusted = mixture_frequencies(overall, counts)
    pairs = ((original, observed), (adjusted, observed), (original, adjusted))
    distances = {}
    for name, (left, right) in zip(DISTANCES, pairs):
        result = ks_exact(left, right) if n else None
        exact, value, x = (row[f'{field}_{name}'] for field in ('exact', 'd', 'x'))
        if result:
            try:
                saved_exact = Fraction(exact)
            except (ValueError, ZeroDivisionError) as error:
                raise ValueError(f'{label}: {name} KS has an invalid exact distance') from error
            if (saved_exact != result.distance or not _number_matches(value, result.value)
                    or not x or int(x) != result.x_star):
                raise ValueError(f'{label}: {name} KS distance or x* disagrees with the saved statistics')
            distances[name] = {'value': value, 'exact': str(saved_exact), 'x': browser_integer(int(x))}
        else:
            if exact or value or x:
                raise ValueError(f'{label}: {name} KS is defined for an empty Prefix')
            distances[name] = None
    delta = None
    if n:
        delta = Fraction(distances['original']['exact']) - Fraction(distances['adjusted']['exact'])
    if not _number_matches(row['delta_d'], float(delta) if delta is not None else None):
        raise ValueError(f'{label}: delta_d disagrees with the saved KS distances')

    # Adjusted support is the sorted union of Overall sizes in classes with
    # nonzero Prefix weight. It is derived from the embedded Overall in JS.
    return {'prefix': prefix, 'length': int(row['prefix_length']), 'flows': browser_integer(n),
            'classes': stats, 'frequencies': _frequencies(bundle.order, tables),
            'distances': distances, 'delta': row['delta_d'], 'exactDelta': str(delta) if delta is not None else None,
            'adjusted': _cdf_values(adjusted)}


def prepare_method(bundle, tables, *, include_overall):
    overall = tables[OVERALL]
    original = pooled(overall)
    if not original:
        raise ValueError(f'{bundle.method}: Overall has no flows')
    stats, _ = _class_data(bundle, OVERALL, overall, overall)
    overall_data = {'frequencies': _frequencies(bundle.order, overall), 'classes': stats} if include_overall else None
    return overall_data, [_prefix_data(bundle, prefix, tables[prefix], overall, original) for prefix in bundle.prefixes]


def write_dashboard(work, data, stats_table, changes_table):
    template = Template(Path(__file__).with_name(ASSETS[0]).read_text(encoding='utf-8'))
    script = Path(__file__).with_name(ASSETS[1]).read_text(encoding='utf-8')
    serialized = script_json(data)
    document = template.substitute(dataset=escape(data['dataset']), stats_table=stats_table,
                                   changes_table=changes_table, data=serialized, script=script)
    path = work / 'index.html'
    path.write_text(document, encoding='utf-8')
    return {'html_bytes': path.stat().st_size, 'data_bytes': len(serialized.encode('utf-8')),
            'asset_sha256': {name: sha256_file(Path(__file__).with_name(name)) for name in ASSETS}}
