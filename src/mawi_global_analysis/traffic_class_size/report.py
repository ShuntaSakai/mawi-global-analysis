"""Render method comparisons without re-reading the source runs or Phase 1."""
from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
from hashlib import sha256
from html import escape
from itertools import accumulate
import json
from pathlib import Path
import re
from xml.etree import ElementTree

from mawi_global_analysis import service_port
from mawi_global_analysis.flow_size_ks.analysis import OVERALL
from mawi_global_analysis.flow_size_ks.figure import resolve_font
from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.port_composition.analysis import SCHEMA as COMPOSITION_V2_SCHEMA, V3_SCHEMA, _write_csv
from mawi_global_analysis.traffic_class.analysis import _publish, _verified
from mawi_global_analysis.traffic_class.figure import CATEGORICAL, class_colors, plt

from .analysis import CLASS_STATS, FREQUENCIES, PREFIX_STATS, SCHEMA, code_identity, read_rows, saved_class_rule, saved_rule
from .dashboard import prepare_method, write_dashboard
from .metrics import DISTANCES, mixture_frequencies, pooled

METRICS = ('prefix_length', 'flows', 'mean', 'single_packet_share', 'le3_packet_share',
           *(f'd_{metric}' for metric in DISTANCES), 'delta_d')
STAT_COLUMNS = ('selection_method', 'metric', 'prefix_count', 'valid_count', 'minimum', 'q1', 'median',
                'q3', 'maximum')
CHANGE_COLUMNS = ('selection_method', 'smaller', 'equal', 'larger', 'undefined')
COMPARISON = 'Exact rational comparison of D_adjusted and D_original; no floating-point tolerance.'
QUARTILES = 'Linear interpolation at zero-based ranks (n - 1) × p for p = 0, 0.25, 0.5, 0.75, 1.'


@dataclass
class Bundle:
    path: Path
    summary: dict
    summary_sha256: str
    prefixes: dict
    classes: dict

    @property
    def method(self):
        return self.summary['selection_method']

    @property
    def order(self):
        return self.summary['class_rule']['order']

    @property
    def port_composition_schema(self):
        # Early traffic-class-size-v1 summaries were produced with v2 only.
        return self.summary.get('port_composition_schema', COMPOSITION_V2_SCHEMA)


def _checked_rows(path, summary, name, columns):
    count = 0
    for row in read_rows(_verified(path, summary, name), columns):
        expected = (summary['dataset_id'], summary['run_name'], summary['selection_run'] or '',
                    summary['selection_method'])
        if tuple(row[key] for key in columns[:4]) != expected:
            raise ValueError(f'{path / name}: row identity differs from summary')
        count += 1
        yield row
    if count != summary['files'][name]['row_count']:
        raise ValueError(f'{path / name}: row count differs from summary')


def _load(path):
    path = Path(path).expanduser().resolve()
    content = (path / 'summary.json').read_bytes()
    summary = json.loads(content.decode('utf-8'))
    if summary.get('schema_version') != SCHEMA:
        raise ValueError(f'{path}: expected {SCHEMA}')
    rule = saved_class_rule(summary['class_rule'])
    improved = summary.get('port_composition_schema') == V3_SCHEMA
    parse = service_port.parse_v3_rule if improved else service_port.parse_rule
    saved_rule(summary['service_port_rule'], parse, 'service port')
    prefixes = list(_checked_rows(path, summary, 'composition_adjusted_ks.csv', PREFIX_STATS))
    if not prefixes or [row['prefix'] for row in prefixes] != summary['selected_prefixes'] or \
            len({row['prefix'] for row in prefixes}) != len(prefixes) or OVERALL in summary['selected_prefixes']:
        raise ValueError(f'{path}: inconsistent selected Prefixes')
    classes = list(_checked_rows(path, summary, 'class_size_stats.csv', CLASS_STATS))
    class_index = {(row['prefix'], row['traffic_class']): row for row in classes}
    if len(class_index) != len(classes) or class_index.keys() != {
            (prefix, name) for prefix in (OVERALL, *summary['selected_prefixes']) for name in rule.order}:
        raise ValueError(f'{path}: inconsistent class statistics coverage')
    return Bundle(path, summary, sha256(content).hexdigest(), {row['prefix']: row for row in prefixes}, class_index)


def _read_frequencies(bundle, *, traffic_class=None):
    """Validate every frequency row and retain the requested class tables."""
    names = bundle.order if traffic_class is None else (traffic_class,)
    tables = {prefix: {name: {} for name in names} for prefix in (OVERALL, *bundle.prefixes)}
    last_key = None
    prefix_rank = {prefix: rank for rank, prefix in enumerate((OVERALL, *bundle.prefixes))}
    class_rank = {name: rank for rank, name in enumerate(bundle.order)}
    for row in _checked_rows(bundle.path, bundle.summary, 'class_frequencies.csv', FREQUENCIES):
        prefix, name = row['prefix'], row['traffic_class']
        size, count = int(row['packet_count']), int(row['frequency'])
        if prefix not in prefix_rank or name not in class_rank or min(size, count) <= 0:
            raise ValueError(f'{bundle.path}: invalid class frequency {row}')
        key = prefix_rank[prefix], class_rank[name], size
        if last_key is not None and key <= last_key:
            raise ValueError(f'{bundle.path}: duplicate or unordered class frequency {row}')
        last_key = key
        if traffic_class is None or name == traffic_class:
            tables[prefix][name][size] = count
    return tables


def _choose(bundles, method, prefix):
    for bundle in bundles:
        if method is not None and bundle.method != method:
            continue
        if prefix is None:
            return bundle, next((p for p, row in bundle.prefixes.items() if int(row['flows'])),
                                next(iter(bundle.prefixes)))
        if prefix in bundle.prefixes:
            return bundle, prefix
    raise ValueError('requested selection method and Prefix do not appear together in the inputs')


def _definition_identity(bundle):
    s = bundle.summary
    provenance = s['provenance']
    ids = s['dataset_id'], s['run_name']
    digests = (provenance['source_run_manifest_sha256'], s['canonical_flows_sha256'],
               s['class_rule']['sha256'], s['service_port_rule']['sha256'])
    if any(not isinstance(value, str) or not value for value in ids) or any(
            not isinstance(value, str) or not re.fullmatch(r'[0-9a-f]{64}', value) for value in digests):
        raise ValueError(f'{bundle.path}: invalid canonical run or rule identity')
    recorded = provenance['source_artifacts']['flows']['recorded_sha256']
    history = provenance.get('selection_run') or {}
    if (recorded is not None and recorded != s['canonical_flows_sha256']) or \
            history.get('run_name') != s['selection_run']:
        raise ValueError(f'{bundle.path}: inconsistent saved canonical or selection provenance')
    return (*ids, *digests)


def _metric_values(bundle):
    values = {name: [] for name in (*METRICS, *(f'{name}_flow_share' for name in bundle.order))}
    outcomes = dict.fromkeys(CHANGE_COLUMNS[1:], 0)
    for prefix, row in bundle.prefixes.items():
        pos = {metric: Fraction(row[f'exact_{metric}']) if row[f'exact_{metric}'] else None
               for metric in DISTANCES}
        original, adjusted = pos['original'], pos['adjusted']
        if original is None:
            outcomes['undefined'] += 1
            delta = None
        else:
            delta = original - adjusted
            key = 'smaller' if delta > 0 else ('larger' if delta < 0 else 'equal')
            outcomes[key] += 1
        for metric, value in pos.items():
            if value is not None:
                values[f'd_{metric}'].append(value)
        if delta is not None:
            values['delta_d'].append(delta)
        values['prefix_length'].append(Fraction(row['prefix_length']))
        n = int(row['flows'])
        values['flows'].append(Fraction(n))
        if n:
            classes = [bundle.classes[prefix, name] for name in bundle.order]
            values['mean'].append(Fraction(int(row['packets']), n))
            for metric in ('single_packet', 'le3_packet'):
                values[f'{metric}_share'].append(Fraction(sum(int(c[f'{metric}_flows']) for c in classes), n))
            for name, stats in zip(bundle.order, classes):
                values[f'{name}_flow_share'].append(Fraction(int(stats['flows']), n))
    return values, tuple(outcomes.values())


def _quantiles(values):
    if not values:
        return (None,) * 5
    values.sort()
    result = []
    for i in range(5):
        lower, remainder = divmod((len(values) - 1) * i, 4)
        value = values[lower]
        if remainder:
            value += (values[lower + 1] - value) * Fraction(remainder, 4)
        result.append(value.numerator if value.denominator == 1 else float(value))
    return tuple(result)


def _cdf_figure(series, title, annotation, path):
    fig, ax = plt.subplots(figsize=(7.4, 4.5), layout='constrained')
    try:
        maximum = max((max(table, default=1) for _, table, _, _ in series), default=1) * 1.12
        for label, table, color, line in series:
            if not table:
                continue
            sizes = sorted(table)
            count = sum(table.values())
            y = [n / count for n in accumulate(table[size] for size in sizes)]
            ax.step([0.8, *sizes, maximum], [0, *y, 1], where='post', color=color, lw=2,
                    linestyle=line, label=label)
        ax.set(xscale='log', xlim=(0.8, maximum), ylim=(0, 1), xlabel='Flow size (packets)', ylabel='CDF')
        ax.set_title(title, loc='left', pad=12)
        if ax.lines:
            ax.legend(loc='lower right')
        else:
            ax.text(0.5, 0.5, 'No observed flows', ha='center', transform=ax.transAxes)
        ax.grid(alpha=0.2)
        fig.supxlabel(annotation, fontsize=9)
        fig.savefig(path)
    finally:
        plt.close(fig)


def _display_number(value):
    return format(float(value), '.6g') if value not in ('', None) else '—'


def _class_annotation(label, row):
    return (f"{label}: n={int(row['flows']):,}   1-packet={_display_number(row['single_packet_share'])}"
            f"   median={_display_number(row['median'])}")


def _draw_cdfs(bundle, prefix, name, tables, work):
    overall, observed = tables[OVERALL], tables[prefix]
    row, overall_row = (bundle.classes[p, name] for p in (prefix, OVERALL))
    title = f'{prefix} · {bundle.method}'
    color = class_colors(bundle.order)[name]
    prefix_color = '#535c67' if name == 'undetermined' else color
    one = (_class_annotation('Overall', overall_row) + '\n' + _class_annotation('Prefix', row)
           + f"   KS={_display_number(row['ks_distance'])}")
    _cdf_figure((('Overall', overall[name], '#687381', ':'), ('Prefix', observed[name], prefix_color, '-')),
                f'{title}\n{name}', one, work / 'class_cdf.svg')
    row = bundle.prefixes[prefix]
    two = '   '.join(f"{name}={_display_number(row[column])}" for name, column in (
        ('D original', 'd_original'), ('D adjusted', 'd_adjusted'),
        ('D composition', 'd_composition'), ('Delta D', 'delta_d')))
    adjusted = mixture_frequencies(overall, {name: sum(table.values()) for name, table in observed.items()})
    _cdf_figure((('Overall', pooled(overall), '#626b75', ':'),
                 ('Adjusted Overall', adjusted, '#bb4d25', '--'),
                 ('Prefix', pooled(observed), '#2473bd', '-')), title, two, work / 'adjusted_cdf.svg')


def _draw_scatter(bundles, path):
    fig, ax = plt.subplots(figsize=(6.2, 5.5), layout='constrained')
    coordinates = {}
    tooltips = {}
    try:
        ax.plot([0, 1], [0, 1], '--', lw=1, color='#87919b', label='y = x')
        for index, bundle in enumerate(bundles):
            color = CATEGORICAL[index % len(CATEGORICAL)]
            ax.scatter([], [], color=color, label=bundle.method)
            for prefix, row in bundle.prefixes.items():
                if not row['d_original']:
                    continue
                xy = float(row['d_original']), float(row['d_adjusted'])
                label = f"{bundle.method} / {prefix} / n={int(row['flows']):,}"
                coordinates.setdefault(xy, {}).setdefault(color, []).append(label)
        for xy, by_color in coordinates.items():
            labels = [label for method_labels in by_color.values() for label in method_labels]
            # Concentric markers keep every selection method visible where
            # multiple Prefixes have the same coordinates.
            for rank, color in enumerate(by_color):
                gid = f'prefix-point-{len(tooltips) + 1}'
                diameter = 5 + 4 * (len(by_color) - rank - 1)
                artist = ax.scatter(*xy, color=color, s=diameter ** 2, linewidths=0, clip_on=False)
                artist.set_gid(gid)
                tooltips[gid] = labels
        ax.set(xlim=(0, 1), ylim=(0, 1), xlabel='D original', ylabel='D adjusted', aspect='equal')
        if len(bundles) >= 5:
            fig.legend(loc='outside lower center', ncols=3)
        else:
            ax.legend(loc='upper left')
        ax.grid(alpha=0.2)
        fig.savefig(path)
    finally:
        plt.close(fig)
    # SVG titles identify each point, including Prefixes with coincident plotted values.
    svg_ns = 'http://www.w3.org/2000/svg'
    ElementTree.register_namespace('', svg_ns)
    svg = ElementTree.parse(path)
    groups = {g.get('id'): g for g in svg.iter(f'{{{svg_ns}}}g')}
    for gid, labels in tooltips.items():
        title = ElementTree.Element(f'{{{svg_ns}}}title')
        title.text = '\n'.join(labels)
        groups[gid].insert(0, title)
    svg.write(path, encoding='utf-8', xml_declaration=True)


def _method_label(method):
    return 'バイト数上位 /24' if method == 'top24_byte' else method


def _table(headers, rows):
    rows = [(_method_label(method), *values) for method, *values in rows]
    cols = ''.join(f'<th scope="col">{escape(str(cell))}</th>' for cell in headers)
    body = ''.join('<tr>' + ''.join(f'<td>{escape(str(cell) if cell is not None else "—")}</td>' for cell in row)
                   + '</tr>' for row in rows)
    return f'<div class="table"><table><thead><tr>{cols}</tr></thead><tbody>{body}</tbody></table></div>'


def render_report(paths, output, *, method=None, prefix=None, traffic_class=None, font=None, font_file=None):
    family = resolve_font(font, font_file) if font is not None or font_file is not None else None

    def build(work):
        bundles = [_load(path) for path in paths]
        if not bundles or len({bundle.method for bundle in bundles}) != len(bundles):
            raise ValueError('supply one or more bundles with distinct selection methods')
        first = _definition_identity(bundles[0])
        if any(_definition_identity(bundle) != first for bundle in bundles[1:]):
            raise ValueError('bundles must share the dataset, source run, canonical flows and both rules')
        chosen, selected_prefix = _choose(bundles, method, prefix)
        name = traffic_class or max(chosen.order, key=lambda c: int(chosen.classes[selected_prefix, c]['flows']))
        if name not in chosen.order:
            raise ValueError(f'unknown traffic class: {name}')
        stats, changes, methods = [], [], []
        overall, overall_data = None, None
        for index, bundle in enumerate(bundles):
            tables = _read_frequencies(bundle)
            if overall is not None and tables[OVERALL] != overall:
                raise ValueError(f'{bundle.method}: Overall class frequencies differ between selection methods')
            method_overall, prefixes = prepare_method(bundle, tables, include_overall=overall is None)
            if overall is None:
                overall, overall_data = tables[OVERALL], method_overall
            if bundle is chosen:
                chosen_tables = {OVERALL: overall, selected_prefix: tables[selected_prefix]}
            provenance = bundle.summary['provenance']
            methods.append({'name': bundle.method,
                            'label': _method_label(bundle.method),
                            'color': CATEGORICAL[index % len(CATEGORICAL)],
                            'prefixes': prefixes, 'selectionRun': bundle.summary['selection_run'],
                            'selectionHistory': provenance.get('selection_run'),
                            'selectionReuse': provenance.get('selection_reuse')})
            values, counts = _metric_values(bundle)
            stats.extend((bundle.method, metric, len(bundle.prefixes), len(samples), *_quantiles(samples))
                         for metric, samples in values.items())
            changes.append((bundle.method, *counts))
        with plt.rc_context({'font.family': family} if family is not None else {}):
            _draw_cdfs(chosen, selected_prefix, name, chosen_tables, work)
            _draw_scatter(bundles, work / 'ks_change.svg')
        _write_csv(work / 'selection_method_stats.csv', STAT_COLUMNS, stats)
        _write_csv(work / 'selection_method_changes.csv', CHANGE_COLUMNS, changes)
        colors = class_colors(chosen.order)
        selection = {'method': chosen.method, 'prefix': selected_prefix, 'traffic_class': name}
        dashboard = write_dashboard(work, {
            'dataset': first[0], 'run': first[1], 'canonicalFlowsSha256': first[3],
            'sourceManifestSha256': first[2], 'classRuleSha256': first[4], 'serviceRuleSha256': first[5],
            'classes': [{'name': c, 'color': colors[c]} for c in chosen.order],
            'overall': overall_data, 'methods': methods,
            'initial': {'method': chosen.method, 'prefix': selected_prefix, 'trafficClass': name},
            'downloads': {file: (work / file).read_text(encoding='utf-8')
                          for file in ('selection_method_stats.csv', 'selection_method_changes.csv')},
        }, _table(STAT_COLUMNS, stats), _table(CHANGE_COLUMNS, changes))
        manifest = {
            'schema_version': 'traffic-class-size-report-v1',
            'dataset_id': first[0], 'run_name': first[1], 'canonical_flows_sha256': first[3],
            'inputs': {b.method: {'path': str(b.path), 'summary_sha256': b.summary_sha256,
                                  'selection_run': b.summary['provenance'].get('selection_run'),
                                  'selection_reuse': b.summary['provenance'].get('selection_reuse')}
                       for b in bundles},
            'validation': {'overall_class_frequencies_match_across_methods': len(bundles) > 1,
                           'saved_bundle_schemas_file_hashes_and_source_identities': True,
                           'saved_rule_hashes_and_class_order': True,
                           'all_prefix_and_class_counts_and_packet_totals': True,
                           'all_cdf_support_and_normalization': True,
                           'all_saved_ks_distances_and_maximum_positions': True},
            'cdf_selection': selection,
            'font': family,
            'dashboard': {'format': 'offline-interactive-html-v1', 'prefix_count': sum(len(b.prefixes) for b in bundles),
                          'class_count': len(chosen.order), 'cdf_values': 'normalized display values on exact support',
                          **dashboard},
            'quantiles': QUARTILES, 'distance_comparison': COMPARISON, 'code': code_identity(),
            'files': {p.name: {'sha256': sha256_file(p)} for p in sorted(work.iterdir())},
        }
        (work / 'summary.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n',
                                           encoding='utf-8')
    return _publish(output, '.traffic-class-size-report-', build)
