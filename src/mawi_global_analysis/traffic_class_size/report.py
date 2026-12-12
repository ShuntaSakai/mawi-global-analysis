"""Render method comparisons without re-reading the source runs or Phase 1."""
from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
from html import escape
from itertools import accumulate
import json
from pathlib import Path
from xml.etree import ElementTree

from mawi_global_analysis import service_port
from mawi_global_analysis.flow_size_ks.analysis import OVERALL
from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.port_composition.analysis import _write_csv
from mawi_global_analysis.traffic_class.analysis import _publish, _verified
from mawi_global_analysis.traffic_class.figure import CATEGORICAL, class_colors, plt

from .analysis import CLASS_STATS, FREQUENCIES, PREFIX_STATS, SCHEMA, code_identity, read_rows, saved_class_rule, saved_rule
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
    prefixes: dict
    classes: dict

    @property
    def method(self):
        return self.summary['selection_method']

    @property
    def order(self):
        return self.summary['class_rule']['order']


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
    summary = json.loads((path / 'summary.json').read_text(encoding='utf-8'))
    if summary.get('schema_version') != SCHEMA:
        raise ValueError(f'{path}: expected {SCHEMA}')
    rule = saved_class_rule(summary['class_rule'])
    saved_rule(summary['service_port_rule'], service_port.parse_rule, 'service port')
    prefixes = list(_checked_rows(path, summary, 'composition_adjusted_ks.csv', PREFIX_STATS))
    if [row['prefix'] for row in prefixes] != summary['selected_prefixes'] or \
            len({row['prefix'] for row in prefixes}) != len(prefixes) or OVERALL in summary['selected_prefixes']:
        raise ValueError(f'{path}: inconsistent selected Prefixes')
    classes = list(_checked_rows(path, summary, 'class_size_stats.csv', CLASS_STATS))
    class_index = {(row['prefix'], row['traffic_class']): row for row in classes}
    if len(class_index) != len(classes) or class_index.keys() != {
            (prefix, name) for prefix in (OVERALL, *summary['selected_prefixes']) for name in rule.order}:
        raise ValueError(f'{path}: inconsistent class statistics coverage')
    return Bundle(path, summary, {row['prefix']: row for row in prefixes}, class_index)


def _read_frequencies(bundle, wanted_prefix=None):
    tables = {prefix: {name: {} for name in bundle.order} for prefix in (OVERALL, wanted_prefix) if prefix}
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
        if prefix in tables:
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
    return (s['dataset_id'], s['run_name'], s['provenance']['source_run_manifest_sha256'],
            s['canonical_flows_sha256'], s['class_rule']['sha256'], s['service_port_rule']['sha256'])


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
    points = []
    try:
        ax.plot([0, 1], [0, 1], '--', lw=1, color='#87919b', label='y = x')
        for index, bundle in enumerate(bundles):
            color = CATEGORICAL[index % len(CATEGORICAL)]
            ax.scatter([], [], color=color, label=bundle.method)
            for prefix, row in bundle.prefixes.items():
                points.append((bundle.method, prefix, row['flows'], row['d_original'], row['d_adjusted']))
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
    return points


def _table(headers, rows):
    cols = ''.join(f'<th scope="col">{escape(str(cell))}</th>' for cell in headers)
    body = ''.join('<tr>' + ''.join(f'<td>{escape(str(cell) if cell is not None else "—")}</td>' for cell in row)
                   + '</tr>' for row in rows)
    return f'<div class="table"><table><thead><tr>{cols}</tr></thead><tbody>{body}</tbody></table></div>'


def _write_html(work, title, stats, changes, points):
    document = f'''<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>{escape(title)}</title>
<style>
body {{ margin: 2rem auto; padding: 0 1rem; max-width: 72rem; font: 15px/1.55 system-ui, sans-serif; color: #182535 }}
h1, h2 {{ line-height: 1.2 }}
.figures {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 27rem), 1fr)); gap: 1rem }}
figure {{ margin: 0 }}
figure img, figure object {{ width: 100%; display: block; max-width: 46rem }}
.table {{ overflow-x: auto }}
table {{ border-collapse: collapse; width: 100%; font-variant-numeric: tabular-nums }}
th, td {{ padding: .35rem .6rem; border-bottom: 1px solid #dce2e7; text-align: left }}
th {{ background: #f0f4f7; white-space: nowrap }}
</style>
<h1>{escape(title)}</h1>
<div class="figures">
<figure><h2>Class flow-size CDF</h2><img src="class_cdf.svg" alt="Overall and Prefix class CDFs"></figure>
<figure><h2>Composition-adjusted CDF</h2><img src="adjusted_cdf.svg" alt="Overall, adjusted Overall, and Prefix CDFs"></figure>
</div>
<h2>KS distance by selection method</h2>
<figure><object type="image/svg+xml" data="ks_change.svg" aria-label="Original versus adjusted KS scatter"></object></figure>
{_table(('Selection method', 'Prefix', 'Flows', 'D original', 'D adjusted'), points)}
<h2>Selection method statistics</h2>
<p>Each selected Prefix contributes one observation. Interpret the distances alongside flow counts, especially for small samples.
Prefix lengths and other characteristics can differ by selection method. The distances describe the observed distributions.</p>
{_table(STAT_COLUMNS, stats)}
<h2>Change after composition adjustment</h2>
<p>{COMPARISON} Empty Prefixes contribute to the undefined count.</p>
{_table(CHANGE_COLUMNS, changes)}
<p><a href="selection_method_stats.csv">Download method statistics</a> ·
<a href="selection_method_changes.csv">Download distance change counts</a></p>
</html>
'''
    (work / 'index.html').write_text(document, encoding='utf-8')


def render_report(paths, output, *, method=None, prefix=None, traffic_class=None):
    def build(work):
        bundles = [_load(path) for path in paths]
        if not bundles or len({bundle.method for bundle in bundles}) != len(bundles):
            raise ValueError('supply one or more bundles with distinct selection methods')
        first = _definition_identity(bundles[0])
        if any(_definition_identity(bundle) != first for bundle in bundles[1:]):
            raise ValueError('bundles must share the dataset, source run, canonical flows and both rules')
        chosen, selected_prefix = _choose(bundles, method, prefix)
        tables = _read_frequencies(chosen, selected_prefix)
        for bundle in bundles:
            if bundle is not chosen and _read_frequencies(bundle)[OVERALL] != tables[OVERALL]:
                raise ValueError(f'{bundle.method}: Overall class frequencies differ between selection methods')
        name = traffic_class or max(chosen.order, key=lambda c: int(chosen.classes[selected_prefix, c]['flows']))
        if name not in chosen.order:
            raise ValueError(f'unknown traffic class: {name}')
        stats, changes = [], []
        for bundle in bundles:
            values, counts = _metric_values(bundle)
            stats.extend((bundle.method, metric, len(bundle.prefixes), len(samples), *_quantiles(samples))
                         for metric, samples in values.items())
            changes.append((bundle.method, *counts))
        _draw_cdfs(chosen, selected_prefix, name, tables, work)
        points = _draw_scatter(bundles, work / 'ks_change.svg')
        _write_csv(work / 'selection_method_stats.csv', STAT_COLUMNS, stats)
        _write_csv(work / 'selection_method_changes.csv', CHANGE_COLUMNS, changes)
        _write_html(work, f'Flow-size distributions · {first[0]}', stats, changes, points)
        manifest = {
            'schema_version': 'traffic-class-size-report-v1',
            'dataset_id': first[0], 'run_name': first[1], 'canonical_flows_sha256': first[3],
            'inputs': {b.method: {'path': str(b.path), 'summary_sha256': sha256_file(b.path / 'summary.json')}
                       for b in bundles},
            'validation': {'overall_class_frequencies_match_across_methods': len(bundles) > 1},
            'cdf_selection': {'method': chosen.method, 'prefix': selected_prefix, 'traffic_class': name},
            'quantiles': QUARTILES, 'distance_comparison': COMPARISON, 'code': code_identity(),
            'files': {p.name: {'sha256': sha256_file(p)} for p in sorted(work.iterdir())},
        }
        (work / 'summary.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n',
                                           encoding='utf-8')
    return _publish(output, '.traffic-class-size-report-', build)
