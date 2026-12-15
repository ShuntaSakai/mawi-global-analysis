"""Compare one traffic class across saved Phase 2 bundles."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from fractions import Fraction
from ipaddress import IPv4Network
import json
from math import isfinite
from pathlib import Path
import re

from mawi_global_analysis.flow_size_ks.analysis import OVERALL
from mawi_global_analysis.flow_size_ks.figure import resolve_font
from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.port_composition.analysis import COMPOSITION_SCHEMAS, _write_csv
from mawi_global_analysis.traffic_class.analysis import _publish

from . import comparison_figures
from .analysis import code_identity
from .dashboard import validate_class_stats
from .report import Bundle, QUARTILES, _definition_identity, _load, _quantiles, _read_frequencies

IDENTIFIERS = ('dataset', 'selection_method', 'traffic_class')
SAVED_COLUMNS = {
    'class_flow_count': 'flows', 'class_flow_share': 'flow_share',
    'single_packet_count': 'single_packet_flows', 'single_packet_ratio': 'single_packet_share',
    'small_flow_ratio': 'le3_packet_share', 'mean_flow_size': 'mean', 'median_flow_size': 'median',
    'ks_distance': 'ks_distance', 'ks_argmax_packet_count': 'x_star',
}
COLUMNS = (*IDENTIFIERS, 'prefix', 'total_flow_count', *SAVED_COLUMNS, 'drawable', 'exclusion_reason')
METRICS = ('single_packet_ratio', 'mean_flow_size', 'ks_distance')
INPUT_CSVS = ('class_frequencies.csv', 'class_size_stats.csv', 'composition_adjusted_ks.csv')
ANALYSIS_DEFINITIONS = ('flows', 'membership', 'flow_size')
EMPTY_CLASS = 'empty_class'
BELOW_MINIMUM = 'below_min_class_flows'


@dataclass
class DatasetComparison:
    bundle: Bundle
    label: str
    slug: str
    rows: dict[str, dict]
    frequencies: dict[str, dict[int, int]]

    @property
    def overall(self):
        return self.rows[OVERALL]

    @property
    def drawable(self):
        return [row for prefix, row in self.rows.items() if prefix != OVERALL and row['drawable']]


def _compatible(bundles):
    identities = [_definition_identity(bundle) for bundle in bundles]
    if len({identity[0] for identity in identities}) != len(bundles):
        raise ValueError('supply one input bundle per distinct dataset')
    if any(not isinstance(bundle.method, str) or not bundle.method.strip() for bundle in bundles) or \
            len({bundle.method for bundle in bundles}) != 1:
        raise ValueError('input bundles must use the same selection method')
    schemas = {bundle.port_composition_schema for bundle in bundles}
    if len(schemas) != 1 or not schemas.issubset(COMPOSITION_SCHEMAS) or \
            len({identity[4:] for identity in identities}) != 1:
        raise ValueError('input bundles must use the same traffic class and service port classification rules')
    definitions = [tuple(bundle.summary['definitions'][key] for key in ANALYSIS_DEFINITIONS)
                   for bundle in bundles]
    if (any(not isinstance(value, str) or not value.strip() for definition in definitions for value in definition)
            or definitions[0][-1] != 'packet_count'
            or any(definition != definitions[0] for definition in definitions[1:])):
        raise ValueError('input bundles must use matching analysis definitions with packet_count flow sizes')


def _slug(value):
    return re.sub(r'[^a-z0-9_-]+', '-', value.lower()).strip('-_')


def _panel_slugs(labels, dataset_ids):
    used = {'comparison'}
    for label, dataset_id in zip(labels, dataset_ids):
        base = _slug(label) or _slug(dataset_id) or 'dataset'
        slug = base
        suffix = 2
        while slug in used:
            slug = f'{base}-{suffix}'
            suffix += 1
        used.add(slug)
        yield slug


def _dataset(bundle, label, slug, traffic_class, minimum):
    if traffic_class not in bundle.order:
        raise ValueError(f'{bundle.path}: unknown traffic class: {traffic_class}')
    tables = _read_frequencies(bundle, traffic_class=traffic_class)
    frequencies = {prefix: table[traffic_class] for prefix, table in tables.items()}
    overall = frequencies[OVERALL]
    if not overall:
        raise ValueError(f'{bundle.path}: Overall has no flows for traffic class {traffic_class}')

    rows = {}
    for prefix, table in frequencies.items():
        counts = [int(bundle.classes[prefix, name]['flows']) for name in bundle.order]
        total = sum(counts)
        if min(counts) < 0:
            raise ValueError(f'{bundle.path}: negative class flow count for {prefix}')
        if prefix != OVERALL:
            saved = bundle.prefixes[prefix]
            network = IPv4Network(prefix)
            if str(network) != prefix or network.prefixlen != int(saved['prefix_length']):
                raise ValueError(f'{bundle.path}: invalid native Prefix or Prefix length: {prefix}')
            if total != int(saved['flows']):
                raise ValueError(f'{bundle.path}: class flow counts do not sum to saved total for {prefix}')
        row = bundle.classes[prefix, traffic_class]
        n = sum(table.values())
        validate_class_stats(row, table, overall, n, total, f'{bundle.path} {prefix} {traffic_class}')
        reason = ''
        if prefix != OVERALL:
            if n == 0:
                reason = EMPTY_CLASS
            elif n < minimum:
                reason = BELOW_MINIMUM
        rows[prefix] = {
            'dataset': bundle.summary['dataset_id'], 'selection_method': bundle.method, 'traffic_class': traffic_class,
            'prefix': prefix, 'total_flow_count': total,
            **{key: row[column] for key, column in SAVED_COLUMNS.items()},
            'drawable': not reason, 'exclusion_reason': reason,
        }
    return DatasetComparison(bundle, label, slug, rows, frequencies)


def _single_packet_ratio(row):
    return Fraction(int(row['single_packet_count']), int(row['class_flow_count']))


def _summary(dataset):
    overall, drawable = dataset.overall, dataset.drawable
    excluded = [{'prefix': row['prefix'], 'reason': row['exclusion_reason']} for row in dataset.rows.values()
                if not row['drawable']]
    counts = {
        'selected_prefix_count': len(dataset.rows) - 1, 'drawable_prefix_count': len(drawable),
        'excluded_prefix_count': len(excluded),
        'empty_class_prefix_count': sum(row['reason'] == EMPTY_CLASS for row in excluded),
        'below_min_class_flows_prefix_count': sum(row['reason'] == BELOW_MINIMUM for row in excluded),
    }
    data = {
        **{key: overall[key] for key in IDENTIFIERS}, **counts,
        **{f'overall_{key}': overall[key] for key in ('class_flow_count', 'single_packet_ratio', 'mean_flow_size')},
    }
    for metric in METRICS:
        samples = [Fraction(row[metric]) for row in drawable if row[metric]]
        data.update(zip((f'{metric}_{stat}' for stat in ('q1', 'median', 'q3')), _quantiles(samples)[1:4]))
    rates = [_single_packet_ratio(row) for row in drawable if row['single_packet_ratio']]
    overall_rate = _single_packet_ratio(overall)
    argmaxes = [int(row['ks_argmax_packet_count']) for row in drawable if row['ks_argmax_packet_count']]
    for key, numerator, denominator in (
        ('below_overall_single_packet', sum(rate < overall_rate for rate in rates), len(rates)),
        ('ks_argmax_one_packet', argmaxes.count(1), len(argmaxes)),
    ):
        data.update({f'{key}_count': numerator, f'{key}_denominator': denominator,
                     f'{key}_ratio': numerator / denominator if denominator else None})
    return data, counts, excluded


def _input_record(dataset, counts, excluded):
    bundle = dataset.bundle
    summary = bundle.summary
    return {
        'path': str(bundle.path), 'label': dataset.label, 'figure_slug': dataset.slug,
        'summary_sha256': bundle.summary_sha256, 'phase2_schema_version': summary['schema_version'],
        'port_composition_schema': bundle.port_composition_schema,
        'port_composition_schema_recorded': 'port_composition_schema' in summary,
        **{key: summary[key] for key in ('dataset_id', 'run_name', 'selection_run', 'selection_method',
                                        'canonical_flows_sha256', 'provenance')},
        'input_files': {name: summary['files'][name] for name in INPUT_CSVS},
        'phase2_inputs': summary['inputs'], 'phase2_code': summary['code'],
        'phase2_validation': summary['validation'], **counts, 'excluded_prefixes': excluded,
    }


def compare_class(paths, output, *, traffic_class, labels=None, x_max=None,
                  min_class_flows=1, mean_log_x=False, dpi=300, font=None, font_file=None):
    if not paths:
        raise ValueError('supply at least one Phase 2 bundle')
    if labels is not None and (len(labels) != len(paths) or any(not label.strip() for label in labels)):
        raise ValueError('provide one nonempty --label per --input, or omit all labels')
    if x_max is not None and (not isfinite(x_max) or x_max < 1):
        raise ValueError('--x-max must be finite and at least 1 packet')
    if min_class_flows < 1:
        raise ValueError('--min-class-flows must be at least 1')
    if dpi < 300:
        raise ValueError('--dpi must be at least 300')
    family = resolve_font(font or ('DejaVu Sans' if font_file is None else None), font_file)

    def build(work):
        bundles = [_load(path) for path in paths]
        _compatible(bundles)
        dataset_ids = [bundle.summary['dataset_id'] for bundle in bundles]
        panel_labels = [label.strip() for label in labels] if labels is not None else dataset_ids
        datasets = [_dataset(bundle, label, slug, traffic_class, min_class_flows)
                    for bundle, label, slug in zip(bundles, panel_labels, _panel_slugs(panel_labels, dataset_ids))]
        figures = work / 'figures'
        figures.mkdir()
        plot_settings = comparison_figures.render(
            figures, datasets, traffic_class, _slug(traffic_class), family, dpi, x_max, mean_log_x)
        csv = 'class_comparison.csv'
        row_count = _write_csv(work / csv, COLUMNS, (
            (('true' if row[key] else 'false') if key == 'drawable' else row[key] for key in COLUMNS)
            for dataset in datasets for row in dataset.rows.values()))
        summaries = []
        inputs = []
        for dataset in datasets:
            summary, counts, excluded = _summary(dataset)
            summaries.append(summary)
            inputs.append(_input_record(dataset, counts, excluded))
        summary_csv = 'class_comparison_summary.csv'
        summary_count = _write_csv(work / summary_csv, tuple(summaries[0]), (row.values() for row in summaries))
        artifacts = {p.relative_to(work).as_posix(): {'sha256': sha256_file(p)}
                     for p in sorted(work.rglob('*')) if p.is_file()}
        artifacts[csv]['row_count'] = row_count
        artifacts[summary_csv]['row_count'] = summary_count
        rules = bundles[0].summary
        manifest = {
            'schema_version': 'traffic-class-size-comparison-v1',
            'created_at': datetime.now(timezone.utc).isoformat(timespec='seconds'),
            'traffic_class': traffic_class, 'selection_method': bundles[0].method, 'inputs': inputs,
            'port_composition_schema': bundles[0].port_composition_schema,
            'class_rule': rules['class_rule'], 'service_port_rule': rules['service_port_rule'],
            'definitions': {
                'phase2': rules['definitions'], 'flow_size_unit': 'packets/flow',
                'cdf': 'Right-continuous cumulative integer frequency divided by the total flows in the '
                       'selected class of each population, on the full observed support.',
                'ks': 'Descriptive distance against the same class of the input dataset Overall. '
                      'Phase 2 values are checked on the full support, with the smallest maximizing packet count.',
                'scan_like_exclusion': 'None applied by compare-class.',
                'prefix_summary': 'Each drawable Prefix has equal weight. Each proportion uses drawable '
                                  'Prefixes for which its corresponding statistic is defined.',
                'quartiles': QUARTILES,
            },
            'filtering': {'min_class_flows': min_class_flows, 'applies_to': 'prefixes'},
            'plot_settings': {**plot_settings, 'cdf_requested_x_max': x_max,
                              'font': family, 'font_file': str(Path(font_file).resolve()) if font_file else None,
                              'font_file_sha256': sha256_file(Path(font_file)) if font_file else None, 'png_dpi': dpi},
            'code': code_identity(), 'files': artifacts,
        }
        (work / 'run_manifest.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n',
                                               encoding='utf-8')
    return _publish(output, '.traffic-class-comparison-', build)
