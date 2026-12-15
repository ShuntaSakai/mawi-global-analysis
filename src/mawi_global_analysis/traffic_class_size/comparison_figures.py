"""Static figures for the within-class comparison report."""
from __future__ import annotations

from math import exp, log

import matplotlib
from matplotlib.lines import Line2D
from matplotlib.ticker import PercentFormatter

from mawi_global_analysis.flow_size_ks.analysis import OVERALL
from mawi_global_analysis.traffic_class.figure import plt

from .dashboard import _cdf_values

OVERALL_COLOR = '#30343a'
PREFIX_COLOR = '#266bb5'
GRID_COLOR = '#e1e6eb'
X_MIN = 0.8
PREFIX_LINE = {'color': PREFIX_COLOR, 'alpha': .36, 'linewidth': 1.15, 'zorder': 2}
OVERALL_LINE = {'color': OVERALL_COLOR, 'linewidth': 2.5, 'zorder': 3}


def _save(fig, stem, dpi):
    for suffix in ('.svg', '.png'):
        fig.savefig(stem.with_suffix(suffix), dpi=dpi, facecolor='white')


def _axes(datasets, height, *, sharey=False):
    fig, axes = plt.subplots(1, len(datasets), squeeze=False, sharex=True, sharey=sharey,
                             figsize=(6.2 * len(datasets), height), layout='constrained')
    return fig, axes[0]


def _cdf_figure(datasets, name, bounds, stem, dpi):
    fig, axes = _axes(datasets, 4.5, sharey=True)
    try:
        fig.suptitle(f'{name} · Flow size within class', fontweight='bold')
        for ax, dataset in zip(axes, datasets):
            prefixes = dataset.drawable
            for prefix in [*(row['prefix'] for row in prefixes), OVERALL]:
                table = dataset.frequencies[prefix]
                sizes = sorted(table)
                x = [bounds[0], *sizes]
                y = [0, *_cdf_values(table)]
                if sizes[-1] < bounds[1]:
                    x.append(bounds[1])
                    y.append(1)
                style = OVERALL_LINE if prefix == OVERALL else PREFIX_LINE
                ax.step(x, y, where='post', **style)
            ax.set(xscale='log', xlim=bounds, ylim=(0, 1), xlabel='Flow size [packets/flow]')
            ax.set_title(f'{dataset.label} ({len(prefixes)} prefixes)')
            ax.grid(color=GRID_COLOR)
            ax.set_axisbelow(True)
        axes[0].set_ylabel('CDF')
        fig.legend([Line2D([], [], **OVERALL_LINE), Line2D([], [], **PREFIX_LINE)],
                   ['Overall', 'Individual Prefixes'], loc='outside lower center', ncols=2, frameon=False)
        _save(fig, stem, dpi)
    finally:
        plt.close(fig)


def _bar_figure(datasets, name, metric, title, xlabel, bounds, formatter, stem, dpi, *,
                scale='linear', reference=True, percentage=False):
    row_count = max(len(dataset.drawable) for dataset in datasets)
    fig, axes = _axes(datasets, max(3.4, 2.0 + .24 * row_count))
    lower, upper = bounds
    label_threshold = (exp(log(lower) + .84 * (log(upper) - log(lower)))
                       if scale == 'log' else lower + .84 * (upper - lower))
    try:
        fig.suptitle(f'{name} · {title}', fontweight='bold')
        for ax, dataset in zip(axes, datasets):
            ranked = sorted(dataset.drawable, key=lambda row: (-float(row[metric]), row['prefix']))
            values = [float(row[metric]) for row in ranked]
            positions = list(range(len(ranked)))
            ax.set(xscale=scale, xlim=bounds, xlabel=xlabel, ylim=(max(1, row_count) - .45, -.55))
            if percentage:
                ax.xaxis.set_major_formatter(PercentFormatter(1))
            ax.barh(positions, [value - lower for value in values], left=lower, color=PREFIX_COLOR, height=.72)
            ax.set_yticks(positions, [row['prefix'] for row in ranked])
            subtitle = dataset.label
            if reference:
                value = float(dataset.overall[metric])
                subtitle += f' · Overall {formatter(value)}'
                ax.axvline(value, color=OVERALL_COLOR, linestyle='--', linewidth=1.4, zorder=3, clip_on=False)
            ax.set_title(subtitle)
            for position, value in zip(positions, values):
                inside = value > label_threshold
                ax.annotate(formatter(value), (value, position), xytext=(-4 if inside else 4, 0),
                            textcoords='offset points', ha='right' if inside else 'left', va='center',
                            color='white' if inside else OVERALL_COLOR, fontsize=9, zorder=4,
                            bbox={'facecolor': PREFIX_COLOR if inside else 'white', 'edgecolor': 'none', 'pad': .75})
            if not ranked:
                ax.text(.5, .5, 'No drawable prefixes', ha='center', va='center', transform=ax.transAxes)
            ax.grid(axis='x', color=GRID_COLOR)
            ax.set_axisbelow(True)
        _save(fig, stem, dpi)
    finally:
        plt.close(fig)


def render(output, datasets, name, slug, family, dpi, x_max, mean_log_x):
    plotted = [(dataset, row) for dataset in datasets for row in (dataset.overall, *dataset.drawable)]
    support_max = max(max(dataset.frequencies[row['prefix']]) for dataset, row in plotted)
    cdf_bounds = (X_MIN, x_max if x_max is not None else support_max * 1.05)
    mean_max = max(float(row['mean_flow_size']) for _, row in plotted)
    mean_bounds = (.9 if mean_log_x else 0, mean_max * 1.12)
    stem = output / f'{slug}_class'
    with plt.rc_context({'font.family': family, 'font.size': 10, 'axes.spines.top': False,
                         'axes.spines.right': False, 'axes.facecolor': 'white', 'figure.facecolor': 'white',
                         'path.simplify': False}):
        if len(datasets) > 1:
            _cdf_figure(datasets, name, cdf_bounds, stem.with_name(f'{stem.name}_cdf_comparison'), dpi)
        for dataset in datasets:
            _cdf_figure([dataset], name, cdf_bounds, stem.with_name(f'{stem.name}_cdf_{dataset.slug}'), dpi)
        _bar_figure(datasets, name, 'single_packet_ratio', 'One-packet flows within class', 'One-packet flow rate',
                    (0, 1), '{:.1%}'.format, stem.with_name(f'{stem.name}_single_packet_ratio'), dpi, percentage=True)
        _bar_figure(datasets, name, 'ks_distance', 'KS distance within class', 'Descriptive KS distance vs Overall',
                    (0, 1), '{:.3f}'.format, stem.with_name(f'{stem.name}_ks_distance'), dpi, reference=False)
        _bar_figure(datasets, name, 'mean_flow_size', 'Mean flow size within class', 'Mean flow size [packets/flow]',
                    mean_bounds, '{:.4g}'.format, stem.with_name(f'{stem.name}_mean_flow_size'), dpi,
                    scale='log' if mean_log_x else 'linear')
    return {
        'matplotlib_version': matplotlib.__version__, 'panel_order': [dataset.label for dataset in datasets],
        'cdf': {'x_scale': 'log', 'x_bounds': cdf_bounds, 'y_bounds': [0, 1], 'support_max': support_max,
                'prefix_line': PREFIX_LINE, 'overall_line': OVERALL_LINE},
        'bars': {'single_packet_ratio_bounds': [0, 1], 'ks_distance_bounds': [0, 1],
                 'mean_flow_size_bounds': mean_bounds, 'mean_x_scale': 'log' if mean_log_x else 'linear',
                 'prefix_color': PREFIX_COLOR, 'overall_reference_color': OVERALL_COLOR},
        'facecolor': 'white', 'grid_color': GRID_COLOR,
    }
