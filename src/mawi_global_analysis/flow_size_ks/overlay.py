"""Staged overlay: KS value ``D`` versus prefix flow count ``n`` for several selections.

Each input is a bundle written by :func:`.analysis.export_results` for one way of
selecting prefixes (e.g. by traffic volume, by flow count, Random /24). The
bundles must describe the same Overall (same dataset, same flow run and identical
Overall frequencies); otherwise their ``D`` values are not comparable and
rendering stops.

Stage ``k`` draws the first ``k`` selections on identical axes, so the figures can
be shown one after another (slides) with nothing moving between them:

* the x range is computed once from every selection;
* the legend always reserves a row for every selection; rows of selections not
  drawn yet are fully transparent.

Every bundle is loaded with :func:`.figure.load_bundle`, i.e. hashes are checked
and every ``D`` is recomputed exactly before drawing. Each selection's Spearman
rank correlation is reported in its legend row (descriptive only, no p-value).
Points of one selection that coincide exactly (same ``n`` and ``D``) overlap in
the figure; their multiplicity is recorded in ``overlay.json`` only.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from fractions import Fraction
import json
import os
from pathlib import Path
import tempfile

import matplotlib

matplotlib.use('Agg')
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.ticker import FixedLocator  # noqa: E402

from mawi_global_analysis.hashing import sha256_file  # noqa: E402

from .figure import (MM, PrefixRecord, Bundle, _save, _style, apply_log_ticks, load_bundle,  # noqa: E402
                     resolve_font, sort_records, spearman)

OVERLAY_SCHEMA = 'flow-size-ks-overlay-v1'
OVERLAY_NAME = 'ks_vs_flow_count_overlay'
OVERLAY_WIDTH_MM = 105
AXES_HEIGHT_MM = 62
LEGEND_ROW_MM = 3.6
Y_LIMITS = (-0.04, 1.06)
X_MARGIN = 1.6
# Fixed order, never cycled. Validated as a categorical palette (light surface):
# lightness band, chroma floor, CVD separation >= 11 (deutan), contrast >= 3:1.
# Hollow markers of different shapes keep overlapping points of different
# selections visible and identity independent of colour.
SERIES_STYLES = (('#1f5fa8', 'o'), ('#d55e00', '^'), ('#009e73', 's'), ('#cc79a7', 'D'))
REFERENCE_COLOR = '0.45'


@dataclass
class Series:
    label: str
    bundle: Bundle
    plotted: list[PrefixRecord]

    @property
    def points(self) -> list[tuple[int, float]]:
        return [(r.flow_count, float(r.ks_distance)) for r in self.plotted]

    @property
    def rho(self) -> float | None:
        return spearman([x for x, _ in self.points], [y for _, y in self.points])


def parse_series(text: str) -> tuple[str, Path]:
    """``'LABEL=DIR'`` -> ``(label, Path(DIR))``; the label may not be empty or contain ``=``."""
    label, separator, directory = text.partition('=')
    if not separator or not label.strip() or not directory.strip():
        raise ValueError(f'--series は「ラベル=集計結果ディレクトリ」の形で指定してください: {text!r}')
    return label.strip(), Path(directory.strip())


def load_series(specs: list[tuple[str, Path]]) -> list[Series]:
    """Load and cross-check every bundle; the order of ``specs`` is the stage order."""
    if not specs:
        raise ValueError('at least one --series is required')
    if len(specs) > len(SERIES_STYLES):
        raise ValueError(f'at most {len(SERIES_STYLES)} selections can be overlaid (got {len(specs)})')
    labels = [label for label, _ in specs]
    if len(set(labels)) != len(labels):
        raise ValueError(f'series labels must be unique: {labels}')
    series = []
    for label, directory in specs:
        path = Path(directory).expanduser().resolve()
        if not (path / 'summary.json').is_file():
            raise FileNotFoundError(
                f'集計結果（summary.json）が見つかりません: {path}。'
                f'相対パスは現在のディレクトリ {Path.cwd()} から解釈されます')
        bundle = load_bundle(path)
        plotted = [r for r in sort_records(bundle.prefixes, 'flows') if r.ks_distance is not None]
        if not plotted:
            raise ValueError(f'{label}: no prefix has flows; nothing to plot')
        series.append(Series(label, bundle, plotted))
    paths = [s.bundle.path for s in series]
    if len(set(paths)) != len(paths):
        raise ValueError('the same bundle is given more than once')
    first = series[0].bundle
    for other in series[1:]:
        bundle = other.bundle
        for key in ('dataset_id', 'run_name', 'overall'):
            if bundle.summary.get(key) != first.summary.get(key):
                raise ValueError(f'{other.label}: {key} differs from {series[0].label}; '
                                 'D values of different Overall populations are not comparable')
        if bundle.overall != first.overall:
            raise ValueError(f'{other.label}: Overall frequencies differ from {series[0].label}')
    return series


def single_packet_distance(overall: dict[int, int]) -> Fraction:
    """``D`` of a prefix whose flows all have one packet: ``1 - F_Overall(1)``."""
    return 1 - Fraction(overall.get(1, 0), sum(overall.values()))


def common_xlim(series: list[Series]) -> tuple[float, float]:
    xs = [x for s in series for x, _ in s.points]
    return min(xs) / X_MARGIN, max(xs) * X_MARGIN


def _value(rho: float | None) -> str:
    return '定義できない' if rho is None else f'{rho:.2f}'.replace('-', '−')


def legend_label(item: Series) -> str:
    return f'{item.label}（{len(item.plotted)}件、Spearman ρ = {_value(item.rho)}）'


def coincident_points(item: Series) -> dict[tuple[int, float], int]:
    """Exactly coinciding points of one selection (``n`` and exact ``D`` equal) -> multiplicity."""
    counts = Counter((r.flow_count, r.ks_distance) for r in item.plotted)
    return {(n, float(d)): c for (n, d), c in counts.items() if c > 1}


def figure_height_mm(series_count: int, reference: bool) -> float:
    rows = series_count + (1 if reference else 0)
    return AXES_HEIGHT_MM + rows * LEGEND_ROW_MM + 6


def build_overlay(series: list[Series], stage: int, font: str, *, xlim: tuple[float, float],
                  reference: Fraction | None = None):
    """Return ``(figure, axes, legend)`` drawing ``series[:stage]``.

    ``axes.collections[i]`` is the scatter of ``series[i]`` (points in flow-count
    order). The legend lists every series; rows beyond ``stage`` are transparent.
    """
    if not 1 <= stage <= len(series):
        raise ValueError(f'stage must be within 1..{len(series)}')
    height = figure_height_mm(len(series), reference is not None)
    with plt.rc_context(_style(font)):
        figure, ax = plt.subplots(figsize=(OVERLAY_WIDTH_MM * MM, height * MM), layout='constrained')
        handles = []
        for index, item in enumerate(series):
            color, marker = SERIES_STYLES[index]
            shown = index < stage
            if shown:
                xs = [x for x, _ in item.points]
                ys = [y for _, y in item.points]
                ax.scatter(xs, ys, s=20, marker=marker, facecolors='none', edgecolors=color,
                           linewidths=0.9, zorder=3 + index)
            handles.append(Line2D([], [], linestyle='none', marker=marker, markersize=4.5,
                                  markerfacecolor='none', markeredgecolor=color, markeredgewidth=0.9,
                                  alpha=1.0 if shown else 0.0, label=legend_label(item)))
        if reference is not None:
            ax.axhline(float(reference), color=REFERENCE_COLOR, lw=0.6, ls=(0, (4, 2)), zorder=2)
            handles.append(Line2D([], [], color=REFERENCE_COLOR, lw=0.6, ls=(0, (4, 2)),
                                  label=f'全フローが1パケットのPrefixのD（= 1 − F_Overall(1) = '
                                        f'{float(reference):.3f}）'))
        ax.set_xscale('log')
        ax.set_xlim(*xlim)
        ax.set_ylim(*Y_LIMITS)
        apply_log_ticks(ax, *xlim)
        ax.yaxis.set_major_locator(FixedLocator([0, 0.2, 0.4, 0.6, 0.8, 1.0]))
        ax.grid(which='major', color='0.88', lw=0.4)
        ax.set_axisbelow(True)
        ax.tick_params(which='both', direction='out', pad=1.5, labelsize=6.5)
        ax.set_xlabel('Prefixのフロー数 n（対数軸）', fontsize=7)
        ax.set_ylabel('KS値 D（Overallとの差）', fontsize=7)
        legend = figure.legend(handles=handles, loc='outside upper left', ncol=1, frameon=False,
                               fontsize=6.5, handlelength=1.8, borderaxespad=0.2, labelspacing=0.35)
        for index, text in enumerate(legend.get_texts()[:len(series)]):
            if index >= stage:
                text.set_alpha(0.0)
    return figure, ax, legend


def render_overlay(specs: list[tuple[str, Path]], output_dir: Path, *, font: str | None = None,
                   font_file: Path | None = None, dpi: int = 300,
                   single_packet_line: bool = False) -> Path:
    """Write one PDF/PNG pair per stage and ``overlay.json`` into a new directory, atomically."""
    target = Path(output_dir).expanduser()
    if target.exists() or target.is_symlink():
        raise FileExistsError(f'output directory already exists: {target}')
    target = target.resolve()
    if not target.parent.is_dir():
        raise FileNotFoundError(f'parent directory does not exist: {target.parent}')
    series = load_series(specs)
    family = resolve_font(font, font_file)
    overall = series[0].bundle.overall
    reference = single_packet_distance(overall) if single_packet_line else None
    xlim = common_xlim(series)
    stages = []
    with tempfile.TemporaryDirectory(prefix='.flow-size-ks-overlay-', dir=target.parent) as temporary:
        work = Path(temporary) / 'overlay'
        work.mkdir()
        for stage in range(1, len(series) + 1):
            figure, _, _ = build_overlay(series, stage, family, xlim=xlim, reference=reference)
            paths = {'pdf': work / f'{OVERLAY_NAME}_stage{stage}.pdf',
                     'png': work / f'{OVERLAY_NAME}_stage{stage}.png'}
            _save(figure, family, paths, f'KS distance vs prefix flow count (stage {stage})', dpi)
            stages.append({'stage': stage, 'series': [s.label for s in series[:stage]],
                           'files': {kind: {'name': p.name, 'sha256': sha256_file(p)}
                                     for kind, p in paths.items()}})
        summary = series[0].bundle.summary
        record = {
            'schema_version': OVERLAY_SCHEMA,
            'dataset_id': summary['dataset_id'], 'run_name': summary['run_name'],
            'overall': summary['overall'], 'font': family, 'dpi': dpi,
            'width_mm': OVERLAY_WIDTH_MM, 'height_mm': figure_height_mm(len(series), reference is not None),
            'xlim': list(xlim),
            'single_packet_line': None if reference is None else {
                'definition': '1 - F_Overall(1)', 'numerator': reference.numerator,
                'denominator': reference.denominator, 'value': float(reference)},
            'series': [{
                'label': item.label, 'bundle': str(item.bundle.path),
                'bundle_summary_sha256': sha256_file(item.bundle.path / 'summary.json'),
                'selection_run': ((item.bundle.summary.get('provenance') or {}).get('selection_run')
                                  or {}).get('run_name'),
                'prefix_count': len(item.bundle.prefixes), 'plotted_count': len(item.plotted),
                'excluded_prefixes': [r.prefix for r in item.bundle.prefixes
                                      if r.ks_distance is None],
                'spearman': item.rho,
                'coincident_points': [{'flow_count': n, 'ks_distance': d, 'count': c}
                                      for (n, d), c in sorted(coincident_points(item).items())],
                'style': {'color': SERIES_STYLES[index][0], 'marker': SERIES_STYLES[index][1]},
            } for index, item in enumerate(series)],
            'stages': stages,
        }
        (work / 'overlay.json').write_text(json.dumps(record, ensure_ascii=False, indent=2) + '\n',
                                           encoding='utf-8')
        os.rename(work, target)
    return target
