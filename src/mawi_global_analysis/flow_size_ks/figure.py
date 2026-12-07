"""Paper figure: one panel per native prefix, Overall vs Prefix flow-size ECDF.

Reads only a bundle written by :func:`.analysis.export_results`. Before drawing,
the bundle hashes are checked and every KS value is recomputed exactly from the
saved frequencies; a disagreement stops rendering.

Each panel draws both ECDFs with ``matplotlib.axes.Axes.ecdf`` (weights =
integer frequencies), i.e. the library computes the step functions itself, and
marks ``x*`` with a double arrow between the two CDF values. The same Figure is
saved as PDF (paper) and PNG (dashboard), so both show identical content.

A second, standalone figure plots every prefix's KS value ``D`` against its flow
count ``n`` (log axis), from the same verified records as the panel titles,
and states their Spearman rank correlation inside the axes.
"""
from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
import ipaddress
import json
import math
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use('Agg')
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
from matplotlib import font_manager  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.ticker import (FixedLocator, FuncFormatter, LogFormatterSciNotation, LogLocator,  # noqa: E402
                               NullFormatter)
import pandas as pd  # noqa: E402

from mawi_global_analysis.hashing import sha256_file  # noqa: E402

from .analysis import FREQUENCY_COLUMNS, OVERALL, SCHEMA, STATS_COLUMNS  # noqa: E402
from .metrics import ks_exact  # noqa: E402

MM = 1 / 25.4
# ics-thesis.sty: \textwidth=15cm, \textheight=22cm (single column).
FIGURE_WIDTH_MM = 150
COLUMNS = 4
PANEL_HEIGHT_MM = 22
HEADER_MM = 14
FOOTER_MM = 12
# KS value versus prefix flow count: one standalone panel (0.7 \textwidth).
SCATTER_NAME = 'ks_vs_flow_count'
SCATTER_WIDTH_MM = 105
SCATTER_HEIGHT_MM = 70
SCATTER_Y_TOP = 1.16
SORT_KEYS: dict[str, tuple[str, str]] = {
    'ks': ('KS値順', 'ks_distance'),
    'packets': ('パケット数順', 'packet_count_total'),
    'bytes': ('バイト数順', 'byte_count_total'),
    'flows': ('フロー数順', 'flow_count'),
}
FONT_CANDIDATES = ('Harano Aji Gothic', 'Hiragino Sans', 'Hiragino Kaku Gothic ProN',
                   'Noto Sans CJK JP', 'IPAexGothic')
OVERALL_COLOR = '0.55'
PREFIX_COLOR = '#1f5fa8'
ARROW_COLOR = '#c0392b'


@dataclass
class PrefixRecord:
    prefix: str
    prefix_length: int
    flow_count: int
    packet_count_total: int
    byte_count_total: int
    ks_distance: Fraction | None
    x_star: int | None
    overall_cdf: Fraction | None
    prefix_cdf: Fraction | None
    frequencies: dict[int, int]


@dataclass
class Bundle:
    path: Path
    summary: dict[str, Any]
    overall: dict[int, int]
    prefixes: list[PrefixRecord]


def _fraction(text: str) -> Fraction:
    numerator, denominator = text.split('/')
    return Fraction(int(numerator), int(denominator))


def load_bundle(path: Path) -> Bundle:
    """Load an exported bundle, verify hashes and recompute every KS exactly."""
    path = Path(path).expanduser().resolve()
    summary = json.loads((path / 'summary.json').read_text(encoding='utf-8'))
    if summary.get('schema_version') != SCHEMA:
        raise ValueError(f'unsupported bundle schema: {summary.get("schema_version")!r}')
    if set(summary.get('files', {})) != {'frequencies.csv', 'prefix_stats.csv'}:
        raise ValueError('summary.json must bind exactly frequencies.csv and prefix_stats.csv')
    for name, record in summary['files'].items():
        if sha256_file(path / name) != record['sha256']:
            raise ValueError(f'{name}: checksum differs from summary.json')
    frequencies = pd.read_csv(path / 'frequencies.csv', dtype=str, keep_default_na=False)
    stats = pd.read_csv(path / 'prefix_stats.csv', dtype=str, keep_default_na=False)
    if tuple(frequencies.columns) != FREQUENCY_COLUMNS or tuple(stats.columns) != STATS_COLUMNS:
        raise ValueError('unexpected bundle CSV columns')
    tables: dict[str, dict[int, int]] = {}
    for name, size, count in frequencies.itertuples(index=False):
        table = tables.setdefault(name, {})
        if int(size) in table:
            raise ValueError(f'duplicate frequency row: {name} {size}')
        table[int(size)] = int(count)
    overall = tables.pop(OVERALL, None)
    if not overall:
        raise ValueError('bundle has no Overall frequencies')
    if sum(overall.values()) != summary['overall']['flow_count']:
        raise ValueError('Overall flow_count disagrees with frequencies')
    records = []
    for row in stats.itertuples(index=False):
        table = tables.pop(row.prefix, {})
        if sum(table.values()) != int(row.flow_count):
            raise ValueError(f'{row.prefix}: flow_count disagrees with frequencies')
        if int(row.packet_count_total) != sum(s * n for s, n in table.items()):
            raise ValueError(f'{row.prefix}: packet_count_total disagrees with frequencies')
        if any(overall.get(size, 0) < count for size, count in table.items()):
            raise ValueError(f'{row.prefix}: prefix frequencies are not a subset of Overall')
        if table:
            ks = ks_exact(overall, table)
            saved = Fraction(int(row.ks_numerator), int(row.ks_denominator))
            if (ks.distance != saved or ks.x_star != int(row.x_star)
                    or ks.left_cdf != _fraction(row.overall_cdf_at_x_star)
                    or ks.right_cdf != _fraction(row.prefix_cdf_at_x_star)):
                raise ValueError(f'{row.prefix}: saved KS disagrees with exact recomputation')
            values = (ks.distance, ks.x_star, ks.left_cdf, ks.right_cdf)
        else:
            if row.ks_numerator:
                raise ValueError(f'{row.prefix}: KS recorded for an empty population')
            values = (None, None, None, None)
        records.append(PrefixRecord(row.prefix, int(row.prefix_length), int(row.flow_count),
                                    int(row.packet_count_total), int(row.byte_count_total),
                                    *values, table))
    if tables:
        raise ValueError(f'frequencies for unknown distributions: {sorted(tables)[:3]}')
    if [r.prefix for r in records] != summary['selected_prefixes']:
        raise ValueError('prefix_stats.csv does not match summary selected_prefixes')
    return Bundle(path, summary, overall, records)


def sort_records(records: list[PrefixRecord], key: str) -> list[PrefixRecord]:
    """Descending by the chosen key; ties by network address, then prefix length."""
    if key not in SORT_KEYS:
        raise ValueError(f'unknown sort key: {key}')
    attribute = SORT_KEYS[key][1]

    def order(record: PrefixRecord):
        value = getattr(record, attribute)
        network = ipaddress.ip_network(record.prefix)
        return (value is None, -(value if value is not None else 0),
                int(network.network_address), network.prefixlen)
    return sorted(records, key=order)


def resolve_font(name: str | None = None, font_file: Path | None = None) -> str:
    """Return a Japanese-capable font family; never fall back silently to tofu."""
    if font_file is not None:
        font_path = Path(font_file)
        # An empty shell substitution such as "$(kpsewhich missing.otf)" arrives as ''/'.'.
        if not str(font_file).strip() or not font_path.is_file():
            raise ValueError(f'--font-file はフォントファイルを指定してください（受け取った値: {str(font_file)!r}）。'
                             'kpsewhich の結果が空のときは、そのフォントがインストールされていません')
        font_manager.fontManager.addfont(str(font_path))
        name = name or font_manager.FontProperties(fname=str(font_file)).get_name()
    available = {font.name for font in font_manager.fontManager.ttflist}
    if name is not None:
        if name not in available:
            raise ValueError(f'font not found by matplotlib: {name}')
        return name
    for candidate in FONT_CANDIDATES:
        if candidate in available:
            return candidate
    raise RuntimeError('日本語フォントが見つかりません。--font か --font-file で指定してください '
                       f'(候補: {", ".join(FONT_CANDIDATES)})')


def _style(font: str) -> dict[str, Any]:
    return {'font.family': font, 'font.size': 7, 'axes.linewidth': 0.5,
            'xtick.labelsize': 6, 'ytick.labelsize': 6, 'xtick.major.width': 0.5,
            'ytick.major.width': 0.5, 'xtick.minor.width': 0.4, 'xtick.major.size': 2.5,
            'ytick.major.size': 2.5, 'xtick.minor.size': 1.5, 'pdf.fonttype': 42,
            'svg.fonttype': 'none', 'axes.unicode_minus': False}


X_MIN = 0.7


def _ecdf(ax, table: dict[int, int], x_max: float, **style) -> Line2D:
    sizes = sorted(table)
    line = ax.ecdf(sizes, weights=[table[s] for s in sizes], **style)
    # ax.ecdf starts at its smallest observation; F(x)=0 left of it by definition.
    if sizes[0] > X_MIN:
        ax.plot([X_MIN, sizes[0]], [0, 0], color=style['color'], lw=style['lw'],
                solid_capstyle='butt')
    # ax.ecdf stops at the largest observation; F(x)=1 beyond it by definition.
    if sizes[-1] < x_max:
        ax.plot([sizes[-1], x_max], [1, 1], color=style['color'], lw=style['lw'],
                solid_capstyle='butt')
    return line


def build_figure(bundle: Bundle, key: str, font: str):
    """Return ``(figure, ordered_records, axes)``; axes[i] shows ordered_records[i]."""
    ordered = sort_records(bundle.prefixes, key)
    rows = max(1, math.ceil(len(ordered) / COLUMNS))
    height = HEADER_MM + FOOTER_MM + rows * PANEL_HEIGHT_MM
    largest = max(bundle.overall)
    x_max = 10 ** math.ceil(math.log10(max(largest, 10)))
    with plt.rc_context(_style(font)):
        figure, grid = plt.subplots(rows, COLUMNS, sharex=True, sharey=True, squeeze=False,
                                    figsize=(FIGURE_WIDTH_MM * MM, height * MM), layout='constrained')
        figure.get_layout_engine().set(w_pad=0.6 * MM, h_pad=0.6 * MM, hspace=0.02, wspace=0.02)
        axes = list(grid.flat)
        for ax, record in zip(axes, ordered):
            _ecdf(ax, bundle.overall, x_max, color=OVERALL_COLOR, lw=0.8)
            if record.frequencies:
                _ecdf(ax, record.frequencies, x_max, color=PREFIX_COLOR, lw=0.9)
            if record.ks_distance:  # D > 0: mark x*
                ax.annotate('', xy=(record.x_star, float(record.prefix_cdf)),
                            xytext=(record.x_star, float(record.overall_cdf)),
                            arrowprops=dict(arrowstyle='|-|, widthA=0.25, widthB=0.25', color=ARROW_COLOR,
                                            lw=0.8, shrinkA=0, shrinkB=0))
                detail = f'D={float(record.ks_distance):.3f}  x*={record.x_star:,}'
            elif record.ks_distance is not None:
                detail = 'D=0（分布が一致）'
            else:
                detail = 'D=—（フローなし）'
            # No rank number: "1. 10.0.0.0/8" reads like an IPv4 address.
            ax.set_title(f'{record.prefix}\n{detail}  n={record.flow_count:,}',
                         loc='left', fontsize=5.8, pad=1.5, linespacing=1.1)
        for ax in axes[len(ordered):]:
            ax.set_axis_off()
        first = axes[0]
        first.set_xscale('log')
        first.set_xlim(X_MIN, x_max * 1.4)
        first.set_ylim(0, 1.04)
        first.yaxis.set_major_locator(FixedLocator([0, 0.5, 1]))
        # Labelled decades from 10^0 with at most 6 labels per panel; every decade
        # (and its 2..9 multiples while the range is narrow) gets a minor tick.
        decades = round(math.log10(x_max))
        stride = max(1, math.ceil((decades + 1) / 6))
        first.xaxis.set_major_locator(FixedLocator([10.0 ** k for k in range(0, decades + 1, stride)]))
        first.xaxis.set_minor_locator(LogLocator(base=10, subs=(1.0,) if stride > 1 else range(1, 10),
                                                 numticks=100))
        first.xaxis.set_major_formatter(LogFormatterSciNotation(base=10))
        first.xaxis.set_minor_formatter(NullFormatter())
        for index, ax in enumerate(axes[:len(ordered)]):
            ax.tick_params(which='both', direction='out', pad=1.5)
            # subplots(sharex=True) shows x labels only on the bottom row; a panel
            # with no panel below it (partial last row) must show them too.
            if index + COLUMNS >= len(ordered):
                ax.tick_params(labelbottom=True)
        figure.supxlabel('フローサイズ x（フローあたりのパケット数、対数軸）', fontsize=7)
        figure.supylabel('累積割合 F(x)', fontsize=7)
        handles = [Line2D([], [], color=OVERALL_COLOR, lw=1.0, label='Overall（IPv4 TCP/UDP全フロー）'),
                   Line2D([], [], color=PREFIX_COLOR, lw=1.0, label='各Prefix'),
                   Line2D([], [], color=ARROW_COLOR, lw=0, marker='|', markersize=7,
                          markeredgewidth=0.9, label='KS値 D（差が最大となる x* での縦の差）')]
        figure.legend(handles=handles, loc='outside upper center', ncol=3, frameon=False, fontsize=6.5,
                      handlelength=1.6, columnspacing=1.2)
    return figure, ordered, axes[:len(ordered)]


# Below this ratio between the ends of a log axis, at most two decades are visible,
# so 2x and 5x ticks are labelled as well (otherwise a single "10^6" may be the only label).
NARROW_LOG_RANGE = 100


def _scientific(value: float, _position=None) -> str:
    exponent = math.floor(math.log10(value) + 1e-9)
    mantissa = round(value / 10 ** exponent)
    if mantissa == 1:
        return rf'$\mathdefault{{10^{{{exponent}}}}}$'
    return rf'$\mathdefault{{{mantissa}\times10^{{{exponent}}}}}$'


def apply_log_ticks(ax, low: float, high: float) -> None:
    """Log x ticks: labelled decades; over a narrow range also labelled 2x and 5x ticks.

    Minor ticks (unlabelled) mark every 2..9 multiple. The labels are exact values
    written as ``m x 10^k``.
    """
    if not 0 < low < high:
        raise ValueError(f'invalid log axis range: {low}, {high}')
    ax.xaxis.set_minor_locator(LogLocator(base=10, subs=range(2, 10), numticks=100))
    ax.xaxis.set_minor_formatter(NullFormatter())
    if high / low >= NARROW_LOG_RANGE:
        ax.xaxis.set_major_locator(LogLocator(base=10, numticks=100))
        ax.xaxis.set_major_formatter(LogFormatterSciNotation(base=10))
        return
    ticks = [m * 10.0 ** k for k in range(math.floor(math.log10(low)), math.ceil(math.log10(high)) + 1)
             for m in (1, 2, 5) if low <= m * 10.0 ** k <= high]
    ax.xaxis.set_major_locator(FixedLocator(ticks))
    ax.xaxis.set_major_formatter(FuncFormatter(_scientific))


def spearman(xs: list[float], ys: list[float]) -> float | None:
    """Spearman rank correlation (average ranks for ties); ``None`` when undefined.

    Undefined means fewer than 3 points or a constant variable. Descriptive only:
    no p-value is computed (the selected prefixes are not a random sample).
    """
    if len(xs) != len(ys):
        raise ValueError('spearman needs equal-length inputs')
    if len(xs) < 3 or len(set(xs)) < 2 or len(set(ys)) < 2:
        return None
    rx = pd.Series(xs, dtype='float64').rank(method='average').to_numpy()
    ry = pd.Series(ys, dtype='float64').rank(method='average').to_numpy()
    return float(np.corrcoef(rx, ry)[0, 1])


def _spearman_label(rho: float | None, count: int) -> str:
    value = '定義できない' if rho is None else f'{rho:.2f}'.replace('-', '−')
    return f'Spearman順位相関 ρ = {value}（{count}件）'


def build_ks_flow_scatter(bundle: Bundle, font: str):
    """Return ``(figure, axes, plotted_records)``: one point per prefix at (n, D).

    ``n`` is the prefix flow count and ``D`` its exact KS value, both from the
    verified bundle (the same values as the panel titles). A prefix with no flows
    has no KS value and is not plotted; ``D = 0`` is plotted. Points follow the
    flow-count order so that ``plotted_records[i]`` is the i-th scatter offset.
    """
    plotted = [r for r in sort_records(bundle.prefixes, 'flows') if r.ks_distance is not None]
    if not plotted:
        raise ValueError('no prefix has flows; cannot draw KS versus flow count')
    xs = [r.flow_count for r in plotted]
    ys = [float(r.ks_distance) for r in plotted]
    with plt.rc_context(_style(font)):
        figure, ax = plt.subplots(figsize=(SCATTER_WIDTH_MM * MM, SCATTER_HEIGHT_MM * MM),
                                  layout='constrained')
        ax.scatter(xs, ys, s=14, color=PREFIX_COLOR, edgecolors='white', linewidths=0.4, zorder=3)
        ax.set_xscale('log')
        # Multiplicative margins (log space) keep the outermost points (e.g. n = 1) off the spines.
        ax.set_xlim(min(xs) / 1.6, max(xs) * 1.6)
        # D <= 1, so the band above 1.04 is always empty and holds the correlation label.
        ax.set_ylim(-0.04, SCATTER_Y_TOP)
        apply_log_ticks(ax, *ax.get_xlim())
        ax.yaxis.set_major_locator(FixedLocator([0, 0.2, 0.4, 0.6, 0.8, 1.0]))
        ax.grid(which='major', color='0.88', lw=0.4)
        ax.set_axisbelow(True)
        ax.tick_params(which='both', direction='out', pad=1.5, labelsize=6.5)
        ax.set_xlabel('Prefixのフロー数 n（対数軸）', fontsize=7)
        ax.set_ylabel('KS値 D（Overallとの差）', fontsize=7)
        ax.text(0.985, (SCATTER_Y_TOP + 1.04) / 2, _spearman_label(spearman(xs, ys), len(xs)),
                transform=ax.get_yaxis_transform(), ha='right', va='center', fontsize=7)
    return figure, ax, plotted


def _save(figure, family: str, paths: dict[str, Path], title: str, dpi: int) -> None:
    with plt.rc_context(_style(family)):
        figure.savefig(paths['pdf'], metadata={'Title': title, 'CreationDate': None})
        figure.savefig(paths['png'], dpi=dpi, metadata={'Software': None})
    plt.close(figure)


def render_figures(bundle_dir: Path, output_dir: Path | None = None, *, font: str | None = None,
                   font_file: Path | None = None, dpi: int = 300) -> dict[str, dict[str, Path]]:
    """Write ``flow_size_ks_<key>.pdf/.png`` for every sort key and
    ``ks_vs_flow_count.pdf/.png`` into a new directory."""
    bundle = load_bundle(bundle_dir)
    output = Path(output_dir).expanduser() if output_dir else bundle.path / 'figures'
    if output.exists():
        raise FileExistsError(f'figure directory already exists: {output}')
    family = resolve_font(font, font_file)
    output.mkdir(parents=True)
    written: dict[str, dict[str, Path]] = {}
    for key in SORT_KEYS:
        figure, _, _ = build_figure(bundle, key, family)
        paths = {'pdf': output / f'flow_size_ks_{key}.pdf', 'png': output / f'flow_size_ks_{key}.png'}
        _save(figure, family, paths, f'Flow-size ECDF vs Overall ({key})', dpi)
        written[key] = paths
    figure, _, plotted = build_ks_flow_scatter(bundle, family)
    paths = {'pdf': output / f'{SCATTER_NAME}.pdf', 'png': output / f'{SCATTER_NAME}.png'}
    _save(figure, family, paths, 'KS distance vs prefix flow count', dpi)
    written[SCATTER_NAME] = paths
    plotted_names = {r.prefix for r in plotted}
    (output / 'figures.json').write_text(json.dumps({
        'bundle': str(bundle.path), 'bundle_summary_sha256': sha256_file(bundle.path / 'summary.json'),
        'font': family, 'dpi': dpi, 'width_mm': FIGURE_WIDTH_MM,
        f'{SCATTER_NAME}_width_mm': SCATTER_WIDTH_MM,
        f'{SCATTER_NAME}_excluded_prefixes': [r.prefix for r in bundle.prefixes
                                               if r.prefix not in plotted_names],
        f'{SCATTER_NAME}_spearman': spearman([r.flow_count for r in plotted],
                                             [float(r.ks_distance) for r in plotted]),
        'files': {key: {kind: {'name': p.name, 'sha256': sha256_file(p)} for kind, p in paths.items()}
                  for key, paths in written.items()}}, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    return written
