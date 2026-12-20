"""Paper figures from traffic-class bundles: heatmap and 100% stacked bars.

Rows are Overall (first) and the selected prefixes in descending KS distance
(ties by network address). Both figures are 150 mm wide like the flow-size KS
figures and share their Japanese font resolution. Colors: one blue ramp for the
heatmap (magnitude); for the stacked bars the named classes take the validated
categorical slots in fixed order and the three fallback classes are neutral
grays (undetermined is hatched), so no hue is ever generated or cycled.
"""
from __future__ import annotations

import ipaddress
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use('Agg')
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.colors import LinearSegmentedColormap  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402

from mawi_global_analysis.flow_size_ks.analysis import OVERALL  # noqa: E402
from mawi_global_analysis.flow_size_ks.figure import MM, _style  # noqa: E402

FIGURE_WIDTH_MM = 150
ROW_MM = 4.2
CATEGORICAL = ('#257de0', '#f47230', '#00b894', '#f2a600', '#ee7fac', '#008a17', '#6a4ce2',
               '#ec4647', '#7d4b2d', '#263e78')
NEUTRAL = {'other_wellknown': '#7a7a7a', 'other_registered': '#b4b4b4', 'undetermined': '#e4e4e4'}
SEQUENTIAL = ('#ffffff', '#cce3fd', '#9dc8f7', '#6aabf1', '#338ced', '#2370cd', '#1757ac', '#0e3d7e')
INK, INK_SECONDARY = '#191919', '#666666'
FLAG = '◆'


def class_colors(order: list[str]) -> dict[str, str]:
    named = [name for name in order if name not in NEUTRAL]
    if len(named) > len(CATEGORICAL):
        raise ValueError(f'at most {len(CATEGORICAL)} named classes can be drawn; fold the rest into other')
    # Preserve the original study colours when a class is omitted.
    original = ('web', 'quic', 'dns', 'mail', 'remote', 'vpn', 'ntp', 'realtime', 'file_transfer', 'database')
    known = dict(zip(original, CATEGORICAL))
    spare = iter(color for name, color in known.items() if name not in named)
    colors = {name: known[name] if name in known else next(spare) for name in named}
    return {**colors, **{name: NEUTRAL[name] for name in order if name in NEUTRAL}}


def ordered_rows(prefixes) -> list[dict[str, Any]]:
    rows = prefixes.to_dict('records')
    overall = [row for row in rows if row['prefix'] == OVERALL]

    def key(row):
        network = ipaddress.ip_network(row['prefix'])
        distance = float(row['ks_distance']) if row['ks_distance'] else -1.0
        return (-distance, int(network.network_address), network.prefixlen)
    return overall + sorted((row for row in rows if row['prefix'] != OVERALL), key=key)


def row_label(row: dict[str, Any]) -> str:
    if row['prefix'] == OVERALL:
        return f'Overall  n={int(row["flows"]):,}'
    distance = f'{float(row["ks_distance"]):.3f}' if row['ks_distance'] else '—'
    mark = f' {FLAG}' if row['many_ports_syn'] == 'True' else ''
    return f'{row["prefix"]}  D={distance}  n={int(row["flows"]):,}{mark}'


def _shares(row: dict[str, Any], order: list[str]) -> list[float]:
    return [float(row[f'{name}_flow_share']) if row[f'{name}_flow_share'] else 0.0 for name in order]


def _frame(rows: int, title: str, font: str, *, extra_height_mm: float = 0):
    height = (22 + ROW_MM * rows + extra_height_mm) * MM
    with plt.rc_context(_style(font)):
        figure, ax = plt.subplots(figsize=(FIGURE_WIDTH_MM * MM, height), layout='constrained')
        figure.suptitle(title, fontsize=8)
    return figure, ax


def _caption(bundle: dict[str, Any]) -> str:
    s = bundle['summary']
    return (f'{s["selection_method"]}（run {s["run_name"]}'
            f'{" / 選定 " + s["selection_run"] if s["selection_run"] else ""}）')


def heatmap(bundle: dict[str, Any], font: str):
    order, rows = bundle['order'], ordered_rows(bundle['prefixes'])
    values = [_shares(row, order) for row in rows]
    dense = len(order) > 10
    figure, ax = _frame(len(rows), f'通信クラス構成（フロー数の割合）: {_caption(bundle)}', font,
                        extra_height_mm=8 if dense else 0)
    with plt.rc_context(_style(font)):
        cmap = LinearSegmentedColormap.from_list('share', SEQUENTIAL)
        image = ax.imshow(values, cmap=cmap, vmin=0, vmax=1, aspect='auto', interpolation='nearest')
        for i, line in enumerate(values):
            for j, value in enumerate(line):
                if value >= 0.01:
                    ax.text(j, i, f'{value * 100:.0f}', ha='center', va='center', fontsize=5,
                            color='white' if value >= 0.55 else INK)
        ax.set_xticks(range(len(order)), order, rotation=70 if dense else 35, ha='right')
        ax.set_yticks(range(len(rows)), [row_label(row) for row in rows])
        ax.tick_params(length=0)
        ax.set_xticks([x - 0.5 for x in range(1, len(order))], minor=True)
        ax.set_yticks([y - 0.5 for y in range(1, len(rows))], minor=True)
        ax.grid(which='minor', color='white', linewidth=0.6)
        ax.tick_params(which='minor', length=0)
        for spine in ax.spines.values():
            spine.set_visible(False)
        ax.axhline(0.5, color=INK, linewidth=0.8)
        colorbar = figure.colorbar(image, ax=ax, fraction=0.03, pad=0.01)
        colorbar.set_label('フロー数の割合（セル内は%）', fontsize=6)
        colorbar.outline.set_visible(False)
        ax.set_xlabel(f'行はKS値 D の大きい順。{FLAG}: 多数のポートへのSYN（観測パターン）',
                      fontsize=5.5, color=INK_SECONDARY, loc='left')
    return figure


def stacked(bundle: dict[str, Any], font: str):
    order, rows = bundle['order'], ordered_rows(bundle['prefixes'])
    colors = class_colors(order)
    dense = len(order) > 10
    figure, ax = _frame(len(rows), f'通信クラス構成（100%積み上げ）: {_caption(bundle)}', font,
                        extra_height_mm=7 if dense else 0)
    with plt.rc_context(_style(font)):
        left = [0.0] * len(rows)
        y = list(range(len(rows)))
        for j, name in enumerate(order):
            widths = [_shares(row, order)[j] for row in rows]
            ax.barh(y, widths, left=left, height=0.72, color=colors[name], edgecolor='white', linewidth=0.5,
                    hatch='//////' if name == 'undetermined' else None, label=name)
            left = [a + b for a, b in zip(left, widths)]
        ax.set_yticks(y, [row_label(row) for row in rows])
        ax.invert_yaxis()
        ax.set_xlim(0, 1)
        ax.set_xticks([0, 0.25, 0.5, 0.75, 1], ['0', '25', '50', '75', '100%'])
        ax.tick_params(axis='y', length=0)
        for side in ('top', 'right', 'left'):
            ax.spines[side].set_visible(False)
        ax.xaxis.grid(True, color='#e6e6e6', linewidth=0.4)
        ax.set_axisbelow(True)
        ax.axhline(0.5, color=INK, linewidth=0.6)
        handles = [Patch(facecolor=colors[n], edgecolor='white', hatch='//////' if n == 'undetermined' else None,
                         label=n) for n in order]
        ax.set_xlabel(f'フロー数の割合。行はKS値 D の大きい順。{FLAG}: 多数のポートへのSYN（観測パターン）',
                      fontsize=6, color=INK_SECONDARY)
        figure.legend(handles=handles, loc='outside lower center', ncols=4 if dense else 5, frameon=False, fontsize=6,
                      handlelength=1.2, columnspacing=1.0)
    return figure


def save(figure, font: str, stem: Path, title: str, dpi: int) -> dict[str, Path]:
    paths = {'pdf': stem.with_suffix('.pdf'), 'png': stem.with_suffix('.png')}
    with plt.rc_context(_style(font)):
        figure.savefig(paths['pdf'], metadata={'Title': title, 'CreationDate': None})
        figure.savefig(paths['png'], dpi=dpi, metadata={'Software': None})
    plt.close(figure)
    return paths
