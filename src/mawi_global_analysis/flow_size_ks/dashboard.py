"""Offline HTML that switches between pre-rendered figures by sort key.

The HTML draws nothing itself: each option shows the PNG that was saved from the
same matplotlib Figure as the paper PDF, and the table below it lists the exact
values of ``prefix_stats.csv`` in the same order as the panels.
"""
from __future__ import annotations

import base64
from html import escape
import json
import os
from pathlib import Path
import tempfile

from mawi_global_analysis.hashing import sha256_file

from .figure import SORT_KEYS, Bundle, load_bundle, render_figures, sort_records


def _table(bundle: Bundle, key: str) -> str:
    rows = []
    for rank, record in enumerate(sort_records(bundle.prefixes, key), start=1):
        if record.ks_distance is None:
            ks = x_star = '—'
        else:
            ks = f'{float(record.ks_distance):.6f}'
            x_star = f'{record.x_star:,}' if record.ks_distance else '—'
        rows.append('<tr>' + ''.join(f'<td>{escape(str(cell))}</td>' for cell in (
            rank, record.prefix, ks, x_star, f'{record.flow_count:,}',
            f'{record.packet_count_total:,}', f'{record.byte_count_total:,}')) + '</tr>')
    header = ''.join(f'<th>{name}</th>' for name in
                     ('順位', 'Prefix', 'KS値 D', 'x*', 'フロー数', 'パケット数', 'バイト数'))
    return f'<table><thead><tr>{header}</tr></thead><tbody>{"".join(rows)}</tbody></table>'


def write_dashboard(bundle_dir: Path, figures_dir: Path | None = None,
                    output: Path | None = None) -> Path:
    """Write ``dashboard.html`` (self-contained, PNGs embedded) next to the figures."""
    bundle = load_bundle(bundle_dir)
    figures = Path(figures_dir).expanduser().resolve() if figures_dir else bundle.path / 'figures'
    record = json.loads((figures / 'figures.json').read_text(encoding='utf-8'))
    if record['bundle_summary_sha256'] != sha256_file(bundle.path / 'summary.json'):
        raise ValueError('figures were rendered from a different bundle')
    target = Path(output).expanduser() if output else figures / 'dashboard.html'
    if target.exists():
        raise FileExistsError(f'dashboard already exists: {target}')
    options, panels = [], []
    for index, (key, (label, _)) in enumerate(SORT_KEYS.items()):
        png = figures / record['files'][key]['png']['name']
        if sha256_file(png) != record['files'][key]['png']['sha256']:
            raise ValueError(f'{png.name}: checksum differs from figures.json')
        data = base64.b64encode(png.read_bytes()).decode('ascii')
        pdf = record['files'][key]['pdf']['name']
        options.append(f'<option value="{key}">{escape(label)}（降順）</option>')
        panels.append(
            f'<section data-key="{key}"{"" if index == 0 else " hidden"}>'
            f'<p class="note">論文用PDF: <code>{escape(pdf)}</code>（同じFigureから保存）</p>'
            f'<img alt="{escape(label)}のフローサイズ分布" src="data:image/png;base64,{data}">'
            f'{_table(bundle, key)}</section>')
    summary = bundle.summary
    overall = summary['overall']
    meta = (f'データセット {escape(summary["dataset_id"])} / run {escape(summary["run_name"])} / '
            f'Overall: {overall["flow_count"]:,} フロー / Prefix {len(bundle.prefixes)} 件 / '
            f'集計日時 {escape(summary["created_at"])}')
    html = f'''<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8">
<title>フローサイズ分布とKS値（Overall vs Prefix）</title>
<style>
body{{font-family:"Hiragino Sans","Noto Sans CJK JP",sans-serif;margin:24px;color:#222;max-width:1100px}}
h1{{font-size:20px;margin:0 0 4px}} .meta,.note{{color:#555;font-size:13px;margin:4px 0}}
label{{font-size:14px;margin-right:8px}} select{{font-size:14px;padding:2px 6px}}
img{{width:100%;max-width:900px;display:block;margin:12px 0;border:1px solid #ddd}}
table{{border-collapse:collapse;font-size:13px;margin-bottom:32px}}
th,td{{border:1px solid #ccc;padding:3px 8px;text-align:right}} td:nth-child(2){{text-align:left}}
th{{background:#f3f3f3}}
</style></head><body>
<h1>フローサイズ分布とKS値（Overall vs 各Prefix）</h1>
<p class="meta">{meta}</p>
<p class="note">各図はmatplotlibで事前に描画した画像です。KS値は整数度数から厳密に計算した記述的な距離で、p値ではありません。</p>
<label for="sort">並び順</label><select id="sort">{"".join(options)}</select>
{"".join(panels)}
<script>
document.getElementById('sort').addEventListener('change', function (event) {{
  document.querySelectorAll('section[data-key]').forEach(function (section) {{
    section.hidden = section.dataset.key !== event.target.value;
  }});
}});
</script>
</body></html>
'''
    target.write_text(html, encoding='utf-8')
    return target


def render_all(bundle_dir: Path, figures_dir: Path | None = None, *, font: str | None = None,
               font_file: Path | None = None, dpi: int = 300) -> Path:
    """Render every figure and the dashboard, then publish the directory atomically.

    Default location is ``<bundle>/figures``. Everything is written to a sibling
    temporary directory first, so a failure never leaves a partial result.
    """
    bundle_path = Path(bundle_dir).expanduser().resolve()
    if not (bundle_path / 'summary.json').is_file():
        raise FileNotFoundError(
            f'集計結果（summary.json）が見つかりません: {bundle_path}。'
            f'--input の相対パスは現在のディレクトリ {Path.cwd()} から解釈されます。'
            'リポジトリのルートで実行するか、絶対パスを指定してください')
    target = Path(figures_dir).expanduser() if figures_dir else bundle_path / 'figures'
    if target.exists() or target.is_symlink():
        raise FileExistsError(f'figure directory already exists: {target}')
    target = target.resolve()
    if not target.parent.is_dir():
        raise FileNotFoundError(f'parent directory does not exist: {target.parent}')
    with tempfile.TemporaryDirectory(prefix='.flow-size-ks-figures-', dir=target.parent) as temporary:
        work = Path(temporary) / 'figures'
        render_figures(bundle_path, work, font=font, font_file=font_file, dpi=dpi)
        write_dashboard(bundle_path, work)
        os.rename(work, target)
    return target
