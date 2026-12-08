"""Render every traffic-class figure and one self-contained scatter dashboard.

The dashboard draws its scatter (y = KS distance D, x = flow share of the
prefix's most frequent class) in the browser from the exact values embedded as
JSON; color = selection method (at most three, the all-pairs-validated slots),
shape = the many-ports-SYN marker. Filters, a hover tooltip and a table of the
visible points are included; the paper figures are embedded as PNGs.
"""
from __future__ import annotations

import base64
from html import escape
import json
import os
from pathlib import Path
import tempfile

from mawi_global_analysis.flow_size_ks.analysis import OVERALL
from mawi_global_analysis.flow_size_ks.figure import resolve_font
from mawi_global_analysis.hashing import sha256_file

from .analysis import load_bundle
from .figure import CATEGORICAL, class_colors, heatmap, row_label, save, stacked

METHOD_COLORS = {'light': CATEGORICAL[:3], 'dark': ('#338ced', '#e76624', '#00a888')}
_OVERALL_KEYS = ('flows', 'packets', 'bytes', 'dominant_class', 'top_class', 'top_class_flow_share')


def _check_inputs(bundles: list[dict]) -> None:
    if not 1 <= len(bundles) <= 3:
        raise ValueError('render takes one to three traffic-class bundles (one color per selection method)')
    first = bundles[0]['summary']
    methods = [b['summary']['selection_method'] for b in bundles]
    if len(set(methods)) != len(methods):
        raise ValueError(f'selection methods must differ: {methods}')
    overall = []
    for bundle in bundles:
        s = bundle['summary']
        if (s['dataset_id'], s['run_name']) != (first['dataset_id'], first['run_name']):
            raise ValueError('all bundles must share dataset and run (one common Overall)')
        if bundle['order'] != bundles[0]['order'] or s['class_rule']['sha256'] != first['class_rule']['sha256']:
            raise ValueError('all bundles must use the same class table')
        row = bundle['prefixes'][bundle['prefixes'].prefix == OVERALL].iloc[0]
        overall.append(tuple(row[k] for k in _OVERALL_KEYS))
    if len(set(overall)) != 1:
        raise ValueError('Overall differs between bundles')


def _points(bundles: list[dict]) -> list[dict]:
    points = []
    for index, bundle in enumerate(bundles):
        for row in bundle['prefixes'].to_dict('records'):
            if row['prefix'] == OVERALL or not row['ks_distance'] or not row['top_class_flow_share']:
                continue
            points.append({
                'method': index, 'prefix': row['prefix'], 'd': float(row['ks_distance']),
                'x': float(row['top_class_flow_share']), 'top': row['top_class'],
                'dominant': row['dominant_class'], 'n': int(row['flows']),
                'flag': row['many_ports_syn'] == 'True', 'key': row['top_key'],
                'keyShare': float(row['top_key_flow_share']) if row['top_key_flow_share'] else None,
                'server': row['server_flow_share'], 'client': row['client_flow_share'],
                'single': float(row['single_packet_share']) if row['single_packet_share'] else None,
            })
    return points


def write_dashboard(bundles: list[dict], images: dict[str, dict[str, Path]], target: Path) -> None:
    methods = [b['summary']['selection_method'] for b in bundles]
    order = bundles[0]['order']
    colors = class_colors(order)
    data = json.dumps({'methods': methods, 'points': _points(bundles)}, ensure_ascii=False)
    light, dark = METHOD_COLORS['light'], METHOD_COLORS['dark']
    css_vars = lambda palette: ''.join(f'--m{i}:{c};' for i, c in enumerate(palette))  # noqa: E731
    figures = []
    for method in methods:
        for kind, label in (('stacked', '100%積み上げ横棒'), ('heatmap', 'ヒートマップ')):
            png = images[f'{kind}_{method}']['png']
            encoded = base64.b64encode(png.read_bytes()).decode('ascii')
            figures.append(f'<option value="{escape(kind)}_{escape(method)}">{escape(method)}: {label}</option>')
            figures.append(f'<img data-figure="{escape(kind)}_{escape(method)}" hidden alt="{escape(method)}の{label}" '
                           f'src="data:image/png;base64,{encoded}">')
    options = ''.join(f for f in figures if f.startswith('<option'))
    imgs = ''.join(f for f in figures if f.startswith('<img'))
    class_options = ''.join(f'<option value="{escape(n)}">{escape(n)}</option>' for n in order)
    legend = ''.join(f'<span class="sw" style="background:{colors[n]}"></span>{escape(n)} ' for n in order)
    s = bundles[0]['summary']
    meta = f'データセット {escape(s["dataset_id"])} / run {escape(s["run_name"])} / 作成 {escape(s["created_at"])}'
    html = f'''<!DOCTYPE html>
<html lang="ja"><head><meta charset="utf-8">
<title>通信クラス構成とKS値</title>
<style>
.viz-root{{color-scheme:light;--surface-1:#ffffff;--text-primary:#191919;--text-secondary:#666666;
  --grid:#e6e6e6;--axis:#bdbdbd;{css_vars(light)}}}
@media (prefers-color-scheme: dark){{:root:where(:not([data-theme="light"])) .viz-root{{color-scheme:dark;
  --surface-1:#191919;--text-primary:#efefef;--text-secondary:#9c9c9c;--grid:#2e2e2e;--axis:#555;{css_vars(dark)}}}}}
:root[data-theme="dark"] .viz-root{{color-scheme:dark;--surface-1:#191919;--text-primary:#efefef;
  --text-secondary:#9c9c9c;--grid:#2e2e2e;--axis:#555;{css_vars(dark)}}}
body{{margin:0}}
.viz-root{{background:var(--surface-1);color:var(--text-primary);font-family:"Hiragino Sans","Noto Sans CJK JP",sans-serif;
  padding:24px;max-width:1100px;min-height:100vh}}
h1{{font-size:20px;margin:0 0 4px}} h2{{font-size:16px;margin:28px 0 8px}}
.meta,.note{{color:var(--text-secondary);font-size:13px;margin:4px 0}}
.filters{{display:flex;gap:16px;flex-wrap:wrap;align-items:center;font-size:14px;margin:12px 0}}
.filters label{{display:inline-flex;gap:4px;align-items:center}}
.dot{{display:inline-block;width:10px;height:10px;border-radius:50%}}
.sw{{display:inline-block;width:10px;height:10px;margin:0 3px 0 8px;vertical-align:middle}}
svg text{{fill:var(--text-secondary);font-size:11px}}
#tip{{position:fixed;pointer-events:none;background:var(--surface-1);color:var(--text-primary);border:1px solid var(--axis);
  border-radius:6px;padding:6px 8px;font-size:12px;line-height:1.5;box-shadow:0 2px 8px rgba(0,0,0,.15);display:none}}
table{{border-collapse:collapse;font-size:12px;margin:8px 0 32px}}
th,td{{border-bottom:1px solid var(--grid);padding:3px 8px;text-align:right}}
td:nth-child(1),td:nth-child(2),td:nth-child(5),td:nth-child(6){{text-align:left}}
img{{width:100%;max-width:900px;display:block;margin:12px 0;background:#fff}}
</style></head><body><div class="viz-root">
<h1>通信クラス構成とKS値（各Prefix）</h1>
<p class="meta">{meta}</p>
<p class="note">縦軸はKS値 D（Overallとのフローサイズ分布の記述的な距離。p値ではない）、横軸はそのPrefixで最も多い通信クラスのフロー数の割合。
色は選定方法、◇は多数のポートへのSYN（観測パターンであり意図は判定しない）。</p>
<div class="filters" id="filters"></div>
<svg id="plot" viewBox="0 0 820 460" width="100%" role="img" aria-label="KS値と最多クラスの割合の散布図"></svg>
<div id="tip"></div>
<h2>表示中の点</h2>
<table id="table"><thead><tr><th>選定方法</th><th>Prefix</th><th>D</th><th>最多クラスの割合</th><th>最多クラス</th><th>主なクラス</th>
<th>n</th><th>最多キー</th><th>最多キーの割合</th><th>1パケットの割合</th><th>◇</th></tr></thead><tbody></tbody></table>
<h2>論文用の図</h2>
<p class="note">クラスの色: {legend}</p>
<select id="figure">{options}</select>
{imgs}
<script>
const DATA = {data};
const W = 820, H = 460, M = {{l: 56, r: 16, t: 12, b: 44}};
const plot = document.getElementById('plot'), tip = document.getElementById('tip');
const state = {{methods: new Set(DATA.methods.map((_, i) => i)), top: ''}};
const NS = 'http://www.w3.org/2000/svg';
function el(name, attrs, parent) {{ const e = document.createElementNS(NS, name);
  for (const k in attrs) e.setAttribute(k, attrs[k]); parent.appendChild(e); return e; }}
const sx = x => M.l + x * (W - M.l - M.r), sy = y => H - M.b - y * (H - M.t - M.b);
const filters = document.getElementById('filters');
DATA.methods.forEach((m, i) => {{
  const label = document.createElement('label');
  label.innerHTML = `<input type="checkbox" checked data-m="${{i}}"><span class="dot" style="background:var(--m${{i}})"></span>${{m}}`;
  filters.appendChild(label);
}});
const sel = document.createElement('label');
sel.innerHTML = '最多クラス <select id="top"><option value="">すべて</option>{class_options}</select>';
filters.appendChild(sel);
filters.addEventListener('change', e => {{
  if (e.target.dataset.m !== undefined) e.target.checked ? state.methods.add(+e.target.dataset.m) : state.methods.delete(+e.target.dataset.m);
  if (e.target.id === 'top') state.top = e.target.value;
  draw();
}});
function fmt(v, d = 3) {{ return v === null || v === '' ? '—' : (+v).toFixed(d); }}
function draw() {{
  plot.innerHTML = '';
  for (let t = 0; t <= 1.0001; t += 0.25) {{
    el('line', {{x1: sx(0), x2: sx(1), y1: sy(t), y2: sy(t), stroke: 'var(--grid)', 'stroke-width': 1}}, plot);
    el('text', {{x: M.l - 8, y: sy(t) + 4, 'text-anchor': 'end'}}, plot).textContent = t.toFixed(2);
    el('text', {{x: sx(t), y: H - M.b + 16, 'text-anchor': 'middle'}}, plot).textContent = Math.round(t * 100) + '%';
  }}
  el('line', {{x1: sx(0), x2: sx(1), y1: sy(0), y2: sy(0), stroke: 'var(--axis)'}}, plot);
  el('text', {{x: (sx(0) + sx(1)) / 2, y: H - 6, 'text-anchor': 'middle'}}, plot).textContent = '最多クラスのフロー数の割合';
  el('text', {{x: 14, y: (sy(0) + sy(1)) / 2, 'text-anchor': 'middle', transform: `rotate(-90 14 ${{(sy(0) + sy(1)) / 2}})`}}, plot).textContent = 'KS値 D';
  const shown = DATA.points.filter(p => state.methods.has(p.method) && (!state.top || p.top === state.top));
  for (const p of shown) {{
    const x = sx(p.x), y = sy(p.d), color = `var(--m${{p.method}})`;
    const mark = p.flag
      ? el('path', {{d: `M${{x}} ${{y - 6}} L${{x + 6}} ${{y}} L${{x}} ${{y + 6}} L${{x - 6}} ${{y}} Z`, fill: 'var(--surface-1)', stroke: color, 'stroke-width': 2}}, plot)
      : el('circle', {{cx: x, cy: y, r: 5, fill: color, stroke: 'var(--surface-1)', 'stroke-width': 2}}, plot);
    const hit = el('circle', {{cx: x, cy: y, r: 10, fill: 'transparent'}}, plot);
    hit.addEventListener('mousemove', e => {{
      tip.style.display = 'block'; tip.style.left = e.clientX + 14 + 'px'; tip.style.top = e.clientY + 14 + 'px';
      tip.innerHTML = `<b>${{p.prefix}}</b>（${{DATA.methods[p.method]}}）<br>D = ${{fmt(p.d, 4)}} / n = ${{p.n.toLocaleString()}}<br>` +
        `最多クラス ${{p.top}}: ${{fmt(p.x * 100, 1)}}%（主なクラス ${{p.dominant}}）<br>最多キー ${{p.key || '—'}}: ${{p.keyShare === null ? '—' : fmt(p.keyShare * 100, 1) + '%'}}<br>` +
        `server ${{fmt(p.server)}} / client ${{fmt(p.client)}} / 1パケット ${{p.single === null ? '—' : fmt(p.single)}}${{p.flag ? '<br>◇ 多数のポートへのSYN' : ''}}`;
    }});
    hit.addEventListener('mouseleave', () => {{ tip.style.display = 'none'; }});
  }}
  document.querySelector('#table tbody').innerHTML = shown.slice().sort((a, b) => b.d - a.d).map(p =>
    `<tr><td>${{DATA.methods[p.method]}}</td><td>${{p.prefix}}</td><td>${{fmt(p.d, 4)}}</td><td>${{fmt(p.x * 100, 1)}}%</td><td>${{p.top}}</td>` +
    `<td>${{p.dominant}}</td><td>${{p.n.toLocaleString()}}</td><td>${{p.key || '—'}}</td><td>${{p.keyShare === null ? '—' : fmt(p.keyShare * 100, 1) + '%'}}</td>` +
    `<td>${{p.single === null ? '—' : fmt(p.single)}}</td><td>${{p.flag ? '◇' : ''}}</td></tr>`).join('');
}}
const figureSelect = document.getElementById('figure');
function showFigure() {{ document.querySelectorAll('img[data-figure]').forEach(i => {{ i.hidden = i.dataset.figure !== figureSelect.value; }}); }}
figureSelect.addEventListener('change', showFigure);
showFigure(); draw();
</script></div></body></html>
'''
    target.write_text(html, encoding='utf-8')


def render_all(inputs: list[Path], output: Path, *, font: str | None = None, font_file: Path | None = None,
               dpi: int = 300) -> Path:
    bundles = [load_bundle(path) for path in inputs]
    _check_inputs(bundles)
    target = Path(output).expanduser()
    if target.exists() or target.is_symlink():
        raise FileExistsError(f'output already exists and will not be overwritten: {target}')
    target = target.resolve()
    if not target.parent.is_dir():
        raise FileNotFoundError(f'parent directory does not exist: {target.parent}')
    family = resolve_font(font, font_file)
    with tempfile.TemporaryDirectory(prefix='.traffic-class-figures-', dir=target.parent) as temporary:
        work = Path(temporary) / 'figures'
        work.mkdir()
        images: dict[str, dict[str, Path]] = {}
        for bundle in bundles:
            method = bundle['summary']['selection_method']
            images[f'heatmap_{method}'] = save(heatmap(bundle, family), family, work / f'heatmap_{method}',
                                               f'Traffic classes heatmap ({method})', dpi)
            images[f'stacked_{method}'] = save(stacked(bundle, family), family, work / f'stacked_{method}',
                                               f'Traffic classes stacked bars ({method})', dpi)
        write_dashboard(bundles, images, work / 'dashboard.html')
        (work / 'figures.json').write_text(json.dumps({
            'inputs': [{'path': str(b['path']), 'summary_sha256': b['summary_sha256'],
                        'selection_method': b['summary']['selection_method']} for b in bundles],
            'font': family, 'dpi': dpi,
            'files': {name: {'sha256': sha256_file(work / name)}
                      for name in sorted(p.name for p in work.iterdir())},
        }, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        os.rename(work, target)
    return target


__all__ = ['render_all', 'row_label']
