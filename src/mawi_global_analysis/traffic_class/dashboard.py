"""Render every traffic-class figure and one self-contained scatter dashboard.

The dashboard draws its scatter in the browser from the exact values embedded
as JSON. Both axes are chosen from :data:`AXES` (KS distance D, x*, flows,
packets, bytes and the flow share of the prefix's most frequent class); it opens
on y = D, x = top-class share. Count axes are logarithmic. Color = selection
method (up to five validated inputs), shape = the many-ports-SYN
marker. Filters, a hover tooltip and a table of the visible points are included;
the paper figures are embedded as PNGs.
"""
from __future__ import annotations

import base64
from html import escape
import json
import os
from pathlib import Path
import tempfile
from urllib.parse import quote

from mawi_global_analysis.flow_size_ks.analysis import OVERALL
from mawi_global_analysis.flow_size_ks.figure import resolve_font
from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.port_composition.analysis import SCHEMA as LEGACY_COMPOSITION_SCHEMA

from .analysis import load_bundle
from .figure import CATEGORICAL, class_colors, heatmap, row_label, save, stacked
from .port_details import browser_integer, build_port_details, script_json

METHOD_COLORS = {'light': (*CATEGORICAL[:3], '#6a4ce2', '#bb195e'), 'dark': ('#338ced', '#e76624', '#00a888', '#b29cff', '#ff80b5')}
METHOD_LABELS = {'volume': '通信量基準', 'flow_count': 'フロー数基準',
                 'top24_flow': 'フロー数上位 /24', 'top24_packet': 'パケット数上位 /24',
                 'top24_byte': 'バイト数上位 /24'}
_OVERALL_KEYS = ('flows', 'packets', 'bytes', 'dominant_class', 'top_class', 'top_class_flow_share')
# Scatter axes: key in each embedded point, label, scale. Linear axes span [0, 1];
# log axes span the decades of all points (every value is a positive integer).
# x* is undefined when D = 0, so such points are left out while x* is an axis.
AXES = (
    {'key': 'd', 'label': 'KS値 D', 'scale': 'linear', 'format': 'fixed'},
    {'key': 'x', 'label': '最多クラスのフロー数の割合', 'scale': 'linear', 'format': 'percent'},
    {'key': 'xStar', 'label': 'x*（Dが最大となるフローサイズ）', 'scale': 'log', 'format': 'integer'},
    {'key': 'n', 'label': 'フロー数', 'scale': 'log', 'format': 'integer'},
    {'key': 'packets', 'label': 'パケット数', 'scale': 'log', 'format': 'integer'},
    {'key': 'bytes', 'label': 'バイト数', 'scale': 'log', 'format': 'integer'},
)
DEFAULT_AXES = {'x': 'x', 'y': 'd'}

_PORT_DETAIL_SECTION = """<section id="port-details" aria-labelledby="port-detail-heading">
<h2 id="port-detail-heading">通信クラス・ポート詳細分析</h2>
<div class="filters">
<label>Prefix選定方法 <select id="port-method"></select></label>
<label>対象Prefix <select id="port-prefix"></select></label>
<label>集計指標 <select id="port-metric">
<option value="0">フロー数</option><option value="1">パケット数</option><option value="2">バイト数</option>
</select></label>
</div>
<div class="filters">
<label>ポート・プロトコル・サービス名で検索 <input id="port-search" type="search" placeholder="例: tcp 443"></label>
<button id="port-export" type="button">対象の全件をCSV出力</button>
</div>
<p class="note">IANA登録名はポート番号に対する登録情報です。観測通信のアプリケーションは特定できません。</p>
<details><summary>IANA登録簿の出典</summary><p class="note" id="port-source"></p></details>
<div id="port-results"></div>
</section>"""


def _check_inputs(bundles: list[dict]) -> None:
    if not 1 <= len(bundles) <= len(METHOD_COLORS['light']):
        raise ValueError('render takes one to five traffic-class bundles (one color per selection method)')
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
        if s.get('port_composition_schema', LEGACY_COMPOSITION_SCHEMA) != first.get(
                'port_composition_schema', LEGACY_COMPOSITION_SCHEMA):
            raise ValueError('all bundles must use the same port composition schema')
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
            distance = float(row['ks_distance'])
            points.append({
                'method': index, 'prefix': row['prefix'], 'd': distance,
                'x': float(row['top_class_flow_share']), 'top': row['top_class'],
                'dominant': row['dominant_class'], 'n': browser_integer(int(row['flows'])),
                'packets': browser_integer(int(row['packets'])), 'bytes': browser_integer(int(row['bytes'])),
                'xStar': browser_integer(int(row['x_star'])) if distance > 0 else None,
                'flag': row['many_ports_syn'] == 'True', 'key': row['top_key'],
                'keyShare': float(row['top_key_flow_share']) if row['top_key_flow_share'] else None,
                'server': row['server_flow_share'], 'client': row['client_flow_share'],
                'single': float(row['single_packet_share']) if row['single_packet_share'] else None,
            })
    return points


def _comparison_table(headings, rows):
    header = ''.join(f'<th scope="col">{escape(str(cell))}</th>' for cell in headings)
    body = ''.join('<tr>' + ''.join(f'<td>{escape(str(cell))}</td>' for cell in row) + '</tr>' for row in rows)
    return f'<div class="port-table-scroll"><table><thead><tr>{header}</tr></thead><tbody>{body}</tbody></table></div>'


def _comparison_section(comparison):
    def percent(value):
        return '—' if value is None else f'{value:.2%}'

    panels = []
    unknown = comparison['undetermined']
    before_bases, after_bases = (comparison['by_rule_basis'][side] for side in ('before', 'after'))
    for metric, label in (('flows', 'フロー数'), ('packets', 'パケット数'), ('bytes', 'バイト数')):
        k = metric
        changes = (
            ('変更前の undetermined', f"{unknown['before'][k]:,}", percent(unknown['before_overall_share'][k])),
            ('変更後の undetermined', f"{unknown['after'][k]:,}", percent(unknown['after_overall_share'][k])),
            ('undetermined の削減数', f"{unknown['reduction'][k]:,}", '—'),
            ('サービスポートが変化', f"{comparison['service_port_changed'][k]:,}",
             percent(comparison['overall_share']['service_port_changed'][k])),
            ('通信クラスが変化', f"{comparison['class_changed'][k]:,}",
             percent(comparison['overall_share']['class_changed'][k])),
            ('ポートまたはクラスが変化', f"{comparison['port_or_class_changed'][k]:,}",
             percent(comparison['overall_share']['port_or_class_changed'][k])),
        )
        bases = ((name, f"{before_bases.get(name, {}).get(k, 0):,}",
                  f"{after_bases.get(name, {}).get(k, 0):,}")
                 for name in dict.fromkeys((*after_bases, *before_bases)))
        destinations = ((name, f'{counts[k]:,}', f"{comparison['undetermined_to_class'][name][k]:,}")
                        for name, counts in comparison['moved_to_class'].items())
        panels.append(
            f'<details{" open" if k == "flows" else ""}><summary>{label}</summary>'
            f'<p class="note">Overall {comparison["overall"][k]:,} / '
            f'undetermined の削減率 {percent(unknown["reduction_rate"][k])}</p>'
            + _comparison_table(('項目', label, 'Overall比'), changes)
            + _comparison_table(('判定根拠', '変更前 B', '変更後 C'), bases)
            + _comparison_table(('移動先クラス', '全クラスから', 'undetermined から'), destinations)
            + '</details>')
    return ('<section id="service-port-comparison"><h2>サービスポート推定規則の比較（Overall）</h2>'
            '<p class="note">B は52件の対応表と旧規則、C は同じ対応表と改善規則です。</p>'
            + ''.join(panels) + '</section>')


def write_dashboard(bundles: list[dict], images: dict[str, dict[str, Path]], target: Path, *,
                    port_details: dict | None = None) -> None:
    methods = [b['summary']['selection_method'] for b in bundles]
    method_labels = [METHOD_LABELS.get(method, method) for method in methods]
    order = bundles[0]['order']
    colors = class_colors(order)
    data = script_json({'methods': methods, 'methodLabels': method_labels, 'axes': AXES, 'defaultAxes': DEFAULT_AXES,
                        'points': _points(bundles)})
    detail_section, detail_scripts = '', ''
    if port_details is not None:
        detail_section = _PORT_DETAIL_SECTION
        comparison = port_details.get('service_port_comparison')
        if comparison is not None:
            detail_section = _comparison_section(comparison) + detail_section
            port_details = {key: value for key, value in port_details.items() if key != 'service_port_comparison'}
        port_details = {**port_details, 'methodLabels': method_labels}
        script = Path(__file__).with_name('port_detail_view.js').read_text(encoding='utf-8')
        detail_scripts = (f'<script id="port-detail-data" type="application/json">{script_json(port_details)}'
                          f'</script>\n<script>\n{script}</script>')
    light, dark = METHOD_COLORS['light'], METHOD_COLORS['dark']
    css_vars = lambda palette: ''.join(f'--m{i}:{c};' for i, c in enumerate(palette))  # noqa: E731
    figures = []
    for method, method_label in zip(methods, method_labels):
        for kind, label in (('stacked', '100%積み上げ横棒'), ('heatmap', 'ヒートマップ')):
            png = images[f'{kind}_{method}']['png']
            encoded = base64.b64encode(png.read_bytes()).decode('ascii')
            figures.append(f'<option value="{escape(kind)}_{escape(method)}">{escape(method_label)}: {label}</option>')
            figures.append(f'<img data-figure="{escape(kind)}_{escape(method)}" hidden alt="{escape(method_label)}の{label}" '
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
td:nth-child(1),td:nth-child(2),td:nth-child(9),td:nth-child(10),td:nth-child(11){{text-align:left}}
button{{font-size:13px}} #skipped{{min-height:1em}}
img{{width:100%;max-width:900px;display:block;margin:12px 0;background:#fff}}
img[hidden]{{display:none}}
#port-details{{margin-top:32px;border-top:1px solid var(--axis)}}
#port-details details{{margin:6px 0;padding:6px 0;border-bottom:1px solid var(--grid)}}
#port-details details details{{margin-left:16px;border-bottom:0}}
#port-details summary{{cursor:pointer}}
#port-details summary span{{margin-left:12px;color:var(--text-secondary);font-variant-numeric:tabular-nums}}
#port-details summary meter{{width:100px;margin-left:12px}}
#port-details h3{{font-size:14px;margin:16px 0 4px}}
#port-source{{overflow-wrap:anywhere}}
.port-table-scroll{{overflow-x:auto}}
#port-details table{{width:100%;margin-bottom:4px;font-variant-numeric:tabular-nums}}
#port-details .port-text{{text-align:left;min-width:6em;white-space:pre-line;overflow-wrap:anywhere}}
#port-details .port-number{{text-align:right;white-space:nowrap}}
.port-pagination{{display:flex;align-items:center;gap:10px;margin:8px 0}}
</style></head><body><div class="viz-root">
<h1>通信クラス構成とKS値（各Prefix）</h1>
<p class="meta">{meta}</p>
<p class="note">各点は1つのPrefix。縦軸と横軸はプルダウンで選べる（初期表示は縦軸 KS値 D、横軸 最多クラスのフロー数の割合）。
KS値 D はOverallとのフローサイズ分布の記述的な距離で、p値ではない。x*・フロー数・パケット数・バイト数は対数軸。
色は選定方法、◇は多数のポートへのSYN（観測パターンであり意図は判定しない）。</p>
<div class="filters" id="filters"></div>
<svg id="plot" viewBox="0 0 820 460" width="100%" role="img" aria-label="選んだ2項目の散布図"></svg>
<p class="note" id="skipped"></p>
<div id="tip"></div>
<h2>表示中の点（縦軸の値の降順）</h2>
<table id="table"><thead><tr><th>選定方法</th><th>Prefix</th><th>D</th><th>x*</th><th>フロー数</th><th>パケット数</th><th>バイト数</th>
<th>最多クラスの割合</th><th>最多クラス</th><th>主なクラス</th><th>最多キー</th><th>最多キーの割合</th><th>1パケットの割合</th><th>◇</th></tr></thead><tbody></tbody></table>
<h2>論文用の図</h2>
<p class="note">クラスの色: {legend}</p>
<select id="figure">{options}</select>
{imgs}
{detail_section}
<script>
const DATA = {data};
const W = 820, H = 460, M = {{l: 64, r: 16, t: 12, b: 44}};
const plot = document.getElementById('plot'), tip = document.getElementById('tip');
const AXES = Object.fromEntries(DATA.axes.map(a => [a.key, a]));
const state = {{methods: new Set(DATA.methods.map((_, i) => i)), top: '', x: DATA.defaultAxes.x, y: DATA.defaultAxes.y}};
const NS = 'http://www.w3.org/2000/svg';
function el(name, attrs, parent) {{ const e = document.createElementNS(NS, name);
  for (const k in attrs) e.setAttribute(k, attrs[k]); parent.appendChild(e); return e; }}
const sx = t => M.l + t * (W - M.l - M.r), sy = t => H - M.b - t * (H - M.t - M.b);
const filters = document.getElementById('filters');
function axisSelect(id, text) {{
  const label = document.createElement('label'), select = document.createElement('select');
  label.append(text + ' '); select.id = id;
  for (const a of DATA.axes) {{ const o = document.createElement('option'); o.value = a.key; o.textContent = a.label; select.appendChild(o); }}
  label.appendChild(select); filters.appendChild(label); return select;
}}
const axisY = axisSelect('axis-y', '縦軸'), axisX = axisSelect('axis-x', '横軸');
axisY.value = state.y; axisX.value = state.x;
const swapButton = document.createElement('button');
swapButton.type = 'button'; swapButton.textContent = '縦横を入れ替え';
swapButton.addEventListener('click', () => {{ [state.x, state.y] = [state.y, state.x]; axisX.value = state.x; axisY.value = state.y; draw(); }});
filters.appendChild(swapButton);
DATA.methodLabels.forEach((m, i) => {{
  const label = document.createElement('label');
  label.innerHTML = `<input type="checkbox" checked data-m="${{i}}"><span class="dot" style="background:var(--m${{i}})"></span>`;
  label.append(m);
  filters.appendChild(label);
}});
const sel = document.createElement('label');
sel.innerHTML = '最多クラス <select id="top"><option value="">すべて</option>{class_options}</select>';
filters.appendChild(sel);
filters.addEventListener('change', e => {{
  if (e.target.dataset.m !== undefined) e.target.checked ? state.methods.add(+e.target.dataset.m) : state.methods.delete(+e.target.dataset.m);
  if (e.target.id === 'top') state.top = e.target.value;
  if (e.target.id === 'axis-x') state.x = e.target.value;
  if (e.target.id === 'axis-y') state.y = e.target.value;
  draw();
}});
function fmt(v, d = 3) {{ return v === null || v === '' ? '—' : (+v).toFixed(d); }}
const fmtCount = v => BigInt(v).toLocaleString();
const escapeText = v => String(v).replace(/[&<>]/g, c => ({{'&': '&amp;', '<': '&lt;', '>': '&gt;'}})[c]);
function fmtValue(a, v) {{
  if (v === null || v === undefined) return '—';
  if (a.format === 'percent') return (v * 100).toFixed(1) + '%';
  if (a.format === 'fixed') return v.toFixed(4);
  return fmtCount(v);
}}
function compareAxis(a, b, axis) {{
  const first = a[axis.key], second = b[axis.key];
  if (axis.format !== 'integer') return second - first;
  return BigInt(second) > BigInt(first) ? 1 : BigInt(second) < BigInt(first) ? -1 : 0;
}}
const usable = (p, a) => p[a.key] !== null && p[a.key] !== undefined && (a.scale !== 'log' || p[a.key] > 0);
// Returns {{to: value -> [0, 1], ticks: [value], label(parent, value)}}. Log axes cover whole decades of
// every point of every method, so the axis does not move when filters change. PAD keeps marks at the
// ends of the range off the axis lines.
const PAD = 0.03, inner = t => PAD + (1 - 2 * PAD) * t;
function scale(a) {{
  if (a.scale !== 'log') return {{
    to: v => inner(v), ticks: [0, 0.25, 0.5, 0.75, 1],
    label: (t, v) => {{ t.textContent = a.format === 'percent' ? Math.round(v * 100) + '%' : v.toFixed(2); }},
  }};
  const values = DATA.points.filter(p => usable(p, a)).map(p => Math.log10(p[a.key]));
  let k0 = values.length ? Math.floor(Math.min(...values)) : 0, k1 = values.length ? Math.ceil(Math.max(...values)) : 1;
  if (k1 === k0) k1 += 1;
  // At most 7 labelled decades; the range is widened so that both ends carry a label.
  const stride = Math.max(1, Math.ceil((k1 - k0 + 1) / 7)), ticks = [];
  k1 = k0 + stride * Math.ceil((k1 - k0) / stride);
  for (let k = k0; k <= k1; k += stride) ticks.push(10 ** k);
  return {{
    to: v => inner((Math.log10(v) - k0) / (k1 - k0)), ticks,
    label: (t, v) => {{ const k = Math.round(Math.log10(v));
      if (k === 0) {{ t.textContent = '1'; return; }}
      t.textContent = '10'; el('tspan', {{dy: -5, 'font-size': 8}}, t).textContent = k; }},
  }};
}}
function draw() {{
  plot.innerHTML = '';
  const ax = AXES[state.x], ay = AXES[state.y], scX = scale(ax), scY = scale(ay);
  for (const v of scY.ticks) {{
    el('line', {{x1: sx(0), x2: sx(1), y1: sy(scY.to(v)), y2: sy(scY.to(v)), stroke: 'var(--grid)', 'stroke-width': 1}}, plot);
    scY.label(el('text', {{x: M.l - 8, y: sy(scY.to(v)) + 4, 'text-anchor': 'end'}}, plot), v);
  }}
  for (const v of scX.ticks) {{
    el('line', {{x1: sx(scX.to(v)), x2: sx(scX.to(v)), y1: sy(0), y2: sy(1), stroke: 'var(--grid)', 'stroke-width': 1}}, plot);
    scX.label(el('text', {{x: sx(scX.to(v)), y: H - M.b + 16, 'text-anchor': 'middle'}}, plot), v);
  }}
  el('line', {{x1: sx(0), x2: sx(1), y1: sy(0), y2: sy(0), stroke: 'var(--axis)'}}, plot);
  el('line', {{x1: sx(0), x2: sx(0), y1: sy(0), y2: sy(1), stroke: 'var(--axis)'}}, plot);
  const title = a => a.label + (a.scale === 'log' ? '（対数軸）' : '');
  el('text', {{x: (sx(0) + sx(1)) / 2, y: H - 6, 'text-anchor': 'middle'}}, plot).textContent = title(ax);
  el('text', {{x: 14, y: (sy(0) + sy(1)) / 2, 'text-anchor': 'middle', transform: `rotate(-90 14 ${{(sy(0) + sy(1)) / 2}})`}}, plot).textContent = title(ay);
  const filtered = DATA.points.filter(p => state.methods.has(p.method) && (!state.top || p.top === state.top));
  const shown = filtered.filter(p => usable(p, ax) && usable(p, ay));
  const missing = filtered.length - shown.length;
  document.getElementById('skipped').textContent = missing
    ? `選んだ軸の値がない ${{missing}} 点は描いていません（x* は D=0 のとき定義されません）。` : '';
  // Identical native Prefixes can be selected by several methods.
  const groups = new Map();
  for (const p of shown) {{
    const key = [p.prefix, p[ax.key], p[ay.key]].join('|');
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(p);
  }}
  for (const group of groups.values()) {{
    const p = group[0], x = sx(scX.to(p[ax.key])), y = sy(scY.to(p[ay.key]));
    group.forEach((point, i) => {{
      const color = `var(--m${{point.method}})`, r = (p.flag ? 6 : 5) + 2 * (group.length - i - 1);
      if (p.flag)
        el('path', {{d: `M${{x}} ${{y - r}} L${{x + r}} ${{y}} L${{x}} ${{y + r}} L${{x - r}} ${{y}} Z`,
          fill: 'var(--surface-1)', stroke: color, 'stroke-width': 2}}, plot);
      else el('circle', {{cx: x, cy: y, r, fill: color, stroke: 'var(--surface-1)', 'stroke-width': 1}}, plot);
    }});
    const labels = group.map(point => DATA.methodLabels[point.method]).join('、');
    const hit = el('circle', {{cx: x, cy: y, r: Math.max(10, 5 + 2 * group.length), fill: 'transparent'}}, plot);
    hit.addEventListener('mousemove', e => {{
      tip.style.display = 'block'; tip.style.left = e.clientX + 14 + 'px'; tip.style.top = e.clientY + 14 + 'px';
      tip.innerHTML = `<b>${{escapeText(p.prefix)}}</b>（${{escapeText(labels)}}）<br>D = ${{fmt(p.d, 4)}} / x* = ${{fmtValue(AXES.xStar, p.xStar)}}<br>` +
        `フロー ${{fmtCount(p.n)}} / パケット ${{fmtCount(p.packets)}} / バイト ${{fmtCount(p.bytes)}}<br>` +
        `最多クラス ${{escapeText(p.top)}}: ${{fmt(p.x * 100, 1)}}%（主なクラス ${{escapeText(p.dominant)}}）<br>最多キー ${{escapeText(p.key || '—')}}: ${{p.keyShare === null ? '—' : fmt(p.keyShare * 100, 1) + '%'}}<br>` +
        `server ${{fmt(p.server)}} / client ${{fmt(p.client)}} / 1パケット ${{p.single === null ? '—' : fmt(p.single)}}${{p.flag ? '<br>◇ 多数のポートへのSYN' : ''}}`;
    }});
    hit.addEventListener('mouseleave', () => {{ tip.style.display = 'none'; }});
  }}
  document.querySelector('#table tbody').innerHTML = shown.slice().sort((a, b) => compareAxis(a, b, ay) || b.d - a.d).map(p =>
    `<tr><td>${{escapeText(DATA.methodLabels[p.method])}}</td><td>${{escapeText(p.prefix)}}</td><td>${{fmt(p.d, 4)}}</td><td>${{fmtValue(AXES.xStar, p.xStar)}}</td>` +
    `<td>${{fmtCount(p.n)}}</td><td>${{fmtCount(p.packets)}}</td><td>${{fmtCount(p.bytes)}}</td><td>${{fmt(p.x * 100, 1)}}%</td>` +
    `<td>${{escapeText(p.top)}}</td><td>${{escapeText(p.dominant)}}</td><td>${{escapeText(p.key || '—')}}</td><td>${{p.keyShare === null ? '—' : fmt(p.keyShare * 100, 1) + '%'}}</td>` +
    `<td>${{p.single === null ? '—' : fmt(p.single)}}</td><td>${{p.flag ? '◇' : ''}}</td></tr>`).join('');
}}
const figureSelect = document.getElementById('figure');
function showFigure() {{ document.querySelectorAll('img[data-figure]').forEach(i => {{ i.hidden = i.dataset.figure !== figureSelect.value; }}); }}
figureSelect.addEventListener('change', showFigure);
showFigure(); draw();
</script>
{detail_scripts}
</div></body></html>
'''
    target.write_text(html, encoding='utf-8')


def render_all(inputs: list[Path], output: Path, *, font: str | None = None, font_file: Path | None = None,
               dpi: int = 300, compositions: list[Path] | None = None,
               iana_registry: Path | None = None, undetermined_audit: Path | None = None) -> Path:
    bundles = [load_bundle(path) for path in inputs]
    _check_inputs(bundles)
    target = Path(output).expanduser()
    if target.exists() or target.is_symlink():
        raise FileExistsError(f'output already exists and will not be overwritten: {target}')
    target = target.resolve()
    if not target.parent.is_dir():
        raise FileNotFoundError(f'parent directory does not exist: {target.parent}')
    details, details_provenance = None, {}
    if compositions is not None:
        details, provenance = build_port_details(bundles, compositions, iana_registry,
                                                 undetermined_audit=undetermined_audit)
        details.update(dataset=bundles[0]['summary']['dataset_id'], methods=[
            b['summary']['selection_method'] for b in bundles], registry=provenance['iana_registry'])
        if undetermined_audit is not None:
            from .undetermined import PAIRS_CSV

            pairs = undetermined_audit.expanduser().resolve() / PAIRS_CSV
            details['undetermined']['pairs_csv'] = quote(os.path.relpath(pairs, start=target))
        details_provenance['port_details'] = provenance
    elif undetermined_audit is not None:
        raise ValueError('--undetermined-audit requires --composition')
    elif iana_registry is not None:
        raise ValueError('--iana-registry requires --composition')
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
        write_dashboard(bundles, images, work / 'dashboard.html', port_details=details)
        (work / 'figures.json').write_text(json.dumps({
            'inputs': [{'path': str(b['path']), 'summary_sha256': b['summary_sha256'],
                        'selection_method': b['summary']['selection_method']} for b in bundles],
            'font': family, 'dpi': dpi,
            **details_provenance,
            'files': {name: {'sha256': sha256_file(work / name)}
                      for name in sorted(p.name for p in work.iterdir())},
        }, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        os.rename(work, target)
    return target


__all__ = ['render_all', 'row_label']
