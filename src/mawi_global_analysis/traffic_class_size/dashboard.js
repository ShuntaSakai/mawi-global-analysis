'use strict';

const get = id => document.getElementById(id);
const data = JSON.parse(get('phase2-data').textContent);
const methods = new Map(data.methods.map(method => [method.name, method]));
const entries = data.methods.flatMap(method => method.prefixes.map(row => ({method, row})));
const classIndex = new Map(data.classes.map(({name}, index) => [name, index]));
const visibleMethods = new Set(methods.keys());
const names = {original: 'D original', adjusted: 'D adjusted', composition: 'D composition'};
const palette = {original: '#65778a', adjusted: '#ba4a23', prefix: '#236fb3'};
const prefixSelect = get('selection-prefix');
const methodSelect = get('selection-method');
const classSelect = get('selection-class');
const prefixSearch = get('prefix-search');
const tableBody = get('ks-table').tBodies[0];
let activeMethod = methods.get(data.initial.method);
let activePrefix = activeMethod.prefixes.find(row => row.prefix === data.initial.prefix);
let activeClass = classIndex.get(data.initial.trafficClass);
let sortKey = null;
let direction = 1;
let currentClassSeries;
let currentAdjustedSeries;

function element(tag, text, attrs = {}) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  for (const [name, value] of Object.entries(attrs)) node.setAttribute(name, value);
  return node;
}

function svgElement(tag, attrs, text) {
  const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [name, value] of Object.entries(attrs)) node.setAttribute(name, value);
  if (text !== undefined) node.textContent = text;
  return node;
}

function rowCells(parent, cells) {
  const row = element('tr');
  for (const value of cells) row.append(typeof value === 'object' ? value : element('td', value));
  parent.append(row);
  return row;
}

const empty = value => value === null || value === '' || value === undefined;
const number = value => empty(value) ? '—' : String(Number(Number(value).toPrecision(6)));
const integer = value => BigInt(value).toLocaleString('en-US');
const percent = value => empty(value) ? '—' : `${number(Number(value) * 100)}%`;
const bigCompare = (a, b) => a < b ? -1 : a > b ? 1 : 0;

function rational(text) {
  const [n, d = '1'] = text.split('/');
  return [BigInt(n), BigInt(d)];
}

function signed(value, exact) {
  if (empty(value)) return '—';
  const shown = Number(value) === 0 && exact && exact !== '0' ? exact : number(value);
  const sign = exact ? bigCompare(rational(exact)[0], 0n) : Math.sign(Number(value));
  return `${sign > 0 ? '+' : ''}${shown}`;
}

function ratio(n, d) {
  if (n === 0n) return 0;
  const denominator = Number(d);
  if (Number.isFinite(denominator)) return Number(n) / denominator;
  // Plotting only. Keep an exponent if a synthetic count exceeds binary64.
  const sign = n < 0n ? -1 : 1;
  const leading = value => {
    const text = value.toString();
    const digits = text.slice(0, 16);
    return [Number(digits), text.length - digits.length];
  };
  const [a, ae] = leading(n * BigInt(sign));
  const [b, be] = leading(d);
  return sign * a / b * 10 ** (ae - be);
}

function mergeFrequencies(classes) {
  const merged = new Map();
  for (const frequencies of classes) {
    for (const [size, count] of frequencies) {
      const x = BigInt(size);
      merged.set(x, (merged.get(x) ?? 0n) + BigInt(count));
    }
  }
  return [...merged].sort(([a], [b]) => bigCompare(a, b));
}

function cdf(frequencies) {
  const total = frequencies.reduce((sum, [, count]) => sum + BigInt(count), 0n);
  let cumulative = 0n;
  return frequencies.map(([size, count]) => {
    cumulative += BigInt(count);
    return [BigInt(size), ratio(cumulative, total)];
  });
}

function cumulativeAt(points, value) {
  const target = BigInt(value);
  let lower = 0, upper = points.length;
  while (lower < upper) {
    const middle = Math.floor((lower + upper) / 2);
    if (points[middle][0] <= target) lower = middle + 1;
    else upper = middle;
  }
  return lower > 0 ? points[lower - 1][1] : 0;
}

function chartFrame(svg) {
  const width = svg.clientWidth, height = svg.clientHeight;
  svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
  svg.replaceChildren();
  return {width, height};
}

function axes(svg, {left, right, top, bottom}, xTicks, xLabel, yLabel) {
  for (const [position, text] of xTicks) {
    svg.append(svgElement('line', {x1: position, x2: position, y1: top, y2: bottom, class: 'grid'}),
               svgElement('text', {x: position, y: bottom + 16, 'text-anchor': 'middle'}, text));
  }
  for (let tenth = 0; tenth <= 10; tenth += 2) {
    const y = bottom - tenth / 10 * (bottom - top);
    svg.append(svgElement('line', {x1: left, x2: right, y1: y, y2: y, class: 'grid'}),
               svgElement('text', {x: left - 7, y: y + 4, 'text-anchor': 'end'}, (tenth / 10).toFixed(1)));
  }
  const yMid = (top + bottom) / 2;
  svg.append(svgElement('path', {d: `M${left},${top}V${bottom}H${right}`, fill: 'none', class: 'axis'}),
             svgElement('text', {x: (left + right) / 2, y: bottom + 34,
               'text-anchor': 'middle', class: 'axis-title'}, xLabel),
             svgElement('text', {x: 13, y: yMid, transform: `rotate(-90 13 ${yMid})`,
               'text-anchor': 'middle', class: 'axis-title'}, yLabel));
}

function drawCdf(svg, series, gap) {
  const {width, height} = chartFrame(svg);
  if (width < 90) return;
  const box = {left: 50, right: width - 19, top: 13, bottom: height - 42};
  const visible = series.filter(s => s.points.length);
  const hi = Math.max(1, ...visible.map(s => Number(s.points.at(-1)[0]))) * 1.15;
  const logMin = Math.log10(.8), logMax = Math.log10(hi);
  const x = size => box.left + (Math.log10(Number(size)) - logMin) / (logMax - logMin) * (box.right - box.left);
  const y = p => box.bottom - p * (box.bottom - box.top);
  const xTicks = [];
  const exponentStep = Math.max(1, Math.ceil(logMax / Math.max(1, Math.floor((width - 70) / 65))));
  for (let power = 0; power <= logMax; power += exponentStep) {
    const value = 10 ** power;
    xTicks.push([x(value), power < 4 ? String(value) : `1e${power}`]);
  }
  axes(svg, box, xTicks, 'Flow size (packets, log scale)', 'CDF');
  for (const layer of visible) {
    const parts = [`M${box.left},${box.bottom}`];
    for (const [size, probability] of layer.points) parts.push(`H${x(size).toFixed(3)}V${y(probability).toFixed(3)}`);
    parts.push(`H${box.right}`);
    svg.append(svgElement('path', {d: parts.join(''), fill: 'none', stroke: layer.color,
      'stroke-width': layer.width ?? 2, 'stroke-dasharray': layer.dash || 'none', 'data-series': layer.label}));
  }
  if (!visible.length) {
    svg.append(svgElement('text', {x: width / 2, y: height / 2, 'text-anchor': 'middle'}, 'No observed flows'));
  }
  if (gap) {
    const xPos = x(gap.x);
    const [a, b] = gap.series.map(layer => y(cumulativeAt(layer.points, gap.x)));
    const marker = svgElement('g', {'data-x': gap.x});
    marker.append(svgElement('path', {d: `M${xPos},${Math.max(a,b)}V${box.bottom}`, stroke: '#8e6478', 'stroke-dasharray': '3 4'}),
                  svgElement('path', {d: `M${xPos - 5},${a}h10 M${xPos},${a}V${b} M${xPos - 5},${b}h10`,
                    fill: 'none', stroke: '#7d305a', 'stroke-width': 2.4}),
                  svgElement('title', {}, `Maximum gap at ${integer(gap.x)} packets`));
    svg.append(marker);
  }
}

function lineLegend(target, layers) {
  target.replaceChildren(...layers.map(layer => {
    const item = element('span');
    const key = element('i', '', {class: 'line-key'});
    key.style.borderColor = layer.color;
    key.style.borderTopStyle = layer.dash === '2 4' ? 'dotted' : layer.dash ? 'dashed' : 'solid';
    item.append(key, layer.label);
    return item;
  }));
}

const overallPooled = cdf(mergeFrequencies(data.overall.frequencies));
const overallCount = data.overall.classes.reduce((sum, row) => sum + BigInt(row.flows), 0n);

function renderComposition() {
  const bars = get('composition-bars'), table = get('composition-rows');
  bars.replaceChildren();
  table.replaceChildren();
  for (const [label, rows] of [['Overall', data.overall.classes], [activePrefix.prefix, activePrefix.classes]]) {
    const bar = element('div', undefined, {class: 'bar', role: 'group', 'aria-label': `${label} flow-count shares`});
    for (const [index, row] of rows.entries()) {
      if (Number(row.share) <= 0) continue;
      const c = data.classes[index];
      const text = `${c.name} · ${percent(row.share)} · ${integer(row.flows)} flows`;
      const segment = element('span', undefined, {title: text, 'aria-label': text});
      segment.style.cssText = `background:${c.color};flex:${Number(row.share)} 0 0`;
      bar.append(segment);
    }
    if (!bar.childElementCount) bar.append(element('span', '0 flows', {class: 'bar-empty'}));
    bars.append(element('strong', label), bar);
  }
  const prefixTotal = BigInt(activePrefix.flows);
  for (const [index, c] of data.classes.entries()) {
    const overall = data.overall.classes[index], prefix = activePrefix.classes[index];
    const numerator = BigInt(prefix.flows) * overallCount - BigInt(overall.flows) * prefixTotal;
    const pp = prefixTotal ? signed(100 * ratio(numerator, overallCount * prefixTotal)) : '—';
    rowCells(table, [c.name, integer(overall.flows), percent(overall.share), integer(prefix.flows), percent(prefix.share), pp]);
  }
}

function paintClass() {
  const ks = activePrefix.classes[activeClass];
  const marker = !empty(ks.ks) && Number(ks.ks) > 0 ? {x: ks.x, series: currentClassSeries} : null;
  drawCdf(get('class-chart'), currentClassSeries, marker);
}

function renderClass() {
  const cls = data.classes[activeClass];
  const overall = data.overall.classes[activeClass], prefix = activePrefix.classes[activeClass];
  currentClassSeries = [
    {label: 'Overall', color: palette.original, dash: '2 4', points: cdf(data.overall.frequencies[activeClass])},
    {label: 'Prefix', color: cls.name === 'undetermined' ? '#535c67' : cls.color,
      points: cdf(activePrefix.frequencies[activeClass]), width: 2.5},
  ];
  get('class-status').textContent = `${cls.name} · ${activePrefix.prefix}` +
    (BigInt(prefix.flows) === 0n ? ' · 0 Prefix flows' : '');
  const table = get('class-rows');
  table.replaceChildren();
  for (const [label, field, format] of [
    ['Flows', 'flows', integer], ['Share of all flows', 'share', percent], ['Mean (packets)', 'mean', number],
    ['Median (packets)', 'median', number], ['1-packet flow rate', 'single', percent], ['≤3-packet flow rate', 'short', percent],
  ]) rowCells(table, [label, format(overall[field]), format(prefix[field])]);
  rowCells(table, ['Class KS distance', '—', number(prefix.ks)]);
  rowCells(table, ['x* (packets)', '—', empty(prefix.x) ? '—' : integer(prefix.x)]);
  lineLegend(get('class-legend'), currentClassSeries);
  paintClass();
}

function paintAdjusted() {
  const type = get('adjusted-marker').value;
  const mark = activePrefix.distances[type];
  const [original, adjusted, prefix] = currentAdjustedSeries;
  const pairs = {original: [original, prefix], adjusted: [adjusted, prefix], composition: [original, adjusted]};
  drawCdf(get('adjusted-chart'), currentAdjustedSeries,
    mark && rational(mark.exact)[0] > 0n ? {x: mark.x, series: pairs[type]} : null);
}

function renderAdjusted() {
  const support = new Set();
  activePrefix.frequencies.forEach((freq, i) => {
    if (freq.length) for (const [size] of data.overall.frequencies[i]) support.add(BigInt(size));
  });
  const adjusted = [...support].sort(bigCompare).map((x, index) => [x, activePrefix.adjusted[index]]);
  currentAdjustedSeries = [
    {label: 'Overall', color: palette.original, dash: '2 4', points: overallPooled},
    {label: 'Adjusted Overall', color: palette.adjusted, dash: '7 4', points: adjusted},
    {label: 'Prefix', color: palette.prefix, points: cdf(mergeFrequencies(activePrefix.frequencies)), width: 2.5},
  ];
  get('adjusted-status').textContent = `${activePrefix.prefix} · ${integer(activePrefix.flows)} flows` +
    (adjusted.length ? '' : ' · Prefix and adjusted CDFs undefined');
  const table = get('adjusted-rows');
  table.replaceChildren();
  for (const [type, label] of Object.entries(names)) {
    const d = activePrefix.distances[type];
    rowCells(table, [label, number(d?.value), d ? integer(d.x) : '—']);
  }
  const delta = element('td', signed(activePrefix.delta, activePrefix.exactDelta));
  if (activePrefix.exactDelta) {
    const n = rational(activePrefix.exactDelta)[0];
    if (n) delta.className = n > 0n ? 'positive' : 'negative';
  }
  rowCells(table, ['Delta D', delta, '—']);
  lineLegend(get('adjusted-legend'), currentAdjustedSeries);
  paintAdjusted();
}

function entryLabel({method, row}) {
  const {original, adjusted, composition} = row.distances;
  return `${method.label} · ${row.prefix} · ${integer(row.flows)} flows\n` +
    `D original ${number(original.value)} · D adjusted ${number(adjusted.value)} · ` +
    `D composition ${number(composition.value)} · Delta D ${signed(row.delta, row.exactDelta)}`;
}

function choosePoint(group) {
  if (group.length === 1) {
    selectPrefix(group[0].method, group[0].row);
    return;
  }
  const choices = get('point-choices');
  choices.replaceChildren(element('h3', `${group.length} Prefixes at this point`));
  for (const entry of group) {
    const button = element('button', entryLabel(entry).replace('\n', ' · '), {type: 'button'});
    button.addEventListener('click', () => selectPrefix(entry.method, entry.row));
    choices.append(button);
  }
  choices.querySelector('button').focus();
}

function drawScatter() {
  const svg = get('scatter-chart'), tooltip = get('scatter-tooltip');
  tooltip.hidden = true;
  const {width, height} = chartFrame(svg);
  if (width < 90) return;
  const span = Math.min(width - 75, height - 60);
  const box = {left: Math.max(50, (width - span) / 2), top: 12, bottom: 12 + span};
  box.right = box.left + span;
  const x = n => box.left + span * n;
  const y = n => box.bottom - span * n;
  axes(svg, box, Array.from({length: 6}, (_, i) => [x(i / 5), (i / 5).toFixed(1)]), 'D original', 'D adjusted');
  svg.append(svgElement('line', {x1: x(0), x2: x(1), y1: y(0), y2: y(1), stroke: '#8195a7', 'stroke-dasharray': '5 4'}));
  const groups = new Map();
  let count = 0;
  for (const entry of entries) {
    const {method, row} = entry;
    if (!visibleMethods.has(method.name) || !row.distances.original) continue;
    const xy = `${Number(row.distances.original.value)},${Number(row.distances.adjusted.value)}`;
    if (!groups.has(xy)) groups.set(xy, []);
    groups.get(xy).push(entry);
    count++;
  }
  for (const [coordinate, group] of groups) {
    const [a, b] = coordinate.split(',').map(Number);
    const cx = x(a), cy = y(b);
    const selected = group.some(e => e.row === activePrefix && e.method === activeMethod);
    const title = group.map(entryLabel).join('\n\n');
    const point = svgElement('g', {class: 'scatter-point', tabindex: 0, role: 'button',
      'aria-label': group.length > 1 ? `${group.length} Prefixes at D original ${a}, D adjusted ${b}` : title,
      'aria-pressed': selected, 'data-methods': [...new Set(group.map(e => e.method.name))].join(' '),
      'data-count': group.length, 'data-selected': selected});
    const colors = [...new Set(group.map(e => e.method.color))];
    const radius = 4.5 + (colors.length - 1) * 2;
    point.append(svgElement('circle', {cx, cy, r: radius + 4, fill: 'transparent', class: 'target'}));
    colors.forEach((color, i) => point.append(svgElement('circle', {cx, cy, r: radius - i * 2, fill: color})));
    if (selected) point.append(svgElement('circle', {cx, cy, r: radius + 2.5, fill: 'none', stroke: 'var(--ink)', 'stroke-width': 1.8}));
    const show = () => {
      tooltip.textContent = title;
      tooltip.hidden = false;
      tooltip.style.top = `${Math.max(0, Math.min(cy + 12, height - tooltip.offsetHeight))}px`;
      tooltip.style.left = `${Math.max(0, Math.min(cx + 12, width - tooltip.offsetWidth))}px`;
    };
    point.addEventListener('pointerenter', show);
    point.addEventListener('focus', show);
    for (const event of ['pointerleave', 'blur']) point.addEventListener(event, () => { tooltip.hidden = true; });
    point.addEventListener('click', () => {
      tooltip.hidden = true;
      choosePoint(group);
    });
    point.addEventListener('keydown', event => {
      if (event.key === 'Enter' || event.key === ' ') {
        event.preventDefault();
        tooltip.hidden = true;
        choosePoint(group);
      }
    });
    svg.append(point);
  }
  get('scatter-note').textContent = `${count} Prefixes shown` +
    (!visibleMethods.has(activeMethod.name) ? ' · Selected method hidden' :
      (activePrefix.distances.original ? '' : ' · Selected Prefix has no KS distance'));
}

function option(value, label = value) {
  return element('option', label, {value});
}

function refreshPrefixOptions() {
  const query = prefixSearch.value.trim().toLowerCase();
  const matches = activeMethod.prefixes.filter(row => row.prefix.toLowerCase().includes(query));
  const options = matches.map(row => option(row.prefix, `${row.prefix} · n=${integer(row.flows)} · ` +
    `D ${number(row.distances.original?.value)} → ${number(row.distances.adjusted?.value)}`));
  if (!matches.includes(activePrefix)) options.unshift(option(activePrefix.prefix, `${activePrefix.prefix} · selected`));
  prefixSelect.replaceChildren(...options);
  prefixSelect.value = activePrefix.prefix;
  get('selection-note').textContent = `${activeMethod.label} · ${matches.length} of ${activeMethod.prefixes.length} Prefixes` +
    ` · ${integer(activePrefix.flows)} selected flows`;
}

function sortValue(row, key) {
  if (key === 'flows' || key === 'length') return [BigInt(row[key]), 1n];
  const exact = key === 'delta' ? row.exactDelta : row.distances[key]?.exact;
  return exact == null ? null : rational(exact);
}

function compareRows(a, b) {
  const left = sortValue(a.row, sortKey), right = sortValue(b.row, sortKey);
  if (!left || !right) return Number(!left) - Number(!right);
  return direction * bigCompare(left[0] * right[1], right[0] * left[1]);
}

const tableEntries = new Map();
function highlightTable() {
  for (const [entry, tr] of tableEntries) {
    tr.setAttribute('aria-current', String(entry.method === activeMethod && entry.row === activePrefix));
  }
}

function renderTable() {
  const query = get('ks-search').value.trim().toLowerCase(), method = get('ks-method-filter').value;
  const filtered = entries.filter(e => (!method || e.method.name === method) &&
    `${e.method.name} ${e.method.label} ${e.row.prefix}`.toLowerCase().includes(query));
  if (sortKey) filtered.sort(compareRows);
  tableBody.replaceChildren();
  tableEntries.clear();
  for (const entry of filtered) {
    const {method, row} = entry;
    const prefix = element('td');
    prefix.append(element('button', row.prefix, {type: 'button', class: 'row-link', 'aria-label': `Select ${method.name} ${row.prefix}`}));
    const tr = rowCells(tableBody, [method.label, prefix, `/${row.length}`, integer(row.flows),
      number(row.distances.original?.value), number(row.distances.adjusted?.value), number(row.distances.composition?.value),
      signed(row.delta, row.exactDelta)]);
    tr.addEventListener('click', () => selectPrefix(method, row));
    tableEntries.set(entry, tr);
  }
  highlightTable();
  get('ks-table-count').textContent = `${filtered.length} of ${entries.length} Prefixes`;
}

function selectPrefix(method, row, resetSearch = true) {
  activeMethod = method;
  activePrefix = row;
  methodSelect.value = method.name;
  if (resetSearch) prefixSearch.value = '';
  refreshPrefixOptions();
  get('point-choices').replaceChildren();
  renderComposition();
  renderClass();
  renderAdjusted();
  drawScatter();
  highlightTable();
}

function addProvenance() {
  const target = get('provenance');
  const details = element('details');
  details.append(element('summary', 'Canonical run and rule identifiers'), element('pre', JSON.stringify({
    run: data.run, canonical_flows_sha256: data.canonicalFlowsSha256, source_run_manifest_sha256: data.sourceManifestSha256,
    class_rule_sha256: data.classRuleSha256, service_port_rule_sha256: data.serviceRuleSha256,
  }, null, 2)));
  target.append(details);
  for (const method of methods.values()) {
    const info = element('details');
    info.append(element('summary', `Selection provenance · ${method.name}`));
    if (method.selectionReuse) info.append(element('p', 'Uses the Prefix list saved in the KS bundle. See the saved historical and current verification records below.'));
    info.append(element('pre', JSON.stringify({selection_run: method.selectionRun,
      historical_selection: method.selectionHistory, selection_reuse: method.selectionReuse}, null, 2)));
    target.append(info);
  }
}

get('dataset-details').textContent = ` · ${data.run} · ${entries.length} selections · ${data.classes.length} classes`;
for (const c of data.classes) {
  const item = element('span');
  item.append(element('i', '', {class: 'swatch', style: `background:${c.color}`}), c.name);
  get('composition-legend').append(item);
  classSelect.append(option(c.name));
}
classSelect.value = data.initial.trafficClass;
get('ks-method-filter').append(option('', 'All methods'));
for (const method of methods.values()) {
  methodSelect.append(option(method.name, method.label));
  get('ks-method-filter').append(option(method.name, method.label));
  const checkbox = element('input', undefined, {type: 'checkbox', value: method.name, checked: ''});
  checkbox.addEventListener('change', () => {
    if (checkbox.checked) visibleMethods.add(method.name);
    else visibleMethods.delete(method.name);
    get('point-choices').replaceChildren();
    drawScatter();
  });
  const label = element('label');
  label.append(checkbox, element('i', '', {class: 'swatch', style: `background:${method.color}`}), method.label);
  get('scatter-filters').append(label);
}
methodSelect.addEventListener('change', () => {
  const method = methods.get(methodSelect.value);
  const row = method.prefixes.find(row => row.prefix === activePrefix.prefix) ||
    method.prefixes.find(row => BigInt(row.flows) > 0n) || method.prefixes[0];
  selectPrefix(method, row);
});
prefixSearch.addEventListener('input', refreshPrefixOptions);
prefixSelect.addEventListener('change', () => selectPrefix(activeMethod,
  activeMethod.prefixes.find(row => row.prefix === prefixSelect.value), false));
classSelect.addEventListener('change', () => {
  activeClass = classIndex.get(classSelect.value);
  renderClass();
});
get('adjusted-marker').addEventListener('change', paintAdjusted);
get('ks-search').addEventListener('input', renderTable);
get('ks-method-filter').addEventListener('change', renderTable);
for (const button of document.querySelectorAll('button[data-sort]')) {
  button.addEventListener('click', () => {
    const next = button.dataset.sort;
    direction = sortKey === next ? -direction : 1;
    sortKey = next;
    for (const th of get('ks-table').tHead.rows[0].cells) th.removeAttribute('aria-sort');
    button.parentElement.setAttribute('aria-sort', direction === 1 ? 'ascending' : 'descending');
    renderTable();
  });
}
for (const link of document.querySelectorAll('a[data-csv]')) {
  link.href = URL.createObjectURL(new Blob([data.downloads[link.dataset.csv]], {type: 'text/csv;charset=utf-8'}));
}
addProvenance();
selectPrefix(activeMethod, activePrefix);
renderTable();
const painters = new Map([[get('class-chart'), paintClass], [get('adjusted-chart'), paintAdjusted], [get('scatter-chart'), drawScatter]]);
const observer = new ResizeObserver(items => {
  for (const {target} of items) painters.get(target)();
});
for (const chart of painters.keys()) observer.observe(chart);
