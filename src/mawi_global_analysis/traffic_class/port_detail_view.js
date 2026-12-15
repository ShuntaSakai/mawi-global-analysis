/* The compact data stores one port dictionary and one registration dictionary.
 * Only the selected target is decoded into exact integers; tables mount on demand.
 */
(() => {
  'use strict';

  const data = JSON.parse(document.getElementById('port-detail-data').textContent);
  const method = document.getElementById('port-method');
  const prefix = document.getElementById('port-prefix');
  const metric = document.getElementById('port-metric');
  const search = document.getElementById('port-search');
  const results = document.getElementById('port-results');
  const pageSize = 10;
  const metricNames = ['flows', 'packets', 'bytes'];
  const methodLabels = new Map([['volume', '通信量基準'], ['flow_count', 'フロー数基準'], ['random24', 'Random /24']]);
  const tierLabels = {
    system: 'System Port（0〜1023）', user: 'User Port（1024〜49151）',
    dynamic: 'Dynamic / Private Port（49152〜65535）', none: '—',
  };
  const statusLabels = {
    assigned: 'IANA割当済み', unassigned: '未割当', reserved: '予約済み', not_listed: '登録簿に記載なし',
    unavailable: '登録簿未指定', other: 'その他・登録情報不明', dynamic: 'Dynamic / Private（割当対象外）',
    undetermined: 'サービスポート判定不能',
  };
  const fallback = new Set(['other_wellknown', 'other_registered']);
  const categoryLabels = {
    one_known: '片方だけが既知クラス', same_class: '両端が同一の既知クラス',
    different_classes: '両端が異なる既知クラス', well_known: '既知クラスなし・Well-known を含む',
    other: 'その他',
  };
  const userStatuses = ['assigned', 'unassigned', 'reserved', 'other'];
  const openPanels = new Set();
  const registrations = data.registrations.map(([tier, status, records]) => ({
    tier, status,
    names: [...new Set(records.map(([name]) => name).filter(Boolean))],
    descriptions: records.filter(([, description]) => description).map(([name, description]) =>
      records.length > 1 && name ? `${name}: ${description}` : description),
  }));
  let targetIndex = -1;
  let targetRows = [];
  let classRows = [];
  let totals = [];
  let targetCounts = [];

  function element(tag, parent, text) {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (parent) parent.append(node);
    return node;
  }

  function option(select, value, text) {
    element('option', select, text).value = value;
  }

  function button(parent, text, onClick) {
    const node = element('button', parent, text);
    node.type = 'button';
    node.addEventListener('click', onClick);
    return node;
  }

  function percent(part, total, precision) {
    if (total === 0n) return '';
    const scale = 10n ** BigInt(precision);
    const rounded = (part * 100n * scale + total / 2n) / total;
    return `${rounded / scale}.${(rounded % scale).toString().padStart(precision, '0')}`;
  }

  function percentLabel(part, total) {
    const value = percent(part, total, 3);
    if (!value) return '—';
    return part > 0n && value === '0.000' ? '<0.001%' : value + '%';
  }

  function panel(parent, id, label, populate, counts) {
    const details = element('details', parent);
    const summary = element('summary', details, label);
    if (counts) {
      const [part, total] = counts;
      const share = percentLabel(part, total);
      element('span', summary, `${part.toLocaleString('ja-JP')} · ${share}`);
      if (total > 0n) {
        const meter = element('meter', summary);
        meter.max = 100;
        meter.value = Number(percent(part, total, 3));
        meter.setAttribute('aria-label', `${label}の割合 ${share}`);
      }
    }
    const body = element('div', details);
    function mount() {
      if (!body.hasChildNodes()) populate(body);
    }
    details.open = openPanels.has(id);
    if (details.open) mount();
    details.addEventListener('toggle', () => {
      if (!details.isConnected) return;
      if (details.open) {
        openPanels.add(id);
        mount();
      } else {
        openPanels.delete(id);
      }
    });
  }

  function hydrate() {
    const next = Number(prefix.value);
    if (next === targetIndex) return;
    targetIndex = next;
    classRows = data.classes.map(() => []);
    totals = data.classes.map(() => [0n, 0n, 0n]);
    targetCounts = [0n, 0n, 0n];
    targetRows = data.targets[next].map(([key, ...values]) => {
      const [protocol, port, cls, registration] = data.ports[key];
      const counts = values.map(BigInt);
      const classOnly = port === null && data.classes[cls] !== 'undetermined';
      const row = {protocol, port, cls, classOnly, registration: registrations[registration], counts};
      classRows[cls].push(row);
      counts.forEach((value, i) => {
        totals[cls][i] += value;
        targetCounts[i] += value;
      });
      return row;
    });
  }

  function byMetric(column) {
    return (a, b) => {
      const left = a.counts[column], right = b.counts[column];
      if (left !== right) return left > right ? -1 : 1;
      return a.protocol.localeCompare(b.protocol) || (a.port ?? -1) - (b.port ?? -1);
    };
  }

  function ranked(rows, column) {
    return rows.slice().sort(byMetric(column)).map((row, i) => ({row, rank: i + 1}));
  }

  function matches(fields, query) {
    const text = fields.join(' ').toLowerCase();
    return query.every(term => text.includes(term));
  }

  function table(parent, entries, column, query, ranking = false) {
    const rows = query.length ? entries.filter(({row}) =>
      matches([row.protocol, row.port ?? (row.classOnly ? 'クラスのみ' : '判定不能'),
        ...row.registration.names], query)) : entries;
    const headings = ['順位', 'Protocol', 'Service port', 'IANA登録サービス名',
      ...(ranking ? ['通信クラス'] : ['IANAサービス説明', 'ポート区分', '割当状況']),
      'フロー数', 'パケット数', 'バイト数', ...(ranking ? [] : ['クラス内割合']), '対象全体割合'];
    pagedTable(parent, rows, headings, ({row, rank}, cell) => {
      cell(rank);
      cell(row.protocol.toUpperCase(), 'text');
      cell(row.port ?? (row.classOnly ? 'クラスのみ' : '—'));
      const {tier, status, names, descriptions} = row.registration;
      cell(names.join('\n') || '—', 'text');
      if (ranking) {
        cell(data.classes[row.cls], 'text');
      } else {
        cell(descriptions.join('\n') || '—', 'text');
        cell(tierLabels[tier], 'text');
        cell(row.classOnly ? '—' : statusLabels[status], 'text');
      }
      for (const count of row.counts) cell(count.toLocaleString('ja-JP'));
      if (!ranking) cell(percentLabel(row.counts[column], totals[row.cls][column]));
      cell(percentLabel(row.counts[column], targetCounts[column]));
    }, entries.length);
  }

  function pagedTable(parent, rows, headings, renderRow, unfilteredCount = rows.length) {
    if (!rows.length) {
      element('p', parent, unfilteredCount ? '検索に一致する行がありません。' : '観測された行がありません。')
        .className = 'note';
      return;
    }

    const scroll = element('div', parent);
    scroll.className = 'port-table-scroll';
    const grid = element('table', scroll);
    const head = grid.createTHead().insertRow();
    for (const title of headings) element('th', head, title).scope = 'col';
    const body = grid.createTBody();
    const controls = element('div', parent);
    controls.className = 'port-pagination';
    let page = 0;

    function refresh() {
      const start = page * pageSize;
      const end = Math.min(start + pageSize, rows.length);
      body.replaceChildren();
      for (const row of rows.slice(start, end)) {
        const tr = body.insertRow();
        renderRow(row, (value, type = 'number') => {
          element('td', tr, value).className = 'port-' + type;
        });
      }
      previous.disabled = page === 0;
      next.disabled = end === rows.length;
      pageLabel.textContent = `${start + 1}〜${end} / ${rows.length.toLocaleString('ja-JP')}`;
    }

    const previous = button(controls, '前の10件', () => { page--; refresh(); });
    const pageLabel = element('span', controls);
    pageLabel.setAttribute('aria-live', 'polite');
    const next = button(controls, '次の10件', () => { page++; refresh(); });
    refresh();
  }

  function undeterminedAudit(parent, cls, column, query) {
    const audit = data.undetermined;
    element('h4', parent, '既知クラスへの分類可能性');
    element('p', parent, '候補は観測されたポートに基づく調査用の情報です。').className = 'note';
    const labels = ['フロー数', 'パケット数', 'バイト数'];
    const shareHeadings = ['判定不能全体に占める割合', 'Overall に占める割合'];
    const countsByCategory = Object.fromEntries(Object.keys(categoryLabels).map(key => [key, {}]));
    for (const [key, protocol, ...counts] of audit.categories) countsByCategory[key][protocol] = counts.map(BigInt);
    const shares = (cell, count) => {
      cell(percentLabel(count, totals[cls][column]));
      cell(percentLabel(count, targetCounts[column]));
    };
    const countCells = (cell, counts) => counts.forEach(count => cell(count.toLocaleString('ja-JP')));
    pagedTable(parent, Object.entries(countsByCategory), ['区分', ...labels.map(label => `TCP ${label}`),
      ...labels.map(label => `UDP ${label}`), ...shareHeadings], ([key, {tcp, udp}], cell) => {
      cell(categoryLabels[key], 'text');
      countCells(cell, tcp);
      countCells(cell, udp);
      shares(cell, tcp[column] + udp[column]);
    });

    for (const [protocol, entries] of Object.entries(audit.ranked[metricNames[column]])) {
      element('h4', parent, `${protocol.toUpperCase()} の上位20ポート組（${labels[column]}順）`);
      const rows = entries.map((row, index) => [row, index + 1]).filter(([row]) => matches(row.slice(0, 8), query));
      pagedTable(parent, rows, ['順位', 'ポート A', 'ポート B', 'A のクラス候補', 'B のクラス候補',
        '区分', 'A の IANA 登録名', 'B の IANA 登録名', ...labels, ...shareHeadings], ([row, rank], cell) => {
        const [, a, b, classA, classB, category, ianaA, ianaB, ...values] = row;
        cell(rank);
        cell(a);
        cell(b);
        for (const value of [classA, classB, categoryLabels[category], ianaA, ianaB]) cell(value || '—', 'text');
        const counts = values.map(BigInt);
        countCells(cell, counts);
        shares(cell, counts[column]);
      }, entries.length);
    }

    element('h4', parent, '対応表外の観測ポート');
    const ports = audit.reference_ports.filter(row => matches(row, query));
    pagedTable(parent, ports, ['Protocol', 'ポート', '反対プロトコルのクラス（参考）', 'IANA 登録名'],
      ([protocol, port, candidate, iana], cell) => {
        cell(protocol.toUpperCase(), 'text');
        cell(port);
        cell(candidate || '—', 'text');
        cell(iana || '—', 'text');
      }, audit.reference_ports.length);
    const retrieved = audit.iana_registry?.retrieved_at;
    if (retrieved) element('p', parent, `追加診断の IANA 登録簿取得日時 ${retrieved}`).className = 'note';
    element('a', parent, '全ポート組の集計 CSV').href = audit.pairs_csv;
  }

  function registeredGroups(parent, entries, column, query, cls) {
    const group = {system: [], user: [], dynamic: []};
    for (const entry of entries) group[entry.row.registration.tier].push(entry);
    const classTotal = totals[cls][column];
    const share = rows => [rows.reduce((sum, {row}) => sum + row.counts[column], 0n), classTotal];
    if (group.system.length) {
      panel(parent, 'registered-system', tierLabels.system,
        body => table(body, group.system, column, query), share(group.system));
    }
    panel(parent, 'registered-user', tierLabels.user, body => {
      const statuses = Object.fromEntries(userStatuses.map(status => [status, []]));
      for (const entry of group.user) {
        const {status} = entry.row.registration;
        const bucket = userStatuses.includes(status) ? status : 'other';
        statuses[bucket].push(entry);
      }
      for (const status of userStatuses) {
        const rows = statuses[status];
        panel(body, 'registered-user-' + status, statusLabels[status],
          content => table(content, rows, column, query), share(rows));
      }
    }, share(group.user));
    panel(parent, 'registered-dynamic', tierLabels.dynamic,
      body => table(body, group.dynamic, column, query), share(group.dynamic));
  }

  function draw() {
    hydrate();
    const column = Number(metric.value);
    const query = search.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
    results.replaceChildren();
    element('h3', results, '通信クラス構成');
    element('p', results, `対象全体の${metric.selectedOptions[0].textContent} ${targetCounts[column].toLocaleString('ja-JP')}`)
      .className = 'note';
    for (const [cls, name] of data.classes.entries()) {
      panel(results, 'class-' + name, name, body => {
        const showAudit = name === 'undetermined' && targetIndex === 0 && data.undetermined;
        if (name === 'undetermined' && !showAudit) {
          const note = targetIndex === 0 ? '追加診断データがないため、TCP・UDP別の判定不能件数を表示します。'
            : '追加診断は Overall のみです。この Prefix の TCP・UDP別の判定不能件数を表示します。';
          element('p', body, note).className = 'note';
        }
        const entries = ranked(classRows[cls], column);
        if (name === 'other_registered' && entries.length) {
          registeredGroups(body, entries, column, query, cls);
        } else {
          table(body, entries, column, query);
        }
        if (showAudit) undeterminedAudit(body, cls, column, query);
      }, [totals[cls][column], targetCounts[column]]);
    }
    element('h3', results, '未分類ポートランキング');
    panel(results, 'fallback-ranking', 'other_wellknown と other_registered のポート', body => {
      const rows = targetRows.filter(row => fallback.has(data.classes[row.cls]));
      button(body, 'ランキング全件をCSV出力', () => exportRows(rows, 'unclassified-ports'));
      table(body, ranked(rows, column), column, query, true);
    });
  }

  function setPrefixes() {
    const previous = prefix.selectedOptions[0]?.textContent;
    prefix.replaceChildren();
    option(prefix, 0, 'Overall');
    const available = data.prefixes[Number(method.value)];
    for (const [cidr, index] of Object.entries(available)) option(prefix, index, cidr);
    prefix.value = available[previous] ?? 0;
    draw();
  }

  function csvCell(value) {
    let text = String(value ?? '');
    // Protect registry and manifest text if the CSV is opened in a spreadsheet.
    if (typeof value === 'string' && /^[\s\uFEFF]*[=+\-@\t\r\n]/.test(text)) text = "'" + text;
    return '"' + text.replaceAll('"', '""') + '"';
  }

  function exportRows(rows, filename) {
    const column = Number(metric.value);
    const prefixName = targetIndex === 0 ? 'overall_ipv4' : prefix.selectedOptions[0].textContent;
    const selection = targetIndex === 0 ? '' : data.methods[Number(method.value)];
    const fields = ['dataset', 'selection_method', 'prefix', 'rank_by', 'rank', 'traffic_class',
      'protocol', 'service_port', 'iana_service_names', 'iana_descriptions', 'port_tier',
      'assignment_status', ...metricNames, 'class_share_percent', 'target_share_percent'];
    const lines = [fields.join(',') + '\r\n'];
    for (const {row, rank} of ranked(rows, column)) {
      const {tier, status, names, descriptions} = row.registration;
      const cells = [data.dataset, selection, prefixName, metricNames[column], rank, data.classes[row.cls],
        row.protocol, row.port, names.join('\n'), descriptions.join('\n'),
        row.classOnly ? '' : tier, row.classOnly ? '' : status,
        ...row.counts, percent(row.counts[column], totals[row.cls][column], 6),
        percent(row.counts[column], targetCounts[column], 6)];
      lines.push(cells.map(csvCell).join(',') + '\r\n');
    }
    const url = URL.createObjectURL(new Blob(['\uFEFF', ...lines], {type: 'text/csv;charset=utf-8'}));
    const link = element('a', document.body);
    link.href = url;
    link.download = filename + '.csv';
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  const source = document.getElementById('port-source');
  source.textContent = data.registry
    ? `${data.registry.file} · 取得日時 ${data.registry.retrieved_at ?? '記録なし'} · SHA-256 ${data.registry.sha256} · ${data.registry.source_url}`
    : 'IANA登録簿は指定されていません。観測されたポートと集計値を表示します。';
  data.methods.forEach((name, i) => option(method, i, methodLabels.get(name) ?? name));
  method.addEventListener('change', setPrefixes);
  prefix.addEventListener('change', draw);
  metric.addEventListener('change', draw);
  search.addEventListener('input', draw);
  document.getElementById('port-export').addEventListener('click', () => exportRows(targetRows, 'port-details'));
  setPrefixes();
})();
