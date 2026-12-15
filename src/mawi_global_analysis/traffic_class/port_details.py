"""Validate and compact saved port-composition data for interactive rendering."""
from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path

from mawi_global_analysis.flow_size_ks.analysis import OVERALL
from mawi_global_analysis.port_composition.analysis import ROLES, V3_SCHEMA
from mawi_global_analysis.service_port import MAX_PORT
from yaml import YAMLError

from .analysis import (
    COMPOSITION_SCHEMAS, IDENTIFIERS, PROTOCOLS, _verified, composition_class, parse_rule, rule_text as _rule_text,
)
from .iana_registry import load_registry

COUNTS = ('flows', 'packets', 'bytes')
_ID_FIELDS = ('dataset_id', 'run_name', 'selection_run', 'selection_method')
_PORT_FIELDS = (*IDENTIFIERS, 'protocol', 'service_port', 'prefix_role', *COUNTS)
_ZERO = (0, 0, 0)


def script_json(value) -> str:
    """Serialize data for a script element without HTML parser delimiters."""
    return json.dumps(value, ensure_ascii=False, separators=(',', ':')).replace(
        '<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026').replace(
        '\u2028', '\\u2028').replace('\u2029', '\\u2029')


def browser_integer(value: int) -> int | str:
    return value if value <= 2**53 - 1 else str(value)


def _identity(summary: dict) -> tuple[str, ...]:
    if not all(field in summary for field in _ID_FIELDS):
        raise ValueError(f'bundle manifest requires identifiers {_ID_FIELDS}')
    result = tuple(summary[field] for field in _ID_FIELDS)
    if result[2] is None:
        result = (*result[:2], '', result[3])
    if not all(isinstance(value, str) for value in result) or not all(result[i] for i in (0, 1, 3)):
        raise ValueError(f'invalid bundle manifest identifiers: {result}')
    return result


def _read_manifest(path: Path) -> tuple[dict, str]:
    manifest = path / 'summary.json'
    raw = manifest.read_bytes()
    summary = json.loads(raw)
    if not isinstance(summary, dict) or summary.get('schema_version') not in COMPOSITION_SCHEMAS:
        raise ValueError(f'port-composition bundle must be one of {COMPOSITION_SCHEMAS}: {path}')
    return summary, hashlib.sha256(raw).hexdigest()


def _overall_provenance(manifest: dict, path: Path) -> dict:
    provenance = manifest.get('provenance') or {}
    source = {key: provenance.get(key) for key in ('source_run_manifest_sha256', 'source_input_sha256')}
    for key, value in source.items():
        if not isinstance(value, str) or not value:
            raise ValueError(f'{path}: missing port-composition provenance {key}')
    # Selection-run provenance varies. The source run and its port inference rule are shared.
    source['service_port_rule'] = _rule_text(manifest.get('service_port_rule') or {}, f'{path}: service_port_rule')
    return source


def _canonical_identity(provenance: dict) -> dict:
    """Use the saved flow hash, or the legacy snapshot's size and mtime."""
    try:
        flows = provenance['source_artifacts']['flows']
        checksum = flows['recorded_sha256']
        state = provenance['source_file_state']['flows'] if checksum is None else None
        return {'row_count': flows['row_count'], 'recorded_sha256': checksum, 'legacy_file_state': state}
    except KeyError as error:
        raise ValueError(f'missing canonical flow provenance: {error}') from error


def _counts(row: dict) -> tuple[int, int, int]:
    values = [row[name] for name in COUNTS]
    if any(not isinstance(value, str) or not value.isascii() or not value.isdecimal() for value in values):
        raise ValueError(f'invalid nonnegative integer flows/packets/bytes for {row.get("prefix")}: {values}')
    flows, packets, bytes_ = map(int, values)
    return flows, packets, bytes_


def _add(a: tuple, b: tuple) -> tuple[int, int, int]:
    return a[0] + b[0], a[1] + b[1], a[2] + b[2]


def _check_columns(columns, required, path) -> None:
    if columns is None or len(columns) != len(set(columns)) or not set(required) <= set(columns):
        raise ValueError(f'{path}: missing or duplicate required CSV columns ({", ".join(required)})')


def _expected_counts(frame, identity, prefixes, path, classes=None) -> dict:
    required = (*IDENTIFIERS, *COUNTS) if classes is None else (*IDENTIFIERS, 'traffic_class', *COUNTS)
    _check_columns(frame.columns, required, path)
    expected = {}
    for row in frame.to_dict('records'):
        prefix = row['prefix']
        if tuple(row[column] for column in IDENTIFIERS[:4]) != identity or prefix not in prefixes:
            raise ValueError(f'{path}: row identifiers do not match the bundle: {prefix}')
        key = prefix if classes is None else (prefix, row['traffic_class'])
        if key in expected or (classes is not None and row['traffic_class'] not in classes):
            raise ValueError(f'{path}: unexpected or duplicate row: {key}')
        expected[key] = _counts(row)
    size = len(prefixes) if classes is None else len(prefixes) * len(classes)
    if len(expected) != size:
        raise ValueError(f'{path}: missing prefix or traffic-class rows')
    return expected


def _read_ports(path: Path, identity: tuple, prefixes: list[str], *,
                overall_only: bool = False, improved: bool = False) -> dict:
    known_prefixes = set(prefixes)
    targets = {prefix: {} for prefix in ([OVERALL] if overall_only else prefixes)}
    with path.open(newline='', encoding='utf-8-sig') as stream:
        # Project the required fields once so each streamed row avoids a dictionary of unused fields.
        reader = csv.reader(stream, strict=True)
        columns = next(reader, None)
        fields = (*_PORT_FIELDS, 'class_only') if improved else _PORT_FIELDS
        _check_columns(columns, fields, path)
        indexes = [columns.index(name) for name in fields]
        for row in reader:
            if len(row) != len(columns):
                raise ValueError(f'{path}:{reader.line_num}: wrong number of CSV fields')
            dataset, run, selection, method, prefix, protocol, port_text, role, *counts = (
                row[index] for index in indexes)
            if (dataset, run, selection, method) != identity or prefix not in known_prefixes:
                raise ValueError(f'{path}:{reader.line_num}: row identifiers do not match the bundle: {prefix}')
            if prefix not in targets:
                continue
            if protocol not in PROTOCOLS or (role != '' if prefix == OVERALL else role not in ROLES):
                raise ValueError(f'{path}:{reader.line_num}: invalid protocol or prefix_role')
            port = None
            if port_text:
                if not port_text.isascii() or not port_text.isdecimal() or int(port_text) > MAX_PORT:
                    raise ValueError(f'{path}:{reader.line_num}: invalid service_port: {port_text!r}')
                port = int(port_text)
            values = _counts(dict(zip(COUNTS, counts[:3])) | {'prefix': prefix})
            key = (protocol, port, counts[3]) if improved else (protocol, port)
            cells = targets[prefix]
            cells[key] = _add(cells.get(key, _ZERO), values)
    return targets


def build_port_details(bundles: list[dict], compositions: list[Path],
                       registry_path: Path | None = None, *,
                       undetermined_audit: Path | None = None) -> tuple[dict, dict]:
    """Return embedded data and render provenance, after all integer cross-checks pass."""
    if len(compositions) != len(bundles):
        raise ValueError('port details require one --composition for each --input')
    supplied = {}
    for path in compositions:
        path = Path(path).expanduser().resolve()
        summary, digest = _read_manifest(path)
        identity = _identity(summary)
        if identity in supplied:
            raise ValueError(f'duplicate port-composition bundle identifiers: {identity}')
        supplied[identity] = (path, summary, digest)

    first = bundles[0]['summary']['class_rule']
    rule_text = _rule_text(first, 'class rule')
    try:
        rule = parse_rule(rule_text)
    except YAMLError as error:
        raise ValueError(f'invalid saved class rule YAML: {error}') from error
    class_indexes = {name: i for i, name in enumerate(rule.order)}
    registry = load_registry(registry_path)
    ports, port_indexes = [], {}
    registrations, registration_indexes = [], {}
    targets, method_prefixes, inputs = [], [], []
    shared_overall = None
    shared_source = None
    comparison, comparison_source = None, None

    for bundle in bundles:
        summary = bundle['summary']
        saved_rule = summary['class_rule']
        if saved_rule.get('text') != rule_text or saved_rule.get('sha256') != first['sha256']:
            raise ValueError('saved class rule text or sha256 differs between bundles')
        if tuple(bundle['order']) != rule.order:
            raise ValueError('saved class rule order differs from the rule text')
        identity = _identity(summary)
        if identity not in supplied:
            raise ValueError(f'no matching port-composition bundle for {identity}')
        path, manifest, digest = supplied.pop(identity)
        recorded = summary.get('inputs', {}).get('port_composition', {})
        if digest != recorded.get('summary_sha256'):
            raise ValueError(f'{path}: port-composition summary.json sha256 differs from traffic-class input')
        improved = manifest['schema_version'] == V3_SCHEMA
        if improved and (manifest.get('class_rule') or {}).get('sha256') != first['sha256']:
            raise ValueError(f'{path}: traffic class table differs from the v3 composition')
        if improved and undetermined_audit is not None:
            raise ValueError('--undetermined-audit requires a legacy v2 composition')
        source = _overall_provenance(manifest, path)
        if undetermined_audit is not None:
            source['canonical_flows'] = _canonical_identity(manifest['provenance'])
        if shared_source is None:
            shared_source = source
        for field, value in source.items():
            if value != shared_source[field]:
                raise ValueError(f'{path}: port-composition {field} differs between selection methods')
        csv_path = _verified(path, manifest, 'composition.csv')
        prefixes = [OVERALL, *summary['selected_prefixes']]
        if summary['selected_prefixes'] != manifest.get('selected_prefixes') or len(prefixes) != len(set(prefixes)):
            raise ValueError(f'{path}: selected prefixes differ or contain duplicates')
        classes_path = bundle['path'] / 'class_composition.csv'
        totals_path = bundle['path'] / 'prefix_classes.csv'
        class_counts = _expected_counts(bundle['classes'], identity, prefixes, classes_path, class_indexes)
        prefix_totals = _expected_counts(bundle['prefixes'], identity, prefixes, totals_path)
        try:
            collapsed = _read_ports(csv_path, identity, prefixes, improved=improved)
        except csv.Error as error:
            raise ValueError(f'{csv_path}: invalid composition CSV: {error}') from error
        prefix_indexes = {}
        for prefix, cells in collapsed.items():
            sums = dict.fromkeys(rule.order, _ZERO)
            compact = []
            for key, values in sorted(cells.items(), key=lambda pair: (
                    pair[0][0], -1 if pair[0][1] is None else pair[0][1], pair[0][2:])):
                protocol, port = key[:2]
                label = key[2] if improved else ''
                if key not in port_indexes:
                    name = composition_class(rule, protocol, port, label)
                    registration = registry.lookup(protocol, port)
                    if registration not in registration_indexes:
                        registration_indexes[registration] = len(registrations)
                        registrations.append([registration.tier, registration.status,
                                              [list(record) for record in registration.records]])
                    port_indexes[key] = len(ports)
                    ports.append([protocol, port, class_indexes[name], registration_indexes[registration]])
                index = port_indexes[key]
                name = rule.order[ports[index][2]]
                sums[name] = _add(sums[name], values)
                compact.append([index, *map(browser_integer, values)])

            total = _ZERO
            for name, values in sums.items():
                if values != class_counts[prefix, name]:
                    raise ValueError(f'{classes_path}: {prefix}/{name}: flows/packets/bytes {values} '
                                     f'differ from saved {class_counts[prefix, name]}')
                total = _add(total, values)
            if total != prefix_totals[prefix]:
                raise ValueError(f'{totals_path}: {prefix}: flows/packets/bytes {total} '
                                 f'differ from saved {prefix_totals[prefix]}')

            if prefix == OVERALL:
                if shared_overall is not None:
                    if cells != shared_overall:
                        raise ValueError(f'{path}: Overall protocol/service-port counts differ between bundles')
                    continue
                shared_overall = cells
            else:
                prefix_indexes[prefix] = len(targets)
            targets.append(compact)
        method_prefixes.append(prefix_indexes)
        inputs.append({'path': str(path), 'selection_method': identity[3],
                       'summary_sha256': digest,
                       'composition_sha256': manifest['files']['composition.csv']['sha256']})
        audit = manifest.get('comparison') if improved else None
        if audit is not None:
            from mawi_global_analysis.port_composition.comparison import CSV_NAME

            if audit.get('csv') != CSV_NAME or (audit.get('scope'), audit.get('before'), audit.get('after')) != (
                    OVERALL, 'B', 'C'):
                raise ValueError(f'{path}: invalid service port comparison metadata')
            _verified(path, manifest, CSV_NAME)
            numeric = {key: value for key, value in audit.items() if key != 'input'}
            expected = {name: dict(zip(COUNTS, class_counts[OVERALL, name])) for name in class_indexes}
            if numeric.get('class_totals', {}).get('after') != expected:
                raise ValueError(f'{path}: comparison totals differ from the C traffic-class bundle')
            if comparison is not None and numeric != comparison:
                raise ValueError(f'{path}: Overall service port comparisons differ between selection methods')
            comparison = numeric
            comparison_source = {'composition_summary_sha256': digest, 'path': str(path / CSV_NAME),
                                 'sha256': manifest['files'][CSV_NAME]['sha256']}

    details = {'classes': list(rule.order), 'prefixes': method_prefixes, 'targets': targets,
               'ports': ports, 'registrations': registrations}
    provenance = {'compositions': inputs, 'class_rule_sha256': first['sha256'], 'iana_registry': registry.provenance}
    if comparison is not None:
        details['service_port_comparison'] = comparison
        provenance['service_port_comparison'] = comparison_source
    if undetermined_audit is not None:
        from .undetermined import dashboard_audit

        dataset, run, *_ = _identity(bundles[0]['summary'])
        try:
            details['undetermined'], provenance['undetermined_audit'] = dashboard_audit(
                undetermined_audit, dataset, run, first['sha256'], shared_source, shared_overall)
        except (KeyError, csv.Error) as error:
            raise ValueError(f'invalid undetermined audit: {error}') from error
    return details, provenance
