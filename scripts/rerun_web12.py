"""Sequential Web12 rerun using immutable aggregate and render entry points."""
import argparse
from collections import Counter
from datetime import datetime
from ipaddress import IPv4Network
import json
from pathlib import Path
import tempfile

from mawi_global_analysis.flow_size_ks import analysis as ks, dashboard as ks_dashboard, figure
from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.port_composition import analysis as pc
from mawi_global_analysis.ranked_prefix_selection import ranking, run as ranked
from mawi_global_analysis.traffic_class import analysis as tc
from mawi_global_analysis.traffic_class.dashboard import render_all
from mawi_global_analysis.traffic_class.iana_registry import load_registry
from mawi_global_analysis.traffic_class_size import analysis as size, report

BASE = 'agurim-ipv4-tcp-udp-v4'
FLOW = 'canonical-2stage-flow-t1-h0'
DATA = {'mawi': ('202604081400', '1447f0f933'), 'caida': ('caida-20240718-1900-15m', '9a97c9c609')}
RULE = Path('configs/traffic-classes.yaml')
OLD_RULE = Path('configs/traffic-classes-web13.yaml')
SERVICE = Path('configs/port-composition-v3.yaml')
IANA = Path('data/iana/service-names-port-numbers-2026-12-10.csv')
FONT = Path.home() / 'fonts/HaranoAjiGothic-Regular.otf'


def log(message):
    print(datetime.now().astimezone().isoformat(timespec='seconds'), message, flush=True)


def require(ok, context):
    if not ok:
        raise ValueError(f'Web12 verification failed: {context}')


def read(path):
    return json.loads(path.read_text(encoding='utf-8'))


def preflight(root, dataset, flows, paths, hashes=None, reference=None):
    source = ks._input_paths(root, dataset, BASE)
    for key in ('run_manifest', 'flows', 'prefixes', 'flow_prefix_membership'):
        require(key in source and source[key].is_file(), f'{key} in {source["run_manifest"]}')
    require(source['flows'].resolve() == flows.resolve(), flows)
    hashes = {} if hashes is None else hashes
    for key, path in source.items():
        if key in hashes:
            continue
        log(f'Hashing {path}')
        hashes[key] = sha256_file(path)
    for method, path in paths.items():
        log(f'Checking {method} {path}')
        figure.load_bundle(path)
        bundle = pc.read_ks_bundle(path)
        _, selection = pc.resolve_runs(bundle, dataset, BASE, None)
        prov = bundle['provenance']
        if reference is None:
            reference = prov
        pc._check_source_provenance(reference, prov)
        pc._check_ranked_method(method, prov)
        require(hashes['run_manifest'] == prov['source_run_manifest_sha256'], source['run_manifest'])
        for key, entry in prov['source_artifacts'].items():
            if entry['recorded_sha256']:
                require(hashes[key] == entry['recorded_sha256'], key)
            else:
                stat = source[key].stat()
                require(prov['source_file_state'][key] == dict(size=stat.st_size, mtime_ns=stat.st_mtime_ns), key)
        if method == 'volume':
            require(selection is None, method)
            continue
        expected = {FLOW, FLOW + '-v4'} if method == 'flow_count' else {path.name.removeprefix('flow-size-ks-')}
        require(selection in expected, selection)
        history = pc._saved_selection_history(bundle)
        if method.startswith('top24'):
            details = history['selection']
            networks = [IPv4Network(prefix) for prefix in bundle['selected_prefixes']]
            require(len(set(networks)) == len(networks) == details['count'] == ranking.SELECTION_COUNT
                    and all(net.prefixlen == 24 for net in networks)
                    and details['sha256'] == ranking.selection_hash(
                        details['mode'], (int(net.network_address) for net in networks)), method)
            require(history['canonical_flows_sha256'] == hashes['flows']
                    and history['capture_sha256'] == prov['source_input_sha256']
                    and history['selection']['prefixes'] == bundle['selected_prefixes'], method)
        if ks._selection_manifest_missing(root, dataset, selection):
            log(f'{selection}: missing manifest, using verified KS selection history')
            continue
        manifest = root / 'results' / dataset / selection / 'run_manifest.json'
        current = read(manifest)
        require(current['status'] == 'success' and current['dataset_id'] == dataset
                and current.get('run_name', selection) == selection, manifest)
        if method.startswith('top24'):
            require(current['schema_version'] == history['schema_version']
                    and current['selection'] == history['selection']
                    and current['input']['sha256'] == history['capture_sha256']
                    and current['validated_inputs']['source']['csv_sha256'] == hashes['flows'], manifest)
        for key in ('prefixes', 'flow_prefix_membership'):
            entry = current['artifacts'][key]
            require(entry['sha256'] == history[key + '_sha256'] == sha256_file(root / entry['path']), key)
        if sha256_file(manifest) != history['manifest_sha256']:
            log(f'{selection}: manifest changed, identical ledgers, verified historical membership')
    return hashes


def run_step(path, resume, build, verify):
    log(f'START {path}')
    require(not path.is_symlink(), path)
    if path.exists():
        require(resume, f'{path} exists, use --resume')
        log('Checking saved output')
    else:
        build()
    verify()
    log(f'VERIFIED {path}')


def check_summary(summary, inputs, method, bundle):
    for key in ('dataset_id', 'run_name', 'selection_run'):
        require(summary[key] == bundle[key], key)
    prefixes = bundle['selected_prefixes']
    require(summary['selection_method'] == method and summary['selected_prefixes'] == prefixes, method)
    require(size.saved_class_rule(summary['class_rule']) == tc.load_rule(RULE)[0]
            and summary['class_rule']['sha256'] == sha256_file(RULE), RULE)
    require(summary.get('port_composition_schema', summary['schema_version']) == pc.V3_SCHEMA
            and summary['service_port_rule']['sha256'] == sha256_file(SERVICE), SERVICE)
    if 'traffic_class' in inputs or not inputs:
        provenance = summary['provenance']
        size._check_provenance(bundle['provenance'], provenance)
        pc._check_ranked_method(method, provenance)
        if method.startswith('top24'):
            require(provenance['selection_run'] == bundle['provenance']['selection_run'], method)
    for name, path in inputs.items():
        require(summary['inputs'][name]['summary_sha256'] == sha256_file(path / 'summary.json'), path)


def compare_old(old, new):
    require(old.summary['class_rule']['sha256'] == sha256_file(OLD_RULE), OLD_RULE)
    require(old.order == ['web', 'quic', *new.order[1:]], old.path)
    for key in ('dataset_id', 'run_name', 'selection_method', 'selection_run', 'selected_prefixes',
                'canonical_flows_sha256'):
        require(old.summary[key] == new.summary[key], key)
    require(old.summary['service_port_rule']['sha256'] == new.summary['service_port_rule']['sha256'], SERVICE)
    require(old.summary['inputs']['flow_size_ks']['summary_sha256']
            == new.summary['inputs']['flow_size_ks']['summary_sha256'], 'old KS input')
    before = report._read_frequencies(old)
    after = report._read_frequencies(new)
    for prefix, table in before.items():
        table['web'] = dict(Counter(table['web']) + Counter(table.pop('quic')))
        require(table == after[prefix], f'{prefix} merged class frequencies')
        old_web = sum(int(old.classes[prefix, name]['flows']) for name in ('web', 'quic'))
        require(old_web == int(new.classes[prefix, 'web']['flows']), prefix)
        for name, frequencies in table.items():
            require(sum(frequencies.values()) == int(new.classes[prefix, name]['flows']), (prefix, name))
        if prefix != ks.OVERALL:
            require(old.prefixes[prefix]['exact_original'] == new.prefixes[prefix]['exact_original'], prefix)
    log(f'{new.method}: Web13 -> Web12 matched Overall + {len(new.prefixes)} prefixes')


def aggregate(root, dataset, method, path, out, resume, digest, old, *, read_only=False):
    comp, classes, sizes = (out / method / name for name in ('composition', 'classes', 'sizes'))
    require(not comp.parent.is_symlink(), comp.parent)
    if read_only:
        for folder in (comp, classes, sizes):
            require(folder.is_dir() and not folder.is_symlink(), folder)
    else:
        comp.parent.mkdir(parents=True, exist_ok=True)
    bundle = pc.read_ks_bundle(path)
    inputs = {}

    def check_port():
        saved = tc.load_composition(comp)
        tc.load_ks(path, saved)
        summary = saved['summary']
        check_summary(summary, {}, method, bundle)

    def check_classes():
        check_summary(tc.load_bundle(classes)['summary'], inputs, method, bundle)

    def check_sizes():
        saved = report._load(sizes)
        check_summary(saved.summary, inputs, method, bundle)
        require(saved.summary['canonical_flows_sha256'] == digest, sizes)
        if old:
            previous = report._load(Path(old['path']))
            require(previous.summary_sha256 == old['summary_sha256'], previous.path)
            compare_old(previous, saved)
        else:
            report._read_frequencies(saved)
            log(f'{method}: old aggregate unavailable, Web13 comparison skipped')

    def progress(name, count):
        log(f'{method} {name} {count:,}')

    def step(folder, build, verify):
        if read_only:
            log(f'Checking saved {folder}')
            verify()
        else:
            run_step(folder, resume, build, verify)

    step(comp, lambda: pc.run_bundle(
        root, dataset, None, comp, selection_method=method, ks_bundle=path, class_rule_path=RULE,
        use_saved_selection=True, progress=progress), check_port)
    inputs.update(flow_size_ks=path, port_composition=comp)
    step(classes, lambda: tc.export(tc.classify(comp, path), classes), check_classes)
    inputs.update(traffic_class=classes)
    step(sizes, lambda: size.run_bundle(
        root, path, comp, classes, sizes, use_saved_selection=True, progress=progress), check_sizes)
    return comp, classes, sizes


def check_dashboard(folder, manifest, html, bundles, font, registry=None):
    data = read(folder / manifest)
    require(data['font'] == font, folder)
    if html == 'dashboard.html':
        details = data['port_details']
        require(details['class_rule_sha256'] == sha256_file(RULE), RULE)
        require(details['iana_registry'] == registry, IANA)
    else:
        require(data['dashboard']['class_count'] == len(tc.load_rule(RULE)[0].order), folder)
    entries = data['inputs']
    if isinstance(entries, list):
        entries = {entry['selection_method']: entry for entry in entries}
    require(entries.keys() == bundles.keys() and html in data['files'], folder)
    for method, path in bundles.items():
        require(entries[method]['summary_sha256'] == sha256_file(path / 'summary.json'), path)
    for name, record in data['files'].items():
        require(sha256_file(folder / name) == record['sha256'], folder / name)


def byte_ks(root, dataset, flows, hashes, reference, font, check_only):
    results = root / 'results' / dataset
    name = ranked.DEFAULT_RUNS['byte']
    selection = results / name
    path = results / f'flow-size-ks-{name}'
    manifest = selection / 'run_manifest.json'
    require(not selection.is_symlink() and not path.is_symlink(), name)
    if not selection.exists():
        require(not path.exists(), f'{path} exists without selection')
        if check_only:
            source = ranked.validate_inputs(root, dataset, flows)['source']
            require(source['capture_sha256'] == reference['source_input_sha256']
                    and source['csv_sha256'] == hashes['flows'], flows)
            log('Byte selection and KS pending')
            return
        log(f'START {selection}')
        ranked.run_ranked_selection(root, dataset, name, flows, mode='byte')
        # Fresh publication already reconstructs the selection before publishing.
    else:
        log(f'Verifying {manifest}')
        ranked.verify_run(manifest)
    data = read(manifest)
    require(data['selection']['mode'] == 'byte' and data['dataset_id'] == dataset
            and data['validated_inputs']['source']['path'] == str(flows.resolve())
            and data['input']['sha256'] == reference['source_input_sha256'], manifest)
    log(f'VERIFIED {selection}')
    if check_only and not path.exists():
        log('Byte KS pending')
        return

    def check_ks():
        preflight(root, dataset, flows, {'top24_byte': path}, hashes, reference)
        history = pc.read_ks_bundle(path)['provenance']['selection_run']
        require(history['manifest_sha256'] == sha256_file(manifest), path)

    run_step(path, True, lambda: ks.export_results(
        ks.analyze_run(root, dataset, BASE, selection_run=name), path), check_ks)
    figures = path / 'figures'

    def check_figures():
        record = read(figures / 'figures.json')
        require(record['font'] == font, figures)
        for key in figure.SORT_KEYS:
            for kind in ('pdf', 'png'):
                entry = record['files'][key][kind]
                require(sha256_file(figures / entry['name']) == entry['sha256'], entry['name'])
        with tempfile.TemporaryDirectory() as tmp:
            expected = ks_dashboard.write_dashboard(path, figures, Path(tmp) / 'dashboard.html')
            require(sha256_file(expected) == sha256_file(figures / 'dashboard.html'), figures)

    if not check_only or figures.exists():
        run_step(figures, True, lambda: ks_dashboard.render_all(path, font=font), check_figures)
    return path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('site', choices=DATA)
    parser.add_argument('--with-byte', action='store_true', help='add byte ranking and reuse saved Web12 bundles')
    parser.add_argument('--rebuild', action='append', default=[],
                        choices=('volume', 'flow_count', 'top24_flow', 'top24_packet'),
                        help='recompute this Web12 method under the new output (repeatable)')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--check-only', action='store_true')
    mode.add_argument('--resume', action='store_true')
    args = parser.parse_args()
    if args.rebuild and not args.with_byte:
        parser.error('--rebuild requires --with-byte')
    root = Path.cwd()
    dataset, suffix = DATA[args.site]
    results = root / 'results' / dataset
    out = results / ('top24-service-port-v3-web12-byte' if args.with_byte else 'top24-service-port-v3-web12')
    require(not out.is_symlink(), out)
    require(args.check_only or args.resume or not out.exists(), f'{out} exists, use --resume')
    flows = root / 'data' / dataset / 'processed/flows' / f'tcp-udp-no-timeout-{suffix}' / 'flows.csv'
    runs = dict(volume=BASE, flow_count=FLOW + ('-v4' if args.site == 'mawi' else ''),
                top24_flow='top24-flow-n30', top24_packet='top24-packet-n30')
    paths = {key: results / f'flow-size-ks-{value}' for key, value in runs.items()}
    # The archived table is the production v3 baseline. Permit only this merge.
    old_text = OLD_RULE.read_text(encoding='utf-8')
    expected = tc.parse_rule(old_text.replace('  - name: quic\n', ''))
    require(len(expected.order) == 12 and tc.load_rule(RULE)[0] == expected, RULE)
    execute(root, dataset, flows, paths, out, args)


def execute(root, dataset, flows, paths, out, args):
    results = root / 'results' / dataset
    font = figure.resolve_font(font_file=FONT if FONT.is_file() else None)
    registry = IANA if IANA.is_file() else None
    registry_info = load_registry(registry).provenance
    log(f'START {dataset} font={font} IANA={registry}')
    hashes = preflight(root, dataset, flows, paths)
    previous = results / 'top24-service-port-v3/size-report/summary.json'
    old = {}
    if previous.is_file():
        saved = read(previous)
        require(saved['canonical_flows_sha256'] == hashes['flows'], previous)
        for method, entry in saved['inputs'].items():
            if method in paths and (Path(entry['path']) / 'summary.json').is_file():
                old[method] = entry
    log(f'Preflight complete. Web13 comparisons available: {list(old)}')
    compositions, classes, sizes = {}, {}, {}
    pending = dict(paths)
    if args.with_byte:
        saved_root = results / 'top24-service-port-v3-web12'
        require(not saved_root.is_symlink(), saved_root)
        for method, path in paths.items():
            if method in args.rebuild:
                log(f'{method}: Web12 rebuild requested')
                continue
            try:
                compositions[method], classes[method], sizes[method] = aggregate(
                    root, dataset, method, path, saved_root, True, hashes['flows'], old.get(method), read_only=True)
            except (OSError, ValueError, KeyError, TypeError) as error:
                raise ValueError(f'{method}: {error}. Check inputs or use --rebuild {method}') from error
            log(f'REUSED {method}')
            del pending[method]
        reference = pc.read_ks_bundle(paths['volume'])['provenance']
        pending['top24_byte'] = byte_ks(root, dataset, flows, hashes, reference, font, args.check_only)
    if args.check_only:
        log('DONE check-only')
        return
    for method, path in pending.items():
        compositions[method], classes[method], sizes[method] = aggregate(
            root, dataset, method, path, out, args.resume, hashes['flows'], old.get(method))
    order = [*paths, 'top24_byte'] if args.with_byte else list(paths)
    classes = {key: classes[key] for key in order}
    sizes = {key: sizes[key] for key in order}
    compositions = [compositions[key] for key in order]
    first, second = out / 'figures', out / 'size-report'
    run_step(first, args.resume, lambda: render_all(
        list(classes.values()), first, compositions=compositions, font=font, iana_registry=registry),
        lambda: check_dashboard(first, 'figures.json', 'dashboard.html', classes, font, registry_info))
    run_step(second, args.resume, lambda: report.render_report(
        list(sizes.values()), second, traffic_class='web', font=font),
        lambda: check_dashboard(second, 'summary.json', 'index.html', sizes, font))
    log(f'DONE {out}')


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        log(f'FAILED {error}')
        raise
