"""Sequential Web12 rerun using immutable aggregate and render entry points."""
import argparse
from collections import Counter
from datetime import datetime
import json
from pathlib import Path

from mawi_global_analysis.flow_size_ks import analysis as ks, figure
from mawi_global_analysis.hashing import sha256_file
from mawi_global_analysis.port_composition import analysis as pc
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


def preflight(root, dataset, flows, paths):
    source = ks._input_paths(root, dataset, BASE)
    for key in ('run_manifest', 'flows', 'prefixes', 'flow_prefix_membership'):
        require(key in source and source[key].is_file(), f'{key} in {source["run_manifest"]}')
    require(source['flows'].resolve() == flows.resolve(), flows)
    hashes = {}
    for key, path in source.items():
        log(f'Hashing {path}')
        hashes[key] = sha256_file(path)
    reference = None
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
            require(history['canonical_flows_sha256'] == hashes['flows'], method)
        if ks._selection_manifest_missing(root, dataset, selection):
            log(f'{selection}: missing manifest, using verified KS selection history')
            continue
        manifest = root / 'results' / dataset / selection / 'run_manifest.json'
        current = read(manifest)
        require(current['status'] == 'success' and current['dataset_id'] == dataset
                and current.get('run_name', selection) == selection, manifest)
        for key in ('prefixes', 'flow_prefix_membership'):
            entry = current['artifacts'][key]
            require(entry['sha256'] == history[key + '_sha256'] == sha256_file(root / entry['path']), key)
        if sha256_file(manifest) != history['manifest_sha256']:
            log(f'{selection}: manifest changed, identical ledgers, aggregate will check membership')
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
    require(summary['service_port_rule']['sha256'] == sha256_file(SERVICE), SERVICE)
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


def aggregate(root, dataset, method, path, out, resume, digest, old):
    comp, classes, sizes = (out / method / name for name in ('composition', 'classes', 'sizes'))
    require(not comp.parent.is_symlink(), comp.parent)
    comp.parent.mkdir(parents=True, exist_ok=True)
    bundle = pc.read_ks_bundle(path)
    inputs = {}

    def check_port():
        saved = tc.load_composition(comp)
        tc.load_ks(path, saved)
        summary = saved['summary']
        check_summary(summary, {}, method, bundle)
        size._check_provenance(bundle['provenance'], summary['provenance'])

    def check_classes():
        check_summary(tc.load_bundle(classes)['summary'], inputs, method, bundle)

    def check_sizes():
        saved = report._load(sizes)
        check_summary(saved.summary, inputs, method, bundle)
        size._check_provenance(bundle['provenance'], saved.summary['provenance'])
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

    run_step(comp, resume, lambda: pc.run_bundle(
        root, dataset, None, comp, selection_method=method, ks_bundle=path, class_rule_path=RULE,
        use_saved_selection=True, progress=progress), check_port)
    inputs.update(flow_size_ks=path, port_composition=comp)
    run_step(classes, resume, lambda: tc.export(tc.classify(comp, path), classes), check_classes)
    inputs.update(traffic_class=classes)
    run_step(sizes, resume, lambda: size.run_bundle(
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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('site', choices=DATA)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--check-only', action='store_true')
    mode.add_argument('--resume', action='store_true')
    args = parser.parse_args()
    root = Path.cwd()
    dataset, suffix = DATA[args.site]
    results = root / 'results' / dataset
    out = results / 'top24-service-port-v3-web12'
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
            if (Path(entry['path']) / 'summary.json').is_file():
                old[method] = entry
    log(f'Preflight complete. Web13 comparisons available: {list(old)}')
    if args.check_only:
        return
    classes, sizes, compositions = {}, {}, []
    for method, path in paths.items():
        comp, classes[method], sizes[method] = aggregate(
            root, dataset, method, path, out, args.resume, hashes['flows'], old.get(method))
        compositions.append(comp)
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
