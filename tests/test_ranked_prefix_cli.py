import json

import pytest

from mawi_global_analysis.ranked_prefix_selection.cli import main
from test_ranked_prefix_validation import canonical


def input_args(root, flows):
    return ['--root', str(root), '--dataset', 'fixture', '--flows', str(flows), '--json']


def test_audit_and_run_and_verify_without_selection_runs(canonical, capsys):
    root, flows = canonical
    assert main(['audit-inputs', *input_args(root, flows)]) == 0
    audit = json.loads(capsys.readouterr().out)
    assert audit['source']['path'] == str(flows)
    assert not (root / 'results').exists()
    assert main(['run', *input_args(root, flows), '--mode', 'both',
                 '--chunksize', '10']) == 0
    manifests = json.loads(capsys.readouterr().out)['run_manifests']
    assert main(['verify', *manifests.values(), '--chunksize', '7', '--json']) == 0
    verified = json.loads(capsys.readouterr().out)
    assert verified['status'] == 'valid'
    assert {mode: run['selected_count'] for mode, run in verified['runs'].items()} == {'flow': 30, 'packet': 30}


@pytest.mark.parametrize('args, message', [
    (['--mode', 'invalid'], 'invalid choice'),
    (['--count', '30'], 'unrecognized arguments'),
    (['--flow-run', 'flow'], 'require --mode both'),
    (['--packet-run', 'packet'], 'require --mode both'),
    (['--chunksize', '0'], 'chunksize must be positive'),
    (['--run', '../bad'], 'single nonempty name'),
])
def test_invalid_options_rejected(canonical, capsys, args, message):
    root, flows = canonical
    with pytest.raises(SystemExit) as exc:
        main(['run', *input_args(root, flows), '--mode', 'flow', '--run', 'valid-name', *args])
    assert exc.value.code == 2
    assert message in capsys.readouterr().err
    assert not (root / 'results').exists()


def test_add_byte_then_compare_all(canonical, capsys):
    import csv
    from pathlib import Path

    root, flows = canonical

    def select(mode, *options):
        main(['run', *input_args(root, flows), '--mode', mode, *options])
        return json.loads(capsys.readouterr().out)['run_manifests']

    both = select('both')
    byte = select('byte', '--chunksize', '1')
    assert list(byte) == ['byte']
    assert Path(byte['byte']).parent.name == 'top24-byte-n30'
    combined = select('all', '--flow-run', 'f', '--packet-run', 'p', '--byte-run', 'b')
    assert set(combined) == {'flow', 'packet', 'byte'}
    for mode, path in {**both, **byte}.items():
        assert json.loads(Path(path).read_text())['artifacts']['selection_population']['sha256'] == (
            json.loads(Path(combined[mode]).read_text())['artifacts']['selection_population']['sha256'])
    with Path(byte['byte']).with_name('selection_population.csv').open() as stream:
        rows = list(csv.DictReader(stream))
    for mode in combined:
        assert sorted(int(r[mode + '_selection_rank']) for r in rows if r[mode + '_selection_rank']) == list(range(1, 31))
    assert all(r['selection_rank'] == r['byte_selection_rank'] for r in rows)
    assert main(['verify', byte['byte']]) == 0
    with pytest.raises(SystemExit):
        main(['verify', byte['byte'], combined['byte']])
    with pytest.raises(SystemExit):
        select('byte')
