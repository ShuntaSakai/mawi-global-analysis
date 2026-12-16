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
