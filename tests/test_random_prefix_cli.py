import json

import pytest

from mawi_global_analysis.random_prefix_selection.cli import main
from test_random_prefix_validation import canonical


def input_args(root, flows):
    return ['--root', str(root), '--dataset', 'fixture', '--flows', str(flows), '--json']


def test_audit_and_run_and_verify_without_selection_runs(canonical, capsys):
    root, flows = canonical
    assert main(['audit-inputs', *input_args(root, flows)]) == 0
    audit = json.loads(capsys.readouterr().out)
    assert audit['source']['path'] == str(flows)
    assert not (root / 'results').exists()
    assert main(['run', *input_args(root, flows), '--seed', '20260408',
                 '--chunksize', '10', '--run', 'random24-n30-s20260408']) == 0
    manifest = json.loads(capsys.readouterr().out)['run_manifest']
    assert main(['verify', manifest, '--chunksize', '7', '--json']) == 0
    verified = json.loads(capsys.readouterr().out)
    assert verified['status'] == 'valid'
    assert verified['selected_count'] == 30


@pytest.mark.parametrize('args, message', [
    (['--seed', '9'], '20260408'),
    (['--count', '30'], 'unrecognized arguments'),
    (['--flow-run', 'flow'], 'unrecognized arguments'),
    (['--packet-run', 'packet'], 'unrecognized arguments'),
    (['--chunksize', '0'], 'chunksize must be positive'),
    (['--run', '../bad'], 'single nonempty name'),
])
def test_invalid_options_rejected(canonical, capsys, args, message):
    root, flows = canonical
    with pytest.raises(SystemExit) as exc:
        main(['run', *input_args(root, flows), '--run', 'invalid', *args])
    assert exc.value.code == 2
    assert message in capsys.readouterr().err
    assert not (root / 'results').exists()
