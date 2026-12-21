"""Audit retained raw receipts and reproduce the startup-rate reports."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('receipts', type=Path)
    root = parser.parse_args().receipts.resolve()
    for name in ('published-duplex', 'trace-shared', 'trace-duplex'):
        actual = subprocess.check_output([sys.executable, '-B', 'tools/interop/kcp/contention/check.py',
                                          str(root / name / 'results.json')])
        assert json.loads(actual) == json.loads((HERE / f'{name}-audit.json').read_text()), name
        if name.startswith('trace-'):
            actual = subprocess.check_output([sys.executable, '-B', str(HERE / 'inspect_trace.py'),
                                              str(root / name / 'results.json')])
            assert json.loads(actual) == json.loads((HERE / f'{name}.json').read_text()), name
        print(f'Reproduced {name}')
    cases = ('shared-524288', 'duplex-524288', 'shared-2097152', 'duplex-2097152')
    actual = subprocess.check_output([sys.executable, '-B', str(HERE / 'summarize.py'),
                                      *(str(root / 'ramp-v2-pairs' / case / 'results.json') for case in cases)])
    assert json.loads(actual) == json.loads((HERE / 'paired-summary.json').read_text())
    print('Reproduced all 160 paired transfers')
    failed = json.loads((root / 'ramp-debug-screen' / 'results.partial.json').read_text())
    status = json.loads((HERE / 'ramp-debug-screen.status.json').read_text())
    assert failed['failures'] == status['failures'] and status['qualified'] is False
    completed = [dict(pair=t['pair'], label=t['label'], elapsed_ns=t['records'][0]['client']['elapsed_ns'])
                 for t in failed['trials']]
    assert completed == status['completed'] and len(completed) == 5
    assert {path.name for path in (root / 'ramp-debug-screen').iterdir() if path.is_dir()} == set(status['directories'])
    print('Retained first-candidate failure and partial attempts')
