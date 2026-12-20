#!/usr/bin/env python3
"""Verify paired impaired-link records, raw logs, coverage and summary."""
import argparse
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[4]
TOOLS = REPO / 'tools/interop/kcp'


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


benchmark = load('kcp_benchmark', TOOLS / 'benchmark.py')
compare = load('slow_start_compare', ROOT / 'impaired_compare.py')


def check(path):
    result = json.loads(path.read_text())
    if result['failures']:
        raise ValueError('failed attempts retained')
    expected = {(c, p, pair, label) for c in compare.CONDITIONS for p in compare.PROTOCOLS
                for pair in range(1, result['pairs'] + 1) for label in ('baseline', 'candidate')}
    actual = set()
    for trial in result['trials']:
        key = (trial['condition'], trial['protocol'], trial['pair'], trial['version'])
        if key in actual or key not in expected:
            raise ValueError('duplicate or unexpected trial: ' + str(key))
        actual.add(key)
        name = f"{trial['condition']}-bulk-32768-r{trial['pair']}-{trial['protocol']}"
        for role in ('client', 'server'):
            log = path.parent / trial['version'] / f'{name}-{role}.log'
            if benchmark.record(log) != trial['records'][role]:
                raise ValueError('raw completed record mismatch: ' + str(key))
            if trial['resources'][role]['exit_code'] != 0 or trial['resources'][role]['rss_samples'] <= 0:
                raise ValueError('failed peer or missing resources')
        if 'kcp_retransmits' not in trial['records']['client']:
            raise ValueError('missing retransmit record')
    if actual != expected:
        raise ValueError(f'incomplete coverage: {len(actual)}/{len(expected)}')
    if compare.summary(result['trials']) != result['summary']:
        raise ValueError('paired summary differs')
    return dict(verified_trials=len(actual), paired_rows=len(result['summary']))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('result', type=Path)
    args = parser.parse_args()
    print(json.dumps(check(args.result), indent=2))
