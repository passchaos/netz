#!/usr/bin/env python3
"""Verify paired echo records, raw logs, FEC policy, coverage and summary."""
import argparse
import hashlib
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
compare = load('clean_partial_echo_compare', ROOT / 'echo_compare.py')


def check(path):
    result = json.loads(path.read_text())
    if result['failures']:
        raise ValueError('failed attempts retained')
    for label, binary in result['binaries'].items():
        if binary['binary_sha256'] != hashlib.sha256(Path(binary['path']).read_bytes()).hexdigest():
            raise ValueError('binary changed: ' + label)
    expected = {(c, payload, protocol, pair, label)
                for c, payload in compare.ROWS for protocol in compare.PROTOCOLS
                for pair in range(1, result['pairs'] + 1) for label in ('baseline', 'candidate')}
    actual = set()
    for trial in result['trials']:
        key = (trial['condition'], trial['payload'], trial['protocol'], trial['pair'], trial['version'])
        if key in actual or key not in expected:
            raise ValueError('duplicate or unexpected trial: ' + str(key))
        actual.add(key)
        iterations = 300 if trial['condition'] == 'loopback' else 60
        warmup = 30 if trial['condition'] == 'loopback' else 5
        name = f"{trial['condition']}-echo-{trial['payload']}-r{trial['pair']}-{trial['protocol']}"
        for role in ('client', 'server'):
            log = path.parent / trial['version'] / f'{name}-{role}.log'
            if benchmark.record(log) != trial['records'][role]:
                raise ValueError('raw completed record mismatch: ' + str(key))
            policy = benchmark.fec_policy.record(log, required=True)
            if policy != trial['fec_policies'][role]:
                raise ValueError('raw FEC policy mismatch: ' + str(key))
            benchmark.fec_policy.validate(policy, None, True, 1, native=True, required=True)
            if trial['resources'][role]['exit_code'] != 0 or trial['resources'][role]['rss_samples'] <= 0:
                raise ValueError('failed peer or missing resources: ' + str(key))
            record = trial['records'][role]
            expected_checksum = benchmark.expected_checksum('echo', iterations, trial['payload'], 0, warmup)
            if record['checksum'] != expected_checksum or record['iterations'] != iterations or record['warmup'] != warmup:
                raise ValueError('identity or checksum mismatch: ' + str(key))
            if min(record['sent_bytes'], record['received_bytes']) <= 0:
                raise ValueError('missing traffic: ' + str(key))
        client = trial['records']['client']
        if not 0 < client['p50_ns'] <= client['p99_ns'] or client['elapsed_ns'] <= 0:
            raise ValueError('invalid timing: ' + str(key))
        if (trial['relay'] is None) != (trial['condition'] == 'loopback'):
            raise ValueError('wrong relay condition: ' + str(key))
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
