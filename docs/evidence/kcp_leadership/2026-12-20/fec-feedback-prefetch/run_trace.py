"""Collect group-level FEC diagnostics with the instrumented native peer."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

REPO = Path(__file__).resolve().parents[5]
sys.path.insert(0, str(REPO / 'tools/interop/kcp'))
from benchmark import trial
from scaling.resources import wait_peers


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()

    binary = args.binary.resolve()
    os.sched_setaffinity(0, {2})
    for key in list(os.environ):
        if key.startswith('NETZ_KCP_'):
            del os.environ[key]

    args.output.mkdir(parents=True)
    output = args.output / 'results.json'
    result = dict(binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(), cpus=[4, 5, 6], trials=[])
    for condition in ('rtt20_rate10', 'rtt20', 'rtt20_loss1'):
        for pair in range(1, 5):
            transfer = trial(binary, args.output, condition, 'bulk', 32768, 524288, 1, 0, pair,
                             'native_fec_cc', result['cpus'], resource_collector=wait_peers)
            result['trials'].append(transfer)
            print(condition, pair, transfer['throughput_mib_s'], transfer['records']['client']['sent_bytes'], flush=True)
            output.write_text(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    main()
