"""Alternate shared and duplex solo caps with the same fixed UDP peers."""
import argparse
import json
from pathlib import Path
import subprocess
import sys


def variants(sizes, pairs, cap):
    modes = [('shared', False, 0), ('duplex', True, 0)]
    if cap:
        modes = [('shared', False, 0), ('shared-capped', False, cap),
                 ('duplex', True, 0), ('duplex-capped', True, cap)]
    for size in sizes:
        for pair in range(1, pairs + 1):
            for mode, duplex, rate in (modes if pair % 2 else reversed(modes)):
                yield size, pair, mode, duplex, rate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('native', type=Path)
    parser.add_argument('quic', type=Path)
    parser.add_argument('--pairs', type=int, default=8)
    parser.add_argument('--sizes', nargs='+', type=int, default=[524288, 2097152])
    parser.add_argument('--cap', type=int, default=0)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    if not 1 <= args.pairs <= 64 or len(set(args.sizes)) != len(args.sizes):
        parser.error('require 1..64 pairs and distinct sizes')
    runner = Path('tools/interop/kcp/contention/run.py')
    args.output.mkdir(parents=True, exist_ok=False)
    receipts = []
    for size, pair, mode, duplex, rate in variants(args.sizes, args.pairs, args.cap):
        where = args.output / str(size) / str(pair) / mode
        where.parent.mkdir(parents=True, exist_ok=True)
        cmd = [sys.executable, '-B', str(runner), str(args.native), str(args.quic),
               '--solo', '--pairs', '1', '--bytes', str(size), '--output', str(where)]
        if duplex:
            cmd.append('--duplex')
        if args.cap:
            cmd.extend(['--profiles', 'plain-paced', 'fec-paced', 'quic-control', '--pacing-rate', str(rate)])
        with where.with_suffix('.log').open('w') as log:
            run = subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT, check=False)
        receipt = dict(size=size, pair=pair, mode=mode, exit_code=run.returncode)
        print(json.dumps(receipt), flush=True)
        receipts.append(receipt)
        (args.output / 'runs.json').write_text(json.dumps(receipts, indent=2) + '\n')
    return any(row['exit_code'] for row in receipts)


if __name__ == '__main__':
    sys.exit(main())
