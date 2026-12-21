"""Qualify fixed native candidates on shared and duplex capped UDP links."""
import argparse
import json
from pathlib import Path
import subprocess
import sys


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('native', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('quic', type=Path)
    parser.add_argument('--pairs', type=int, default=8)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    assert 8 <= args.pairs <= 64
    args.output.mkdir(parents=True, exist_ok=False)
    receipts = []
    for size in (524288, 2097152):
        for duplex in (False, True):
            label = f"{'duplex' if duplex else 'shared'}-{size}"
            where = args.output / label
            command = [sys.executable, '-B', 'tools/interop/kcp/contention/run.py', str(args.native),
                       str(args.quic), '--candidate', str(args.candidate), '--pairs', str(args.pairs),
                       '--solo', '--bytes', str(size), '--profiles', 'plain-paced', 'fec-paced',
                       'quic-control', '--output', str(where)]
            if duplex:
                command.append('--duplex')
            with where.with_suffix('.log').open('w') as log:
                result = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT)
            receipt = dict(label=label, exit_code=result.returncode)
            receipts.append(receipt)
            print(json.dumps(receipt), flush=True)
            (args.output / 'runs.json').write_text(json.dumps(receipts, indent=2) + '\n')
    sys.exit(any(row['exit_code'] for row in receipts))
