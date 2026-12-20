#!/usr/bin/env python3
"""Run clean partial-group parity qualification stages with independent checkers."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[4]
TOOLS = REPO / 'tools/interop/kcp'
BIN = REPO / 'zig-out/bin'
NATIVE = BIN / 'netz-kcp-partial-zero-production'
SCALING = BIN / 'netz-kcp-partial-zero-scaling'
QUIC = BIN / 'netz-kcp-partial-zero-quic-bench'
GO_PRODUCTION = BIN / 'kcp-go-adaptive-reference'
GO_SCALING = BIN / 'kcp-go-scaling-adaptive-reference'


def stage_definitions():
    return {
        'production': (
            ['taskset', '-c', '0,4,5,6', sys.executable, str(TOOLS / 'production/run.py'),
             str(NATIVE), str(GO_PRODUCTION), '--pairs', '8',
             '--conditions', 'loopback', 'rtt20', 'rtt20_loss1', '--native-startup', '1', '2',
             '--cpus', '4', '5', '6', '--output', str(ROOT / 'results-production')],
            [sys.executable, str(TOOLS / 'production/check.py'), str(ROOT / 'results-production/results.json'), '--qualification'],
        ),
        'scaling': (
            ['taskset', '-c', '3,7,8,9', sys.executable, str(TOOLS / 'scaling/run.py'),
             str(SCALING), str(GO_SCALING), '--native-startup', '1', '2',
             '--output', str(ROOT / 'results-scaling')],
            [sys.executable, str(TOOLS / 'scaling/check.py'), str(ROOT / 'results-scaling/results.json'), '--qualification'],
        ),
        'quic': (
            ['taskset', '-c', '1,2,12,13', sys.executable, str(TOOLS / 'production/quic/run.py'),
             str(NATIVE), str(QUIC), '--pairs', '8',
             '--conditions', 'loopback', 'rtt20', 'rtt20_loss1', 'rtt20_rate10', 'rtt20_burst3', 'rtt20_reorder5',
             '--native-startup', '1', '2', '--cpus', '12', '13', '1',
             '--output', str(ROOT / 'results-quic')],
            [sys.executable, str(TOOLS / 'production/quic/check.py'), str(ROOT / 'results-quic/results.json')],
        ),
    }


def verify_binaries():
    for binary in (NATIVE, SCALING, QUIC, GO_PRODUCTION, GO_SCALING):
        manifest = json.loads(binary.with_suffix('.manifest.json').read_text())
        if hashlib.sha256(binary.read_bytes()).hexdigest() != manifest['binary_sha256']:
            raise ValueError('fixed binary differs: ' + str(binary))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stages', nargs='+', choices=list(stage_definitions()))
    parser.add_argument('--receipts', type=Path, default=ROOT / 'receipts.json')
    parser.add_argument('--workers', type=int, default=1)
    args = parser.parse_args()
    verify_binaries()
    stages = stage_definitions()
    for name in args.stages:
        if (ROOT / ('results-' + name)).exists():
            raise ValueError('stage output already exists: results-' + name)
    env = os.environ.copy()
    for key in list(env):
        if key.startswith('NETZ_KCP_'):
            env.pop(key)
    def run_stage(name):
        command, checker = stages[name]
        with (ROOT / (name + '-run.log')).open('x') as log:
            run = subprocess.run(command, cwd=REPO, env=env, stdout=log, stderr=subprocess.STDOUT)
        row = dict(stage=name, command=command, driver_exit_code=run.returncode)
        if run.returncode == 0:
            with (ROOT / (name + '-check.log')).open('x') as log:
                checked = subprocess.run(checker, cwd=REPO, env=env, stdout=log, stderr=subprocess.STDOUT)
            row['check_exit_code'] = checked.returncode
        print(name, {k: v for k, v in row.items() if k.endswith('exit_code')}, flush=True)
        return row
    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        receipts = list(executor.map(run_stage, args.stages))
    args.receipts.write_text(json.dumps(receipts, indent=2) + '\n')
    if any(row['driver_exit_code'] or row.get('check_exit_code', 1) for row in receipts):
        raise SystemExit(1)


if __name__ == '__main__':
    main()
