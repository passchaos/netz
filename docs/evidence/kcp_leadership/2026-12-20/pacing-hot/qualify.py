#!/usr/bin/env python3
"""Run final pacing hot-path qualification stages with independent checkers."""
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
NATIVE = BIN / 'netz-kcp-pacing-hot-production'
SCALING = BIN / 'netz-kcp-pacing-hot-scaling'
QUIC = BIN / 'netz-kcp-pacing-hot-quic-bench'
OLD_SCALING = BIN / 'netz-kcp-fec-zero-scaling'


def stage_definitions():
    return {
        'enabled-old-vs-new': (
            ['taskset', '-c', '4,12,13', sys.executable, str(ROOT / 'enabled_compare.py'),
             str(OLD_SCALING), str(SCALING), '--pairs', '8', '--counts', '1', '256', '--payloads', '1024',
             '--fec', 'off', 'on', '--shapes', 'native_shared', 'native_isolated', '--cpus', '12', '13',
             '--output', str(ROOT / 'enabled-old-vs-new')],
            [sys.executable, str(TOOLS / 'scaling/check_native.py'), str(ROOT / 'enabled-old-vs-new/results.json'), '--qualification'],
        ),
        'enabled-scaling': (
            ['taskset', '-c', '4,12,13', sys.executable, str(TOOLS / 'scaling/compare_native.py'),
             str(SCALING), str(SCALING), '--pairs', '8', '--iterations', '100',
             '--counts', '1', '8', '64', '256', '--payloads', '64', '1024', '--fec', 'off', 'on',
             '--shapes', 'native_shared', 'native_isolated', '--cpus', '12', '13',
             '--candidate-pacing-rate', '0', '--output', str(ROOT / 'enabled-scaling')],
            [sys.executable, str(TOOLS / 'scaling/check_native.py'), str(ROOT / 'enabled-scaling/results.json'), '--qualification'],
        ),
        'quic-auto': (
            ['taskset', '-c', '0,4,5,6', sys.executable, str(TOOLS / 'production/quic/run.py'),
             str(NATIVE), str(QUIC), '--native-startup', '10', '128', '--native-pacing-rate', '0',
             '--pairs', '8', '--conditions', 'loopback', 'rtt20', 'rtt20_loss1', 'rtt20_rate10', 'rtt20_burst3', 'rtt20_reorder5',
             '--cpus', '4', '5', '6', '--output', str(ROOT / 'quic-auto')],
            [sys.executable, str(TOOLS / 'production/quic/check.py'), str(ROOT / 'quic-auto/results.json')],
        ),
        'quic-cap1250000': (
            ['taskset', '-c', '3,7,8,9', sys.executable, str(TOOLS / 'production/quic/run.py'),
             str(NATIVE), str(QUIC), '--native-startup', '10', '128', '--native-pacing-rate', '1250000',
             '--pairs', '8', '--conditions', 'loopback', 'rtt20', 'rtt20_loss1', 'rtt20_rate10', 'rtt20_burst3', 'rtt20_reorder5',
             '--cpus', '7', '8', '9', '--output', str(ROOT / 'quic-cap1250000')],
            [sys.executable, str(TOOLS / 'production/quic/check.py'), str(ROOT / 'quic-cap1250000/results.json')],
        ),
    }


def verify_binaries():
    for binary in (NATIVE, SCALING, QUIC, OLD_SCALING):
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
        if (ROOT / name).exists():
            raise ValueError('stage output already exists: ' + name)
    env = os.environ.copy()
    for key in list(env):
        if key.startswith('NETZ_KCP_'):
            env.pop(key)
    def run_stage(name):
        command, checker = stages[name]
        with (ROOT / (name + '-driver.log')).open('x') as log:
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
