#!/usr/bin/env python3
"""Run final default-bulk and pinned-Go qualification stages with independent checkers."""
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
NATIVE = BIN / 'netz-kcp-pacingfast-qualified-production'
SCALING = BIN / 'netz-kcp-pacingfast-qualified-scaling'
STARTUP_PRODUCTION = BIN / 'netz-kcp-startup-candidate-production'
GO_PRODUCTION = BIN / 'kcp-go-production-baseline'
GO_SCALING = BIN / 'kcp-go-scaling-verified'


def stage_definitions():
    common = ['--pairs', '8', '--conditions', 'loopback', 'rtt20', 'rtt20_loss1',
              'rtt20_rate10', 'rtt20_burst3', 'rtt20_reorder5', '--cases', 'echo', 'bulk',
              '--fec', 'off', 'on', '--congestion', 'on']
    return {
        'final-default-bulk': (
            ['taskset', '-c', '0,1,2,3', sys.executable, str(TOOLS / 'production/compare_native.py'),
             str(STARTUP_PRODUCTION), str(NATIVE), '--pairs', '8', '--cpus', '1', '2', '3',
             '--output', str(ROOT / 'final-default-bulk')],
            [sys.executable, str(TOOLS / 'production/check_native.py'), str(ROOT / 'final-default-bulk/results.json')],
        ),
        'final-go-default': (
            ['taskset', '-c', '0,4,12,13', sys.executable, str(TOOLS / 'production/run.py'),
             str(NATIVE), str(GO_PRODUCTION), '--native-startup', '10', '128', *common,
             '--cpus', '12', '13', '4', '--output', str(ROOT / 'final-go-default')],
            [sys.executable, str(TOOLS / 'production/check.py'), str(ROOT / 'final-go-default/results.json'), '--qualification'],
        ),
        'final-go-auto': (
            ['taskset', '-c', '1,5,6,7', sys.executable, str(TOOLS / 'production/run.py'),
             str(NATIVE), str(GO_PRODUCTION), '--native-startup', '10', '128', '--native-pacing-rate', '0', *common,
             '--cpus', '5', '6', '7', '--output', str(ROOT / 'final-go-auto')],
            [sys.executable, str(TOOLS / 'production/check.py'), str(ROOT / 'final-go-auto/results.json'), '--qualification'],
        ),
        'final-go-cap1250000': (
            ['taskset', '-c', '2,3,8,9', sys.executable, str(TOOLS / 'production/run.py'),
             str(NATIVE), str(GO_PRODUCTION), '--native-startup', '10', '128', '--native-pacing-rate', '1250000', *common,
             '--cpus', '8', '9', '2', '--output', str(ROOT / 'final-go-cap1250000')],
            [sys.executable, str(TOOLS / 'production/check.py'), str(ROOT / 'final-go-cap1250000/results.json'), '--qualification'],
        ),
        'final-go-scaling-default': (
            ['taskset', '-c', '4,12,13', sys.executable, str(TOOLS / 'scaling/run.py'),
             str(SCALING), str(GO_SCALING), '--pairs', '8', '--iterations', '100',
             '--counts', '1', '8', '64', '256', '--payloads', '64', '1024', '--fec', 'off', 'on',
             '--cpus', '12', '13', '--output', str(ROOT / 'final-go-scaling-default')],
            [sys.executable, str(TOOLS / 'scaling/check.py'), str(ROOT / 'final-go-scaling-default/results.json'), '--qualification'],
        ),
        'final-go-scaling-auto': (
            ['taskset', '-c', '5,6,7', sys.executable, str(TOOLS / 'scaling/run.py'),
             str(SCALING), str(GO_SCALING), '--pairs', '8', '--iterations', '100',
             '--counts', '1', '8', '64', '256', '--payloads', '64', '1024', '--fec', 'off', 'on',
             '--cpus', '5', '6', '--native-pacing-rate', '0', '--output', str(ROOT / 'final-go-scaling-auto')],
            [sys.executable, str(TOOLS / 'scaling/check.py'), str(ROOT / 'final-go-scaling-auto/results.json'), '--qualification'],
        ),
        'final-go-scaling-cap1250000': (
            ['taskset', '-c', '8,9,3', sys.executable, str(TOOLS / 'scaling/run.py'),
             str(SCALING), str(GO_SCALING), '--pairs', '8', '--iterations', '100',
             '--counts', '1', '8', '64', '256', '--payloads', '64', '1024', '--fec', 'off', 'on',
             '--cpus', '8', '9', '--native-pacing-rate', '1250000', '--output', str(ROOT / 'final-go-scaling-cap1250000')],
            [sys.executable, str(TOOLS / 'scaling/check.py'), str(ROOT / 'final-go-scaling-cap1250000/results.json'), '--qualification'],
        ),
    }


def verify_binaries():
    for binary in (NATIVE, SCALING):
        manifest = json.loads(binary.with_suffix('.manifest.json').read_text())
        if hashlib.sha256(binary.read_bytes()).hexdigest() != manifest['binary_sha256']:
            raise ValueError('final binary differs: ' + str(binary))
    for binary in (GO_PRODUCTION, GO_SCALING):
        manifest = json.loads(binary.with_suffix('.manifest.json').read_text())
        if hashlib.sha256(binary.read_bytes()).hexdigest() != manifest['binary_sha256']:
            raise ValueError('reference binary differs: ' + str(binary))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stages', nargs='+', choices=list(stage_definitions()))
    parser.add_argument('--plan', type=Path)
    parser.add_argument('--receipts', type=Path, default=ROOT / 'final-extra-receipts.json')
    parser.add_argument('--workers', type=int, default=2)
    args = parser.parse_args()
    verify_binaries()
    stages = stage_definitions()
    for name in args.stages:
        command, checker = stages[name]
        if (ROOT / name).exists():
            raise ValueError('stage output already exists: ' + name)
    if args.plan is not None:
        args.plan.write_text(json.dumps({name: stages[name][0] for name in args.stages}, indent=2) + '\n')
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
