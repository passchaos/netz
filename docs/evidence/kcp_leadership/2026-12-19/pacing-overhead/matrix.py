#!/usr/bin/env python3
"""Run final paced QUIC matrices and default/enabled concurrent quality gates."""
from concurrent.futures import ThreadPoolExecutor
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[4]
NATIVE = REPO / 'zig-out/bin/netz-kcp-pacingfast-qualified-production'
SCALING = REPO / 'zig-out/bin/netz-kcp-pacingfast-qualified-scaling'
QUIC = REPO / 'zig-out/bin/netz-kcp-pacingfast-qualified-quic-bench'
TOOLS = REPO / 'tools/interop/kcp'


def run(stage):
    name, command, checker = stage
    receipt = dict(stage=name, command=command, checker=checker)
    with (ROOT / (name + '-driver.log')).open('x') as log:
        result = subprocess.run(command, cwd=REPO, stdout=log, stderr=subprocess.STDOUT)
    receipt['exit_code'] = result.returncode
    if result.returncode == 0:
        with (ROOT / (name + '-audit.log')).open('x') as log:
            result = subprocess.run(checker, cwd=REPO, stdout=log, stderr=subprocess.STDOUT)
        receipt['audit_exit_code'] = result.returncode
    (ROOT / (name + '-receipt.json')).write_text(json.dumps(receipt, indent=2) + '\n')
    print(name, receipt, flush=True)
    return receipt


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--label', default='qualified')
    parser.add_argument('--stage-prefix', default='final')
    parser.add_argument('--verification-log', type=Path)
    parser.add_argument('--stages', nargs='+', default=['quic-auto', 'quic-cap1250000', 'default-scaling', 'enabled-scaling'])
    parser.add_argument('--workers', type=int, default=2)
    args = parser.parse_args()
    release = (args.verification_log or ROOT / 'release.log').read_text()
    if not all(text in release for text in ('test-kcp success', 'interop-kcp success', 'build-kcp-native-peer success',
                                           'build-kcp-scaling-peer success', 'build-kcp-quic-bench success')):
        raise ValueError('final ReleaseFast/official-C verification is incomplete')
    for binary in (NATIVE, SCALING):
        manifest = json.loads(binary.with_suffix('.manifest.json').read_text())
        if hashlib.sha256(binary.read_bytes()).hexdigest() != manifest['binary_sha256']:
            raise ValueError('fixed binary differs')
        for name, digest in manifest['runtime_sources'].items():
            if hashlib.sha256((REPO / name).read_bytes()).hexdigest() != digest:
                raise ValueError('final runtime source differs: ' + name)
    environment = os.environ.copy()
    for name in list(os.environ):
        if name.startswith('NETZ_KCP_'):
            os.environ.pop(name)
    stages = []
    for label, rate, cpus, mask in [('auto', 0, [4, 5, 6], '0,4,5,6'), ('cap1250000', 1250000, [7, 8, 9], '3,7,8,9')]:
        if 'quic-' + label not in args.stages:
            continue
        name = args.stage_prefix + '-quic-' + label
        command = ['taskset', '-c', mask, sys.executable, str(TOOLS / 'production/quic/run.py'), str(NATIVE), str(QUIC),
                   '--native-startup', '10', '128', '--native-pacing-rate', str(rate), '--pairs', '8', '--cpus', *map(str, cpus),
                   '--output', str(ROOT / name)]
        checker = [sys.executable, str(TOOLS / 'production/quic/check.py'), str(ROOT / name / 'results.json')]
        stages.append((name, command, checker))
    for label, baseline, cpus, mask, extra in [
        ('default', REPO / 'zig-out/bin/netz-kcp-startup-candidate-scaling', [1, 2], '0,1,2', []),
        ('enabled', SCALING, [12, 13], '3,12,13', ['--candidate-pacing-rate', '0']),
    ]:
        if label + '-scaling' not in args.stages:
            continue
        name = args.stage_prefix + '-' + label + '-scaling'
        command = ['taskset', '-c', mask, sys.executable, str(TOOLS / 'scaling/compare_native.py'), str(baseline), str(SCALING),
                   '--pairs', '8', '--iterations', '100', '--counts', '1', '8', '64', '256', '--payloads', '64', '1024',
                   '--fec', 'off', 'on', '--shapes', 'native_shared', 'native_isolated', '--cpus', *map(str, cpus),
                   *extra, '--output', str(ROOT / name)]
        checker = [sys.executable, str(TOOLS / 'scaling/check_native.py'), str(ROOT / name / 'results.json'), '--qualification']
        stages.append((name, command, checker))
    (ROOT / (args.stage_prefix + '-matrix-plan.json')).write_text(json.dumps(dict(stages=stages, load_before=os.getloadavg(),
                                                                  cpus=sorted(os.sched_getaffinity(0))), indent=2) + '\n')
    try:
        with ThreadPoolExecutor(max_workers=args.workers) as executor:
            receipts = list(executor.map(run, stages))
    finally:
        os.environ.clear()
        os.environ.update(environment)
    (ROOT / (args.stage_prefix + '-matrix-receipts.json')).write_text(json.dumps(receipts, indent=2) + '\n')
    if any(row['exit_code'] or row.get('audit_exit_code', 1) for row in receipts):
        raise SystemExit(1)
    print('PASS final matrices and original raw policy receipts', flush=True)
