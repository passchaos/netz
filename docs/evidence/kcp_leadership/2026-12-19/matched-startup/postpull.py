#!/usr/bin/env python3
"""Reverify matched-startup tooling, retained checkers and KCP tests after pull."""
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[4]
BASE = ROOT


def run(name, command):
    log = ROOT / ('postpull-' + name + '.log')
    with log.open('w') as handle:
        result = subprocess.run(command, cwd=REPO, stdout=handle, stderr=subprocess.STDOUT)
    return dict(name=name, command=command, exit_code=result.returncode, log=str(log))


if __name__ == '__main__':
    commands = [
        ('records', ['python3', '-m', 'unittest', 'discover', '-s', 'tools/interop/kcp/congestion', '-p', 'records_test.py', '-v']),
        ('scaling-policy', ['python3', 'tools/interop/kcp/scaling/policy_test.py', '-v']),
        ('production-check-tests', ['python3', 'tools/interop/kcp/production/check_test.py', '-v']),
        ('debug', ['zig', 'build', 'test-kcp', 'run-kcp-echo', '-Doptimize=Debug', '-j2', '--summary', 'all']),
        ('production-check', ['python3', 'tools/interop/kcp/production/check.py', str(BASE / 'production/results.json'), '--qualification']),
        ('scaling-check', ['python3', 'tools/interop/kcp/scaling/check.py', str(BASE / 'scaling/results.json'), '--qualification']),
        ('quic-check', ['python3', 'tools/interop/kcp/production/quic/check.py', str(BASE / 'quic/results.json')]),
        ('production-raw', ['python3', 'docs/evidence/kcp_leadership/2026-12-19/once-capacity/audit_raw.py', str(BASE / 'production/results.json')]),
        ('scaling-raw', ['python3', 'docs/evidence/kcp_leadership/2026-12-19/once-capacity/audit_raw.py', str(BASE / 'scaling/results.json')]),
        ('quic-raw', ['python3', 'docs/evidence/kcp_leadership/2026-12-19/once-capacity/audit_raw.py', str(BASE / 'quic/results.json')]),
    ]
    receipts = [run(name, command) for name, command in commands]
    report = dict(commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=REPO, text=True).strip(),
                  checks=receipts)
    (ROOT / 'postpull-receipts.json').write_text(json.dumps(report, indent=2) + '\n')
    if any(row['exit_code'] for row in receipts):
        raise SystemExit(1)
    print('PASS post-pull matched-startup tooling, checkers, raw receipts and Debug KCP tests')
