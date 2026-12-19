#!/usr/bin/env python3
"""Recheck all retained stages and preserve every significant resource cost."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[4]
TOOLS = REPO / 'tools/interop/kcp'


def audit(name):
    path = ROOT / name / 'results.json'
    result = json.loads(path.read_text())
    if result['failures']:
        # These are retained rejected candidates. Verify their successful raw
        # receipts without converting them into a complete qualification.
        if not name.startswith('qualified-quic-'):
            raise ValueError('failed final or baseline attempts: ' + name)
        for trial in result['trials']:
            prefix = '-'.join(str(trial[k]) for k in ('condition', 'mode', 'payload'))
            for role, expected in trial['records'].items():
                log = path.parent / f'{prefix}-r{trial["pair"]}-{trial["protocol"]}-{role}.log'
                raw = [json.loads(line) for line in log.read_text().splitlines() if line.startswith('{"protocol":')]
                if raw != [expected]:
                    raise ValueError('rejected candidate raw receipt differs')
        return dict(stage=name, transfers=len(result['trials']), status='rejected',
                    failed_attempts=result['failures'], checks=[],
                    raw_successful_receipts_verified=2 * len(result['trials']),
                    result_sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    if 'native_security' in result:
        checker = TOOLS / 'production/quic/check.py'
        extra = []
        helper = ROOT.parent / 'congestion-startup/quic_resource_audit.py'
    elif 'counts' in result:
        extra = ['--qualification']
        helper = ROOT.parents[1] / '2026-12-16/instance-wake-boundary/paired_resources.py'
        checker = TOOLS / 'scaling/check.py' if any(t.get('version') == 'go' for t in result['trials']) else TOOLS / 'scaling/check_native.py'
    elif 'requested_conditions' in result:
        checker = TOOLS / 'production/check.py'
        extra = ['--qualification']
        helper = ROOT.parents[1] / '2026-12-17/fec-coding-cost/stock-go-resources.py'
    else:
        checker = TOOLS / 'production/check_native.py'
        extra = []
        helper = ROOT.parents[1] / '2026-12-17/fec-link-control/bulk-resources.py'
    row = dict(stage=name, transfers=len(result['trials']), status='passed',
               result_sha256=hashlib.sha256(path.read_bytes()).hexdigest(), checks=[])
    for label, tool, arguments in [('checker', checker, extra),
                                   ('raw_receipts', ROOT.parent / 'once-capacity/audit_raw.py', []),
                                   ('resources', helper, [])]:
        command = [sys.executable, str(tool), str(path), *arguments]
        run = subprocess.run(command, cwd=REPO, text=True, capture_output=True)
        receipt = dict(label=label, command=command, exit_code=run.returncode,
                       tool_sha256=hashlib.sha256(tool.read_bytes()).hexdigest(), stderr=run.stderr)
        if label == 'resources' and run.returncode == 0:
            computed = json.loads(run.stdout)
            (ROOT / (name + '-resources.json')).write_text(run.stdout)
            receipt['rows'] = len(computed['rows'])
        else:
            receipt['stdout'] = run.stdout
        row['checks'].append(receipt)
    print(name, row['transfers'], [r['exit_code'] for r in row['checks']], flush=True)
    return row


if __name__ == '__main__':
    stages = ['v1-default-bulk', 'v1-default-scaling', 'v1-quic-auto', 'v1-quic-cap1250000',
              'qualified-default-scaling', 'qualified-enabled-scaling', 'qualified-quic-auto', 'qualified-quic-cap1250000',
              'final-default-bulk', 'final-default-scaling', 'final-enabled-scaling', 'final-quic-auto', 'final-quic-cap1250000',
              'final-go-default', 'final-go-auto', 'final-go-cap1250000',
              'final-go-scaling-default', 'final-go-scaling-auto', 'final-go-scaling-cap1250000']
    with ThreadPoolExecutor(max_workers=2) as executor:
        rows = list(executor.map(audit, stages))
    report = dict(stages=rows, verified_transfers=sum(r['transfers'] for r in rows),
                  passed_stage_transfers=sum(r['transfers'] for r in rows if r['status'] == 'passed'),
                  rejected_stage_successful_transfers=sum(r['transfers'] for r in rows if r['status'] == 'rejected'),
                  rejected_attempts=sum(len(r.get('failed_attempts', [])) for r in rows),
                  raw_peer_receipts=2 * sum(r['transfers'] for r in rows))
    (ROOT / 'all-stage-audit.json').write_text(json.dumps(report, indent=2) + '\n')
    adverse = []
    for name in stages:
        result = json.loads((ROOT / name / 'results.json').read_text())
        if result['failures']:
            for row in result['summary']:
                for metric, values in row['metrics'].items():
                    if values['ci95'][1] < 1:
                        adverse.append(dict(stage=name, status='rejected',
                                            identity={k: v for k, v in row.items() if k != 'metrics'},
                                            metric=metric, values=values))
            continue
        resource = json.loads((ROOT / (name + '-resources.json')).read_text())
        for row in resource['rows']:
            for metric, values in row['metrics'].items():
                if values['ci95'][1] < 1:
                    adverse.append(dict(stage=name, identity={k: v for k, v in row.items() if k != 'metrics'},
                                        metric=metric, values=values))
    (ROOT / 'all-adverse-rows.json').write_text(json.dumps(adverse, indent=2) + '\n')
    if any(any(check['exit_code'] for check in row['checks']) for row in rows):
        raise SystemExit(1)
    print('PASS', report['verified_transfers'], 'transfers,', report['raw_peer_receipts'], 'original peer receipts')
