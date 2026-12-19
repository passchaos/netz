#!/usr/bin/env python3
"""Recheck retained pacing-queue stages and preserve every resource cost."""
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
        raise ValueError('failed final attempts: ' + name)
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
    stages = ['final-quic-auto', 'final-quic-cap1250000',
              'final-default-scaling', 'final-enabled-scaling', 'final-default-followup',
              'final-default-bulk', 'final-go-default', 'final-go-auto', 'final-go-cap1250000',
              'final-go-scaling-default', 'final-go-scaling-auto', 'final-go-scaling-cap1250000',
              'enabled-old-vs-new', 'default-old-vs-new', 'default-bulk-old-vs-new']
    present = [name for name in stages if (ROOT / name / 'results.json').exists()]
    with ThreadPoolExecutor(max_workers=2) as executor:
        rows = list(executor.map(audit, present))
    report = dict(stages=rows, verified_transfers=sum(r['transfers'] for r in rows),
                  passed_stage_transfers=sum(r['transfers'] for r in rows if r['status'] == 'passed'),
                  raw_peer_receipts=2 * sum(r['transfers'] for r in rows))
    (ROOT / 'all-stage-audit.json').write_text(json.dumps(report, indent=2) + '\n')
    adverse = []
    for name in present:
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
