"""Validate parity diagnostics against completed peer receipts."""
import argparse
import json
from pathlib import Path
import statistics
import sys

REPO = Path(__file__).resolve().parents[5]
sys.path.insert(0, str(REPO / 'tools/interop/kcp'))
from benchmark import expected_checksum, record

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('root', type=Path)
parser.add_argument('inputs', type=Path)
args = parser.parse_args()
inputs = json.loads(args.inputs.read_text())
summary = {}
conditions = ('rtt20_rate10', 'rtt20', 'rtt20_loss1')
checksum = expected_checksum('bulk', 1, 32768, 524288, 0)
for label, folder in (
    ('baseline', 'trace'),
    ('early_group', 'candidate-trace'),
    ('prefetch16', 'prefetch16-trace'),
):
    directory = args.root / folder
    experiment = json.loads((directory / 'results.json').read_text())
    assert experiment['binary_sha256'] == inputs[label + '_binary_sha256']
    trials = experiment['trials']
    keys = {(trial['condition'], trial['pair']) for trial in trials}
    assert len(trials) == 12 and keys == {(c, i) for c in conditions for i in range(1, 5)}
    rows = []
    for trial in trials:
        condition, pair = (trial[k] for k in ('condition', 'pair'))
        paths = {role: directory / f'{condition}-bulk-32768-r{pair}-native_fec_cc-{role}.log'
                 for role in ('client', 'server')}
        for role, path in paths.items():
            receipt = record(path)
            assert receipt == trial['records'][role]
            assert receipt['checksum'] == checksum and receipt['total_bytes'] == 524288
        data = paths['client'].read_text().splitlines()
        entries = [line.split()[1:] for line in data if line.startswith('FECTRACE ')]
        parity = [entry for entry in entries if entry[0] == 'parity']
        assert entries and sum(int(p[8]) for p in parity) <= trial['records']['client']['sent_bytes']
        adaptive = next((entry for entry in entries if entry[0] == 'seal' and entry[9] == 'true'), None)
        rows.append(dict(condition=condition, pair=pair, parity_records=len(parity),
                         parity_bytes=sum(int(p[8]) for p in parity),
                         parity_waiting_for_report=sum(int(p[4]) >= 32 and p[5] == 'false' for p in parity),
                         first_adaptive_group=int(adaptive[1]) if adaptive else None,
                         retransmits=trial['records']['client']['kcp_retransmits']))
    summary[label] = dict(trials=rows, medians={
        c: {metric: statistics.median(row[metric] for row in rows if row['condition'] == c)
            for metric in ('parity_records', 'parity_bytes', 'parity_waiting_for_report', 'retransmits')}
        for c in conditions})
print(json.dumps(summary, indent=2))
