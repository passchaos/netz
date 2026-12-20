"""Count timeout retransmissions selected before the first advancing ACK."""
from collections import defaultdict
import argparse
import hashlib
import json
from pathlib import Path
import re
import statistics
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[5] / 'tools/interop/kcp'))
from benchmark import expected_checksum, record


MS = 1_000_000


def analyze(path, version):
    matrix = json.loads(path.read_text())
    assert not matrix['failures']
    assert matrix['cases'] == [['rtt20_rate10', 2097152]]
    for binary in matrix['binaries'].values():
        assert hashlib.sha256(Path(binary['path']).read_bytes()).hexdigest() == binary['sha256']
    checksum = expected_checksum('bulk', 1, 32768, 2097152, 0)
    seen = set()
    runs = []
    for trial in matrix['trials']:
        key = (trial['protocol'], trial['version'], trial['pair'])
        assert key not in seen
        seen.add(key)
        filename = f"rtt20_rate10-bulk-32768-r{trial['pair']}-{trial['protocol']}-client.log"
        directory = path.parent / str(trial['size']) / trial['version']
        for role in ('client', 'server'):
            receipt = record(directory / filename.replace('-client.log', f'-{role}.log'))
            assert receipt == trial['records'][role] and receipt['total_bytes'] == 2097152
            assert receipt['checksum'] == checksum and trial['resources'][role]['exit_code'] == 0
        if trial['version'] != version:
            continue
        raw = (directory / filename).read_text().splitlines()
        trace = [line for line in raw if line.startswith('SENDSTATE ')]
        header = re.fullmatch(r'SENDSTATE count=(\d+) overflow=0', trace[0])
        assert header and int(header[1]) == len(trace) - 1
        states = [line.split(' ', 2)[1:] for line in trace[1:]]
        states = [(tag, [int(n) for n in data.strip('{} ').split(', ')]) for tag, data in states]
        assert states and all(a[1][0] <= b[1][0] for a, b in zip(states, states[1:]))
        assert sum(states[-1][1][14:16]) == trial['records']['client']['kcp_retransmits']
        actions = [list(map(int, line.split()[1:])) for line in raw if line.startswith('TIMEOUT_TRACE ')]
        retries = [r for r in actions if r[0] == 0]
        assert len(retries) <= trial['records']['client']['kcp_retransmits']
        fixture = trial.get('reverse_hold', trial.get('reverse_outage'))
        release = fixture['release_monotonic_ns']
        start = release - fixture.get('milliseconds', fixture.get('duration_ms')) * MS
        due = [r for r in retries if start <= r[1] <= release]
        row = dict(protocol=trial['protocol'], pair=trial['pair'], relay_drops=trial['relay']['dropped'],
                   total_timeouts=len(retries), first_timeout=None)
        if due:
            first = due[0]
            prior = next(data for _, data in reversed(states) if data[0] <= first[1])
            progress = next(data for event, data in states if event == 'ack' and data[0] > first[1])
            first_echo = next((a for a in actions if a[0] == 1 and a[2] == first[2] and a[1] > first[1]), None)
            row['first_timeout'] = dict(before_progress=sum(first[1] <= r[1] < progress[0] for r in retries),
                                        ack_delay_ms=(progress[0] - first[1]) / MS,
                                        latest_srtt_ms=prior[12], minimum_rtt_ms=prior[11], previous_cwnd=prior[1],
                                        echoed_original=first_echo is not None and first_echo[4] == first[3] and first[5] == 1)
        runs.append(row)
    assert seen == {(protocol, name, pair) for protocol in ('native_cc', 'native_fec_cc')
                    for name in ('baseline', 'candidate') for pair in range(1, matrix['pairs'] + 1)}
    grouped = defaultdict(list)
    for row in runs:
        if row['first_timeout']:
            grouped[row['protocol']].append(row['first_timeout'])
    summary = {name: dict(count=len(rows), median_before_progress=statistics.median(r['before_progress'] for r in rows),
                          median_ack_delay_ms=statistics.median(r['ack_delay_ms'] for r in rows),
                          original_echoes=sum(r['echoed_original'] for r in rows)) for name, rows in grouped.items()}
    return dict(traces=len(runs), summary=summary, runs=runs)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('results', type=Path)
    parser.add_argument('--version', choices=('baseline', 'candidate'), default='candidate')
    args = parser.parse_args()
    print(json.dumps(analyze(args.results, args.version), indent=2))
