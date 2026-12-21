"""Join buffered sender samples to the relay's monotonic startup timeline."""
import argparse
import json
from pathlib import Path
import re

FIELDS = ('now_ns', 'wire_bytes', 'cwnd', 'minimum_rtt_ms', 'smoothed_rtt_ms',
          'rto_ms', 'probing', 'plan_rate', 'actual_rate', 'queued_packets',
          'timeout_retries', 'fast_retries', 'send_una', 'send_next',
          'pending_send', 'current_ms')
MS = 1_000_000


def inspect(where, fec, include_samples=False):
    trace = json.loads((where / 'relay.json').read_text())
    events = [event for event in trace['events'] if event[0] == 0 and event[1] == 0]
    start = next(event[3] for event in events if event[2] >= 1000)
    drops = [event[3] for event in events if event[4] is None]
    samples = []
    declared = None
    for line in (where / '0-client.log').read_text().splitlines():
        if line.startswith('PACE count='):
            declared = tuple(map(int, re.findall(r'\d+', line)))
        elif line.startswith('PACE '):
            name = line.split()[1]
            values = list(map(int, re.findall(r'\d+', line.split(name, 1)[1])))
            assert len(values) == len(FIELDS), line
            sample = dict(zip(FIELDS, values))
            sample['event'] = name
            sample['at_ms'] = (sample['now_ns'] - trace['origin_ns'] - start) / MS
            if name == 'rate':
                effective = (sample['cwnd'] * 13 + 9) // 10 if fec else sample['cwnd']
                rtt_ns = 100 * MS if sample['smoothed_rtt_ms'] == 0 else (
                    100_000 if sample['smoothed_rtt_ms'] <= 1 or sample['minimum_rtt_ms'] == 0
                    else sample['smoothed_rtt_ms'] * MS)
                expected = max(1, effective * 1280 * 1_000_000_000 * 5 // (rtt_ns * 4))
                assert sample['plan_rate'] == expected, sample
            samples.append(sample)
    assert declared == (len(samples), 0), declared
    assert all(a['now_ns'] <= b['now_ns'] for a, b in zip(samples, samples[1:]))
    first_drop_ms = (drops[0] - start) / MS if drops else None
    lows = set(range(0, 140, 10))
    if drops:
        at = int(first_drop_ms // 10) * 10
        lows.update(range(max(0, at - 20), at + 30, 10))
    windows = []
    for low in sorted(lows):
        high = low + 10
        departures = [s for s in samples if low <= s['at_ms'] < high and s['event'] in ('direct', 'drain')]
        arrivals = [e for e in events if low * MS <= e[3] - start < high * MS]
        last = next((s for s in reversed(samples) if s['at_ms'] < high), None)
        windows.append(dict(low_ms=low, high_ms=high,
                            sender_wire_mbit_s=sum(s['wire_bytes'] for s in departures) * 8 / 10000,
                            relay_wire_mbit_s=sum(e[2] for e in arrivals) * 8 / 10000,
                            drops=sum(e[4] is None for e in arrivals), last_state=last))
    result = dict(origin_ns=trace['origin_ns'], first_data_ns=start,
                  first_drop_ms=first_drop_ms,
                  total_drops=len(drops), sample_count=len(samples), windows=windows)
    if include_samples:
        result['samples'] = [s for s in samples if -30 <= s['at_ms'] <= 160 or
                             first_drop_ms is not None and abs(s['at_ms'] - first_drop_ms) <= 30]
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('results', type=Path)
    parser.add_argument('--samples', action='store_true', help='include individual startup and first-drop samples')
    args = parser.parse_args()
    matrix = json.loads(args.results.read_text())
    assert not matrix['failures']
    reports = {}
    for trial in matrix['trials']:
        if trial['label'] != 'quic-control':
            key = f"{trial['pair']}-{trial['label']}"
            reports[key] = inspect(args.results.parent / key, 'fec' in trial['label'], args.samples)
    print(json.dumps(reports, indent=2))
