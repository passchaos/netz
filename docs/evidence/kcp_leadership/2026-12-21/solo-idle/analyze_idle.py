"""Attribute link idle time inside a capped solo UDP transfer."""
from bisect import bisect_right
from collections import Counter, defaultdict
import json
from pathlib import Path
import statistics
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ack-clock'))
from analyze_sender import load_sender, time_median

MS = 1_000_000
STARTUP_MS = 150
CAPACITY = 1_250_000


def timeline(trace):
    starts, ends = [], []
    gaps = []
    ack_delivery = []
    previous = 0
    for flow, direction, size, arrival, finish, forwarded, compact_ack in trace['events']:
        assert flow == 0
        if finish is None:
            continue
        begin = max(arrival, previous)
        assert finish == begin + (size * 1_000_000_000 + CAPACITY - 1) // CAPACITY
        if begin > previous:
            gaps.append((previous, begin))
        previous = finish
        if direction == 0 and size >= 1000:
            starts.append(begin)
            ends.append(finish)
        assert forwarded >= finish + 10 * MS
        if direction == 1 and compact_ack:
            if ack_delivery and finish <= ack_delivery[-1][1]:
                ack_delivery[-1] = (ack_delivery[-1][0], max(ack_delivery[-1][1], forwarded))
            else:
                ack_delivery.append((finish, forwarded))
    return starts[0], ends[-1], gaps, ack_delivery


def overlap_time(spans, arrivals):
    total = index = 0
    for begin, end in spans:
        while index < len(arrivals) and arrivals[index][1] <= begin:
            index += 1
        scan = index
        while scan < len(arrivals) and arrivals[scan][0] < end:
            low, high = arrivals[scan]
            total += min(end, high) - max(begin, low)
            scan += 1
    return total


def attribute(spans, samples):
    times = [row.now for row in samples]
    periods = Counter()
    windows = defaultdict(list)
    for left, right in spans:
        index = bisect_right(times, left) - 1
        assert index >= 0
        while left < right:
            current = samples[index]
            end = min(right, times[index + 1]) if index + 1 < len(times) else right
            cuts = [left, *sorted({p for p in (current.head, current.blocked) if left < p < end}), end]
            for begin, stop in zip(cuts, cuts[1:]):
                duration = stop - begin
                state = current.state(begin)
                if state == 'waiting_for_ack_credit' and current.window < current.cwnd:
                    state = 'waiting_for_flow_credit'
                if duration:
                    periods[state] += duration
                    windows[state].append((current.cwnd, duration))
            index += 1
            left = end
    return ({state: ticks / MS for state, ticks in periods.items()},
            {state: time_median(values) for state, values in windows.items()})


def inspect(path):
    receipt = json.loads(path.read_text())
    assert not receipt['failures'] and receipt['solo'] and not receipt['step']
    rows = []
    for t in receipt['trials']:
        label, pair = t['label'], t['pair']
        folder = path.parent / f'{pair}-{label}'
        raw = json.loads((folder/'relay.json').read_text())
        lo, hi, gaps, ack_delivery = timeline(raw)
        startup = min(lo + STARTUP_MS * MS, hi)
        trace = None
        record = t['records'][0]['client']
        if label.endswith('-candidate'):
            trace = load_sender(folder/'0-client.log', raw['origin_ns'])
            assert trace[0].now <= lo and trace[-1].now >= hi
            assert trace[-1].timeouts + trace[-1].fast_retries == record['kcp_retransmits']
        phases = {}
        for phase, left, right in (('startup', lo, startup), ('later', startup, hi)):
            clipped = [(max(a, left), min(b, right)) for a, b in gaps if max(a, left) < min(b, right)]
            report = dict(span_ms=(right - left) / MS, idle_ms=sum(b-a for a,b in clipped)/MS)
            if label != 'quic-control':
                report['idle_with_ack_in_delivery_ms'] = overlap_time(clipped, ack_delivery) / MS
            if trace:
                report['idle_by_state_ms'], report['median_cwnd_during_idle'] = attribute(clipped, trace)
            phases[phase] = report
        initial = None if trace is None else next((row.cwnd for row in reversed(trace) if row.now <= lo), None)
        rows.append(dict(label=label, pair=pair, retries=record['kcp_retransmits'], initial_cwnd=initial,
                         mbps=record['total_bytes'] * 8000 / record['elapsed_ns'], phases=phases))
    grouped = defaultdict(list)
    for row in rows:
        grouped[row['label']].append(row)
    summaries = {}
    for label, records in grouped.items():
        phases = {}
        for phase in ('startup','later'):
            group = [row['phases'][phase] for row in records]
            phases[phase] = {metric: statistics.median(item[metric] for item in group) for metric in ('span_ms','idle_ms')}
            if label != 'quic-control':
                phases[phase]['idle_with_ack_in_delivery_ms'] = statistics.median(item['idle_with_ack_in_delivery_ms'] for item in group)
            states = sorted({state for item in group for state in item.get('idle_by_state_ms', {})})
            if states:
                phases[phase]['idle_by_state_ms'] = {state: statistics.median(item['idle_by_state_ms'].get(state, 0) for item in group)
                                                     for state in states}
        summaries[label] = dict(mbps=statistics.median(row['mbps'] for row in records), phases=phases)
    return dict(transfers=len(rows), startup_ms=STARTUP_MS, summary=summaries, runs=rows)


if __name__ == '__main__':
    print(json.dumps(inspect(Path(sys.argv[1])), indent=2))
