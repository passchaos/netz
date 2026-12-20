"""Verify peer receipts and attribute duration of shared-serializer gaps."""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass
import hashlib
import itertools
import json
from pathlib import Path
import re
import statistics
import sys

CAPPED_BPS = 1250000
PHASE_MS = 120
MIN_ATTRIBUTED_GAP_MS = 2


@dataclass(frozen=True)
class Sample:
    event: str
    now: int
    una: int
    next: int
    window: int
    cwnd: int
    ssthresh: int
    queued: int
    buffered: int
    minimum_rtt: int
    srtt: int
    rto: int
    head_retry: int
    sent: int
    timeouts: int
    fast: int

    def state(self):
        if self.queued == 0:
            return 'queue_empty'
        if self.window == 0:
            return 'zero_window'
        if (self.next - self.una) % (1 << 32) < self.window:
            return 'window_has_credit'
        if self.window < self.cwnd:
            return 'flow_window_full'
        if self.buffered < self.window:
            return 'sequence_span_full'
        return 'congestion_window_full'


def sender(path, relay_start_ms):
    lines = [line for line in path.read_text().splitlines() if line.startswith('CCWINDOW ')]
    header = re.fullmatch(r'CCWINDOW count=(\d+) overflow=0', lines[0])
    assert header and int(header[1]) == len(lines) - 1
    modulus = 1 << 32
    samples = []
    for line in lines[1:]:
        token, values = line.removeprefix('CCWINDOW ').split(' ', 1)
        sample = [int(n) for n in values.strip('{} ').split(', ')]
        sample[0] += round((relay_start_ms - sample[0]) / modulus) * modulus
        assert token in ('ack', 'flush', 'queue')
        samples.append(Sample(token, *sample))
    assert all(a.now <= b.now and a.sent <= b.sent for a, b in zip(samples, samples[1:]))
    first_payload = next(sample for sample in samples if sample.event == 'queue' and sample.queued >= 2)
    assert abs(first_payload.now - relay_start_ms) < 5, (first_payload, relay_start_ms)
    return samples


def attribute(gaps, events, phase_boundary, offset=0.5):
    times = [sample.now + offset for sample in events]
    totals = defaultdict(Counter)
    for start, end in gaps:
        if end - start < MIN_ATTRIBUTED_GAP_MS:
            continue
        for phase, low, high in (('startup', start, min(end, phase_boundary)),
                                 ('later', max(start, phase_boundary), end)):
            if high <= low:
                continue
            index = bisect_right(times, low) - 1
            while low < high:
                next_event = times[index + 1] if index + 1 < len(times) else high
                boundary = min(high, next_event)
                category = events[index].state() if index >= 0 else 'unknown'
                totals[phase][category] += max(0, boundary - low)
                index += 1
                low = boundary
    return {phase: dict(records) for phase, records in totals.items()}


def inspect(row, events=None):
    timeline, relay = row['relay_timeline'], row['relay']
    assert relay['bandwidth_bytes_s'] == CAPPED_BPS and relay['shared_bandwidth']
    observed = Counter(item[2] for item in timeline)
    assert [observed[i] + relay['dropped'][i] for i in range(2)] == relay['seen']
    assert all(t[0] <= u[0] and t[1] <= u[1] for t, u in zip(timeline, timeline[1:]))
    large = [i for i, row in enumerate(timeline) if row[2] == 0 and row[3] >= 1000]
    begin, end = large[0], large[-1]
    first_at = timeline[begin][0] * 1000
    prior = timeline[begin][1] * 1000
    gaps = []
    for arrival, finish, _, wire_size in timeline[begin + 1:end + 1]:
        start = (finish - wire_size / CAPPED_BPS) * 1000
        assert abs(start - max(arrival * 1000, prior)) < 0.001
        if start - prior > 0.001:
            gaps.append((prior, start))
        prior = finish * 1000
    startup_end = first_at + PHASE_MS
    totals = dict(startup=sum(max(0, min(end, startup_end) - start) for start, end in gaps),
                  later=sum(max(0, end - max(start, startup_end)) for start, end in gaps))
    result = dict(span_ms=prior - first_at, idle_ms=totals, large_forward=len(large),
                  gap_count=len(gaps), largest_gap_ms=max((end - start for start, end in gaps), default=0),
                  retransmits=row['records']['client']['kcp_retransmits'],
                  queue_drop_count=sum(relay['queue_dropped']), throughput_mib_s=row['throughput_mib_s'])
    if events:
        result['attributed_ms'] = attribute(gaps, events, startup_end)
        result['clock_sensitivity'] = [attribute(gaps, events, startup_end, offset) for offset in (0, 1)]
        result['first_timeout_ms'] = next((s.now - first_at for s in events if s.timeouts), None)
        result['first_fast_retry_ms'] = next((s.now - first_at for s in events if s.fast), None)
        result['cwnd_at_120ms'] = next(s.cwnd for s in reversed(events) if s.now <= startup_end)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('results', type=Path)
    args = parser.parse_args()
    sys.path.insert(0, str(Path(__file__).resolve().parents[5] / 'tools/interop/kcp'))
    from benchmark import expected_checksum, record

    matrix = json.loads(args.results.read_text())
    assert not matrix['failures'], matrix['failures']
    for build in matrix['binaries'].values():
        assert hashlib.sha256(Path(build['path']).read_bytes()).hexdigest() == build['sha256']
    rows, seen = [], set()
    group = defaultdict(list)
    for row in matrix['trials']:
        size, variant, protocol, pair = (row[k] for k in ('size', 'variant', 'protocol', 'pair'))
        identity = (size, (variant, protocol), pair)
        assert identity not in seen
        seen.add(identity)
        output = args.results.parent / str(size) / variant
        checksum = expected_checksum('bulk', 1, 32768, size, 0)
        peer_logs = {role: output / f'rtt20_rate10-bulk-32768-r{pair}-{protocol}-{role}.log'
                     for role in ('client', 'server')}
        for role, path in peer_logs.items():
            receipt = record(path)
            assert receipt == row['records'][role] and receipt['checksum'] == checksum and receipt['total_bytes'] == size
            assert row['resources'][role]['exit_code'] == 0
        timeline = row['relay_timeline']
        first_large = next(item for item in timeline if item[2] == 0 and item[3] >= 1000)
        events = sender(peer_logs['client'], first_large[0] * 1000) if variant == 'native_trace' else None
        if events:
            assert events[-1].timeouts + events[-1].fast == row['records']['client']['kcp_retransmits']
        data = inspect(row, events)
        rows.append(dict(size=size, variant=variant, protocol=protocol, pair=pair, **data))
        group[size, variant, protocol].append(data)
    expected = set(itertools.product((524288, 2097152), map(tuple, matrix['cases']), range(1, matrix['pairs']+1)))
    assert seen == expected
    summary = []
    for (size, variant, protocol), selected in group.items():
        item = dict(size=size, variant=variant, protocol=protocol, count=len(selected),
                    startup_idle_ms=statistics.median(r['idle_ms']['startup'] for r in selected),
                    later_idle_ms=statistics.median(r['idle_ms']['later'] for r in selected),
                    queue_drops=sum(r['queue_drop_count'] for r in selected),
                    throughput_mib_s=statistics.median(r['throughput_mib_s'] for r in selected))
        if variant == 'native_trace':
            item['attributed_ms'] = {}
            for phase in ('startup', 'later'):
                tallies = [r['attributed_ms'].get(phase, {}) for r in selected]
                state_names = sorted({name for tally in tallies for name in tally})
                item['attributed_ms'][phase] = {name: statistics.median(t.get(name, 0) for t in tallies)
                                               for name in state_names}
        summary.append(item)
    print(json.dumps(dict(verified_transfers=len(seen), startup_limit_ms=PHASE_MS,
                         minimum_attributed_gap_ms=MIN_ATTRIBUTED_GAP_MS, medians=summary, trials=rows), indent=2))


if __name__ == '__main__':
    main()
