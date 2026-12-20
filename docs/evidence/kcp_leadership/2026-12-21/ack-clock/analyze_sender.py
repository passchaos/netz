"""Correlate the sender's stable state with the shared UDP serializer."""
from collections import Counter, defaultdict
from dataclasses import dataclass
import json
from pathlib import Path
import re
import statistics
import sys

MASK = (1 << 32) - 1
MS = 1_000_000


@dataclass(frozen=True)
class Sender:
    event: str
    now: int
    cwnd: int
    window: int
    una: int
    next: int
    transmitted: int
    queued: int
    buffered: int
    paced: int
    blocked: int
    head: int
    minimum_rtt: int
    srtt: int
    rto: int
    timeouts: int
    fast_retries: int
    probing: int

    def state(self, when):
        unsent = (self.next - self.transmitted) & MASK
        if self.paced and self.head > when:
            return 'waiting_for_paced_send'
        if unsent and self.blocked > when:
            return 'waiting_for_pacing_admission'
        if not (self.queued or unsent or self.paced):
            return 'application_queue_empty'
        if self.paced or unsent:
            return 'admitted_or_due'
        if self.window == 0:
            return 'zero_window'
        if (self.next - self.una) & MASK >= self.window:
            return 'waiting_for_ack_credit'
        return 'credit_available'


def load_sender(path, origin):
    lines = [line for line in path.read_text().splitlines() if line.startswith('SENDSTATE ')]
    header = re.fullmatch(r'SENDSTATE count=(\d+) overflow=0', lines[0])
    assert header and int(header[1]) == len(lines) - 1
    samples = []
    for line in lines[1:]:
        event, values = line.removeprefix('SENDSTATE ').split(' ', 1)
        values = list(map(int, values.strip('{} ').split(', ')))
        values[0] -= origin
        for index in (9, 10):
            values[index] = (values[index] - origin) if values[index] else 0
        samples.append(Sender(event, *values))
    assert samples[0].now > 0 and all(a.now <= b.now for a, b in zip(samples, samples[1:]))
    return samples


def relay_windows(relay):
    lower, upper = {}, {}
    waits = []
    available = 0
    for flow, direction, size, arrival, finish, forwarded, ack in relay['events']:
        if finish is None:
            continue
        start = max(available, arrival)
        available = finish
        if direction == 0 and size >= 1000:
            lower.setdefault(flow, start)
            upper[flow] = finish
            if flow == 0:
                waits.append(('data', start, arrival, forwarded))
        if flow == 0 and direction == 1 and ack:
            waits.append(('ack', start, arrival, forwarded))
    return lower[0], max(lower.values()), min(upper.values()), waits


def p95_ms(values):
    values = sorted(values)
    return values[(len(values) * 95 - 1) // 100] / MS if values else None


def time_median(samples):
    accumulated = 0
    total = sum(duration for _, duration in samples)
    for value, duration in sorted(samples):
        accumulated += duration
        if accumulated * 2 >= total:
            return value
    raise ValueError('empty sender interval')


def phase(samples, waits, start, end):
    limits = Counter()
    cwnd, outstanding, srtt = [], [], []
    for sample, following in zip(samples, samples[1:]):
        low, high = max(start, sample.now), min(end, following.now)
        if high <= low:
            continue
        duration = high - low
        cwnd.append((sample.cwnd, duration))
        outstanding.append(((sample.transmitted - sample.una) & MASK, duration))
        srtt.append((sample.srtt, duration))
        # Credits can become eligible between trace transitions.
        points = [low, *sorted({t for t in (sample.blocked, sample.head) if low < t < high}), high]
        for left, right in zip(points, points[1:]):
            limits[sample.state(left)] += right - left
    assert sum(limits.values()) == end - start
    progress = [sample.now for sample in samples if sample.event == 'ack' and start <= sample.now < end]
    forwarded = sorted(sent for kind, _, _, sent in waits if kind == 'ack' and start <= sent < end)
    return dict(duration_ns=end - start, cwnd=time_median(cwnd), sent_sequence_span=time_median(outstanding),
                srtt_ms=time_median(srtt), state_fraction={key: value / (end - start) for key, value in limits.items()},
                ack_progress_count=len(progress), ack_progress_gap_p95_ms=p95_ms([b - a for a, b in zip(progress, progress[1:])]),
                relay_ack_gap_p95_ms=p95_ms([b - a for a, b in zip(forwarded, forwarded[1:])]),
                relay_queue_p95_ms={kind: p95_ms([begin - arrive for tag, begin, arrive, _ in waits
                                                 if tag == kind and start <= begin < end]) for kind in ('data', 'ack')})


def analyze(path):
    results = json.loads(path.read_text())
    assert not results['failures']
    trace_runs = []
    for trial in results['trials']:
        if not trial['label'].endswith('-candidate'):
            continue
        where = path.parent / f"{trial['pair']}-{trial['label']}"
        relay = json.loads((where / 'relay.json').read_text())
        samples = load_sender(where / '0-client.log', relay['origin_ns'])
        first, low, high, waits = relay_windows(relay)
        assert samples[0].now <= low and samples[-1].now >= high
        stop_probing = next((s for s in samples if s.now >= first and s.probing == 0), None)
        phases = [low, *(point for point, _ in relay['steps']), high]
        measured = {index: phase(samples, waits, max(low, start), min(high, end))
                    for index, (start, end) in enumerate(zip(phases, phases[1:])) if max(low, start) < min(high, end)}
        assert samples[-1].timeouts + samples[-1].fast_retries == trial['records'][0]['client']['kcp_retransmits']
        trace_runs.append(dict(label=trial['label'].removesuffix('-candidate'), pair=trial['pair'],
                               exit_ms=(stop_probing.now - first) / MS if stop_probing else None,
                               exit_cwnd=stop_probing.cwnd if stop_probing else None,
                               exit_srtt=stop_probing.srtt if stop_probing else None,
                               exit_min_rtt=stop_probing.minimum_rtt if stop_probing else None,
                               phases=measured))
    groups = defaultdict(list)
    for row in trace_runs:
        groups[row['label']].append(row)
    summary = {}
    for label, selected in groups.items():
        summary[label] = {}
        for index in range(4):
            phases = [row['phases'][index] for row in selected if index in row['phases']]
            states = sorted({key for item in phases for key in item['state_fraction']})
            if not phases:
                continue
            summary[label][index] = {k: statistics.median(item[k] for item in phases if item[k] is not None)
                                     for k in ('cwnd', 'sent_sequence_span', 'srtt_ms', 'ack_progress_gap_p95_ms', 'relay_ack_gap_p95_ms')
                                     if any(item[k] is not None for item in phases)}
            summary[label][index]['state_fraction'] = {key: statistics.median(item['state_fraction'].get(key, 0) for item in phases)
                                                       for key in states}
    return dict(trace_runs=len(trace_runs), summary=summary, runs=trace_runs)


if __name__ == '__main__':
    print(json.dumps(analyze(Path(sys.argv[1])), indent=2))
