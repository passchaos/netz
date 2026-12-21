"""Join buffered sender samples to real UDP relay ingress on the same clock."""
import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
from statistics import median
import sys

MS = 1_000_000
CAPACITY = 1_250_000


@dataclass
class Sample:
    event: str
    ns: int
    wire_bytes: int
    cwnd: int
    minimum_rtt_ms: int
    smoothed_rtt_ms: int
    rto_ms: int
    probing: int
    plan_bytes_s: int
    actual_bytes_s: int
    queued: int
    timeout_retries: int
    fast_retries: int

    def describe(self, origin):
        return dict(ms=(self.ns - origin) / MS, cwnd=self.cwnd,
                    minimum_rtt_ms=self.minimum_rtt_ms, smoothed_rtt_ms=self.smoothed_rtt_ms,
                    plan_mbit_s=self.plan_bytes_s * 8 / 1e6,
                    actual_mbit_s=self.actual_bytes_s * 8 / 1e6,
                    probing=bool(self.probing), queued=self.queued)


def load(path):
    rows = [line.split(maxsplit=2) for line in path.read_text().splitlines() if line.startswith('PACE ')]
    count, overflow = (int(part.partition('=')[2]) for part in rows[0][1:])
    assert count == len(rows) - 1 and overflow == 0
    samples = [Sample(kind, *map(int, re.findall(r'\d+', values))) for _, kind, values in rows[1:]]
    assert all(sample.event in ('rate', 'direct', 'drain') for sample in samples)
    assert all(a.ns <= b.ns for a, b in zip(samples, samples[1:]))
    return samples


def inspect(path, audit):
    matrix = json.loads(path.read_text())
    checked = audit(path)
    assert matrix['solo'] and matrix['total'] == 2097152 and matrix['candidate_wire_burst'] == 2
    assert matrix['binaries']['native'] == matrix['binaries']['candidate']
    result = {}
    for trial in matrix['trials']:
        label, pair = trial['label'], trial['pair']
        directory = path.parent / f'{pair}-{label}'
        trace = json.loads((directory / 'relay.json').read_text())
        origin = trace['origin_ns']
        forward = [(origin + at, size, finish) for _, direction, size, at, finish, _, _ in trace['events']
                   if direction == 0]
        start = next(at for at, size, _ in forward if size >= 1000)
        first_drop = next((at for at, _, finish in forward if finish is None), None)
        samples = load(directory / '0-client.log')
        for sample in samples:
            if sample.event != 'rate' or sample.minimum_rtt_ms < 5:
                continue
            window = (sample.cwnd * 13 + 9) // 10 if label.startswith('fec-') else sample.cwnd
            assert sample.plan_bytes_s == window * 1280 * 1250 // sample.smoothed_rtt_ms
            assert sample.actual_bytes_s >= sample.plan_bytes_s
        # Match the first large dispatch to ingress. A drain sample records
        # just after the send call, which can race relay receipt on its CPU.
        dispatch = [sample for sample in samples if sample.event != 'rate' and sample.wire_bytes >= 1000]
        assert abs(start - dispatch[0].ns) < 5 * MS
        end = start + 120 * MS
        startup = [sample for sample in samples if start <= sample.ns < end]
        rates = [sample for sample in startup if sample.event == 'rate']
        latest = next(sample for sample in reversed(samples) if sample.ns <= start)
        rate_sequence = [latest, *rates]
        peak = max(rate_sequence, key=lambda item: item.plan_bytes_s)
        crossing = next((sample for sample in rate_sequence if sample.plan_bytes_s > CAPACITY), None)
        exit_probe = next((sample for sample in rate_sequence if not sample.probing), None)
        row = dict(pair=pair, first_dispatch_lead_ms=(start - dispatch[0].ns) / MS,
                   start=latest.describe(start), pre120_peak=peak.describe(start),
                   above_capacity=None if crossing is None else crossing.describe(start),
                   exit_probe=None if exit_probe is None else exit_probe.describe(start),
                   first_drop=None)
        if first_drop is not None:
            before = next(sample for sample in reversed(samples) if sample.ns <= first_drop)
            lo = first_drop - 20 * MS
            incoming = sum(size for at, size, _ in forward if lo <= at < first_drop)
            row['first_drop'] = dict(ms=(first_drop - start) / MS,
                                     ingress_previous_20ms_mbit_s=incoming * 8 / 20_000,
                                     sender=before.describe(start))
        result.setdefault(label, []).append(row)

    grouped = {}
    for label, rows in result.items():
        summaries = {}
        for event in ('start', 'pre120_peak', 'above_capacity', 'exit_probe', 'first_drop'):
            observed = [row[event] for row in rows if row[event] is not None]
            summaries[event] = {'n': len(observed)}
            if observed:
                summaries[event].update({key: median(row[key] for row in observed)
                                         for key, value in observed[0].items()
                                         if type(value) in (int, float)})
        grouped[label] = dict(summary=summaries, trials=rows)
    return dict(verified_transfers=checked['verified_flows'], duplex=matrix.get('duplex', False),
                binaries=matrix['binaries'], groups=grouped)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--suite', type=Path, required=True)
    parser.add_argument('results', type=Path, nargs='+')
    args = parser.parse_args()
    sys.path.insert(0, str(args.suite.resolve()))
    from check import audit
    print(json.dumps({path.parent.name: inspect(path, audit) for path in args.results}, indent=2))
