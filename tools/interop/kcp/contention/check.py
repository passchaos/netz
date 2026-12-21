"""Replay relay admission and compare verified concurrent bulk transfers."""
import argparse
from collections import deque
import hashlib
import json
from pathlib import Path
import random
import statistics

from run import PAYLOAD, TOTAL, expected_checksum, flow_policies, profiles, record
from congestion import records as startup
from pacing.policy import record as pacing_record
from protection import policy as fec_policy

from link import DELAY_NS, LARGE, QUEUE_BYTES, NS_PER_SECOND, STEPS, work_ns_bytes
from phases import measure, summarize


def quantiles(values):
    ordered = sorted(values)
    if not ordered:
        return None
    return [statistics.median(ordered), ordered[(len(ordered) * 95 - 1) // 100]]


def link_stats(trace, flows):
    # Reconstruct the bytes held by the relay at every ingress event. The
    # timestamp after sendto determines when queued bytes were released.
    releases = deque(sorted((row[5], row[2]) for row in trace['events'] if row[5] is not None))
    bytes_pending = peak = last_arrival = 0
    available = [0, 0]
    last_forwarded = [0, 0]
    duplex = trace.get('duplex', False)
    assert type(duplex) is bool
    windows = [None] * flows
    large_arrivals = [[] for _ in range(flows)]
    ack_departures = [[] for _ in range(flows)]
    departures = []
    drops = [0] * flows
    steps = [tuple(step) for step in trace.get('steps', [])]
    if 'steps' in trace:
        first = {}
        for flow, direction, size, arrival, _, _, _ in trace['events']:
            if direction == 0 and size >= LARGE:
                first.setdefault(flow, arrival)
        assert len(first) == flows
        anchor = max(first.values())
        assert steps == [(anchor + offset, rate) for offset, rate in STEPS]
    for flow, direction, size, arrival, finish, forwarded, compact_ack in trace['events']:
        assert 0 <= flow < flows and direction in (0, 1) and size > 0
        assert arrival >= last_arrival and type(compact_ack) is bool
        last_arrival = arrival
        while releases and releases[0][0] <= arrival:
            bytes_pending -= releases.popleft()[1]
        assert bytes_pending >= 0
        if finish is None:
            assert bytes_pending + size > QUEUE_BYTES and forwarded is None
            drops[flow] += 1
            continue
        lane = direction if duplex else 0
        start = max(arrival, available[lane])
        assert finish > start and bytes_pending + size <= QUEUE_BYTES
        assert work_ns_bytes(start, finish - 1, steps) < size * NS_PER_SECOND <= work_ns_bytes(start, finish, steps)
        assert forwarded is not None and forwarded >= finish + DELAY_NS
        available[lane] = finish
        bytes_pending += size
        peak = max(peak, bytes_pending)
        assert forwarded >= last_forwarded[lane]
        last_forwarded[lane] = forwarded
        # On a duplex link the overlap and utilization refer to the
        # forward serializer. Reverse traffic still counts toward admission.
        if not duplex or direction == 0:
            departures.append((flow, direction, start, finish, arrival))
        if direction == 0 and size >= LARGE:
            if windows[flow] is None:
                windows[flow] = (start, finish)
            else:
                windows[flow] = (windows[flow][0], finish)
            large_arrivals[flow].append(arrival)
        if direction == 1 and compact_ack:
            ack_departures[flow].append(forwarded)
    assert peak == trace['peak_bytes'] and all(window is not None for window in windows)
    begin = max(window[0] for window in windows)
    end = min(window[1] for window in windows)
    assert end > begin, 'flows have no overlapping forward traffic'
    midpoint = (begin + end) // 2
    forward_time = [0] * flows
    late_forward_time = [0] * flows
    occupied = 0
    idle = []
    previous = begin
    for flow, direction, start, finish, _ in departures:
        lo, hi = max(start, begin), min(finish, end)
        if lo >= hi:
            continue
        if lo > previous:
            idle.append(lo - previous)
        previous = hi
        occupied += hi - lo
        if direction == 0:
            if steps:
                forward_time[flow] += work_ns_bytes(lo, hi, steps)
                if hi > midpoint:
                    late_forward_time[flow] += work_ns_bytes(max(lo, midpoint), hi, steps)
            else:
                forward_time[flow] += hi - lo
                late_forward_time[flow] += max(0, hi - max(lo, midpoint))
    assert sum(idle) + occupied == end - begin

    def gaps(events):
        in_window = [event for event in events if begin <= event <= end]
        return quantiles([b - a for a, b in zip(in_window, in_window[1:])])

    start_offset = windows[0][0] - windows[1][0] if flows == 2 else None
    ingress_offset = large_arrivals[0][0] - large_arrivals[1][0] if flows == 2 else None
    result = dict(overlap_ns=end - begin, start_offset_ns=start_offset,
                ingress_offset_ns=ingress_offset,
                forward_share=[value / sum(forward_time) for value in forward_time],
                late_forward_share=[value / sum(late_forward_time) for value in late_forward_time],
                busy_fraction=occupied / (end - begin), drops=drops,
                idle_gap_ns=quantiles(idle), large_ingress_gap_ns=[gaps(items) for items in large_arrivals],
                compact_ack_gap_ns=[gaps(items) for items in ack_departures])
    if steps:
        result['phases'] = measure(departures, trace['events'], begin, end, steps, flows)
        result['forward_span_ns'] = max(item[1] for item in windows) - min(item[0] for item in windows)
    return result


def paired(values):
    rng = random.Random(93173)
    boot = sorted(statistics.median(rng.choices(values, k=len(values))) for _ in range(5000))
    return dict(ratio=statistics.median(values), ci95=[boot[124], boot[4874]])


def audit(path):
    matrix = json.loads(path.read_text())
    assert not matrix['failures'], matrix['failures']
    assert len(set(matrix['cpus'])) == 5 and matrix['controller_cpu'] not in matrix['cpus']
    for build in matrix['binaries'].values():
        assert hashlib.sha256(Path(build['path']).read_bytes()).hexdigest() == build['sha256']
    has_candidate = 'candidate' in matrix['binaries']
    cases = profiles(has_candidate, matrix.get('profiles'))
    assert cases
    recorded = [tuple(row) if len(row) == 4 else (*row, 'native') for row in matrix['rows']]
    assert recorded == cases
    policies = {label: (protocol, paced) for label, protocol, paced, _ in cases}
    keys = {(label, pair) for label in policies for pair in range(1, matrix['pairs'] + 1)}
    rows = {}
    total = matrix.get('total', TOTAL)
    competitor = matrix.get('competitor', 'quic')
    checksum = expected_checksum('bulk', 1, PAYLOAD, total, 0)
    for trial in matrix['trials']:
        label, pair = trial['label'], trial['pair']
        assert (label, pair) in keys and (label, pair) not in rows
        if 'worker_cpus' in trial:
            swap = not matrix['solo'] and competitor == 'matched' and matrix['head_start_ms'] == 0 and pair % 2 == 0
            cpus = matrix['cpus']
            assert trial['primary_first'] == swap
            assert trial['worker_cpus'] == ([*cpus[2:4], *cpus[:2], cpus[4]] if swap else cpus)
        where = path.parent / f'{pair}-{label}'
        protocol, paced = policies[label]
        selected = flow_policies(protocol, paced, matrix['solo'], competitor)
        elapsed = []
        retx = []
        for flow, (expected, pacing_enabled) in enumerate(selected):
            for role in ('client', 'server'):
                peer_path = where / f'{flow}-{role}.log'
                peer = record(peer_path)
                assert peer == trial['records'][flow][role]
                assert (peer['protocol'], peer['role'], peer['mode'], peer['iterations'], peer['payload_bytes'],
                        peer['total_bytes'], peer['checksum']) == (expected, role, 'bulk', 1, PAYLOAD, total, checksum)
                resource = trial['resources'][flow][role]
                assert resource['exit_code'] == 0 and resource['rss_samples'] > 0
                native = expected != 'quic'
                rate = matrix.get('pacing_rate', 0) if native and pacing_enabled else None
                pace = pacing_record(peer_path, rate, 1, required=native)
                assert native or pace is None
                startup.validate(startup.record(peer_path), startup.DEFAULT, native)
                fec_policy.validate(fec_policy.record(peer_path, required=native), None,
                                    expected == 'native_fec_cc', 1, native=native, required=native)
                if role == 'client':
                    assert peer['elapsed_ns'] > 0
                    elapsed.append(peer['elapsed_ns'])
                    retx.append(peer['kcp_retransmits'])
        trace = json.loads((where / 'relay.json').read_text())
        assert ('steps' in trace) == matrix.get('step', False)
        assert trace.get('duplex', False) == matrix.get('duplex', False)
        result = link_stats(trace, len(selected))
        rows[label, pair] = dict(label=label, pair=pair, elapsed_ns=elapsed, retransmits=retx, **result)
    assert set(rows) == keys
    medians = []
    for label in policies:
        subset = [row for (name, _), row in rows.items() if name == label]
        def numbers(field):
            return [statistics.median(values) for values in zip(*(row[field] for row in subset))]

        kcp_acks = [row['compact_ack_gap_ns'][0] for row in subset if row['compact_ack_gap_ns'][0]]
        medians.append(dict(label=label, client_mib_s=[total * 1e9 / value / 1048576 for value in numbers('elapsed_ns')],
                            forward_share=numbers('forward_share'),
                            late_forward_share=numbers('late_forward_share'),
                            overlap_ns=statistics.median(r['overlap_ns'] for r in subset),
                            start_offset_ns=None if matrix['solo'] else statistics.median(r['start_offset_ns'] for r in subset),
                            ingress_offset_ns=None if matrix['solo'] else statistics.median(r['ingress_offset_ns'] for r in subset),
                            busy_fraction=statistics.median(r['busy_fraction'] for r in subset),
                            drops=numbers('drops'), retransmits=numbers('retransmits'),
                            compact_ack_gap_ns=[statistics.median(v[i] for v in kcp_acks) for i in range(2)] if kcp_acks else None))
        if matrix.get('step'):
            medians[-1]['phases'] = summarize(subset)
            medians[-1]['forward_span_ns'] = statistics.median(row['forward_span_ns'] for row in subset)
    pacing_throughput = {}
    for mode in ('plain', 'fec'):
        baseline, candidate = mode + '-unpaced', mode + '-paced'
        if baseline not in policies or candidate not in policies:
            continue
        pacing_throughput[mode] = paired([rows[baseline, pair]['elapsed_ns'][0] / rows[candidate, pair]['elapsed_ns'][0]
                                          for pair in range(1, matrix['pairs'] + 1)])
    candidate = {}
    for label, protocol, _, build in cases:
        if not has_candidate or protocol == 'quic' or build != 'native':
            continue
        pairs = [(rows[label, pair], rows[label + '-candidate', pair]) for pair in range(1, matrix['pairs'] + 1)]
        candidate[label] = dict(throughput=paired([old['elapsed_ns'][0] / new['elapsed_ns'][0] for old, new in pairs]),
                                forward_share=paired([new['forward_share'][0] / old['forward_share'][0] for old, new in pairs]))
        if matrix.get('step') and not matrix['solo']:
            candidate[label]['competitor_throughput'] = paired([old['elapsed_ns'][1] / new['elapsed_ns'][1] for old, new in pairs])
            candidate[label]['forward_span'] = paired([new['forward_span_ns'] / old['forward_span_ns'] for old, new in pairs])
    return dict(verified_flows=sum(len(row['elapsed_ns']) for row in rows.values()), groups=len(keys),
                solo=matrix['solo'], head_start_ms=matrix['head_start_ms'],
                native_lead_ms=matrix.get('native_lead_ms', 0), rows=list(rows.values()),
                medians=medians, paced_throughput=pacing_throughput, candidate=candidate)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('results', type=Path)
    args = parser.parse_args()
    print(json.dumps(audit(args.results), indent=2))
