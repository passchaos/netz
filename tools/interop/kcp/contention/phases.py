"""Measure use and forward sharing during each bandwidth phase."""
import statistics

from link import CAPACITY, NS_PER_SECOND

RECOVERY_BIN_NS = 50_000_000


def measure(departures, events, begin, end, steps, flows):
    boundaries = [(begin, CAPACITY), *steps]
    phases = []
    for index, (phase_start, rate) in enumerate(boundaries):
        low = max(begin, phase_start)
        high = min(end, boundaries[index + 1][0]) if index + 1 < len(boundaries) else end
        if high <= low:
            continue
        occupied = 0
        forward = [0] * flows
        waits = []
        bins = [0] * ((high - low) // RECOVERY_BIN_NS)
        for flow, direction, start, finish, arrival in departures:
            lo, hi = max(start, low), min(finish, high)
            if lo >= hi:
                continue
            occupied += hi - lo
            if direction == 0:
                forward[flow] += hi - lo
                if low <= start < high:
                    waits.append(start - arrival)
            for slot in range((lo - low) // RECOVERY_BIN_NS, min(len(bins), (hi - low - 1) // RECOVERY_BIN_NS + 1)):
                left = low + slot * RECOVERY_BIN_NS
                bins[slot] += min(hi, left + RECOVERY_BIN_NS) - max(lo, left)
        # A recovery point needs two full consecutive 50 ms windows with
        # at least 90% occupancy. Count from the advertised bandwidth step.
        recovery = next((low - phase_start + i * RECOVERY_BIN_NS for i, (a, b) in enumerate(zip(bins, bins[1:]))
                         if min(a, b) * 10 >= 9 * RECOVERY_BIN_NS), None)
        waits.sort()
        drops = [0] * flows
        for flow, _, _, arrival, finish, _, _ in events:
            if finish is None and low <= arrival < high:
                drops[flow] += 1
        phases.append(dict(index=index, rate=rate, duration_ns=high - low,
                           busy_fraction=occupied / (high - low), recovery_ns=recovery,
                           forward_wait_p95_ns=waits[(len(waits) * 95 - 1) // 100] if waits else None,
                           drops=drops,
                           forward_bytes=[value * rate / NS_PER_SECOND for value in forward],
                           forward_share=[value / sum(forward) for value in forward] if sum(forward) else None))
    return phases


def summarize(rows):
    result = []
    for index in range(4):
        phases = [phase for row in rows for phase in row['phases'] if phase['index'] == index]
        if not phases:
            continue
        recovery = [phase['recovery_ns'] for phase in phases if phase['recovery_ns'] is not None]
        waits = [phase['forward_wait_p95_ns'] for phase in phases if phase['forward_wait_p95_ns'] is not None]
        shares = [phase['forward_share'][0] for phase in phases if phase['forward_share'] is not None]
        result.append(dict(index=index, rate=phases[0]['rate'], count=len(phases),
                           busy_fraction=statistics.median(phase['busy_fraction'] for phase in phases),
                           recovery_ns=statistics.median(recovery) if recovery else None,
                           recovered=len(recovery), forward_wait_p95_ns=statistics.median(waits) if waits else None,
                           drops=[statistics.median(counts) for counts in zip(*(phase['drops'] for phase in phases))],
                           primary_forward_share=statistics.median(shares) if shares else None))
    return result
