"""Audit paired UDP transfers and attribute cap time to forwarding and feedback."""
import argparse
import json
from pathlib import Path
from statistics import median
import sys

sys.path.insert(0, str(Path.cwd() / 'tools/interop/kcp/contention'))
from check import audit, paired, quantiles
from link import CAPACITY, LARGE, NS_PER_SECOND
from run_pairs import variants

MS = 1_000_000
STARTUP_NS = 150 * MS


def burst_p95(arrivals):
    # Count large datagrams in the trailing millisecond at each ingress.
    first = 0
    counts = []
    for last, time in enumerate(arrivals):
        while arrivals[first] <= time - MS:
            first += 1
        counts.append(last - first + 1)
    return quantiles(counts)[1]


def phases(trace):
    duplex = trace.get('duplex', False)
    available = [0, 0]
    forward = []
    large = []
    large_ingress = []
    acks = []
    for flow, direction, size, arrival, finish, _, compact in trace['events']:
        assert flow == 0
        if direction == 0 and size >= LARGE:
            large_ingress.append(arrival)
        if finish is None:
            continue
        lane = direction if duplex else 0
        start = max(arrival, available[lane])
        assert finish - start == (size * NS_PER_SECOND + CAPACITY - 1) // CAPACITY
        available[lane] = finish
        if direction == 0:
            forward.append((start, finish))
            if size >= LARGE:
                large.append((start, finish))
        elif compact:
            acks.append((arrival, start - arrival))

    begin, end = large[0][0], large[-1][1]
    cut = begin + STARTUP_NS
    assert cut < end
    result = {}
    for phase, low, high in (('startup', begin, cut), ('later', cut, end)):
        busy = sum(max(0, min(high, b) - max(low, a)) for a, b in forward)
        queue = quantiles([wait for arrival, wait in acks if low <= arrival < high])
        result[phase] = dict(forward_idle_ms=(high - low - busy) / MS,
                             compact_ack_wait_p95_ms=None if queue is None else queue[1] / MS,
                             large_ingress_per_ms_p95=burst_p95([a for a in large_ingress if low <= a < high]))
    return result


def differences(values):
    summary = paired(values)
    return dict(delta=summary['ratio'], ci95=summary['ci95'])


def summarize(trials, baseline, treatment):
    groups = {}
    for row in trials:
        groups.setdefault((row['size'], row['label'], row['mode']), []).append(row)
    result = []
    for size, label, mode in groups:
        if mode != baseline:
            continue
        base, test = groups[size, label, baseline], groups[size, label, treatment]
        assert [r['pair'] for r in base] == [r['pair'] for r in test]
        transfer_metrics = ('mbps', 'cpu_s', 'wire_bytes', 'peak_rss_kib', 'retries', 'drops')
        report = {}
        for metric in transfer_metrics:
            old = [r[metric] for r in base]
            new = [r[metric] for r in test]
            interval = paired([b / a for a, b in zip(old, new)]) if all(old) else None
            report[metric] = {baseline: median(old), treatment: median(new), 'paired_ratio': interval}
        report['phases'] = {}
        for phase in ('startup', 'later'):
            report['phases'][phase] = metrics = {}
            for metric in base[0]['phases'][phase]:
                old = [r['phases'][phase][metric] for r in base]
                new = [r['phases'][phase][metric] for r in test]
                if all(v is not None for v in old + new):
                    metrics[metric] = {baseline: median(old), treatment: median(new),
                                       'paired_difference': differences([b - a for a, b in zip(old, new)])}
        if label != 'quic-control':
            report['goodput_over_quic'] = {}
            for layout, native in ((baseline, base), (treatment, test)):
                quic = groups[size, 'quic-control', layout]
                assert [r['pair'] for r in native] == [r['pair'] for r in quic]
                report['goodput_over_quic'][layout] = paired([n['mbps'] / q['mbps'] for n, q in zip(native, quic)])
        result.append(dict(size=size, label=label, **report))
    return result


def inspect(root, sizes, pairs, cap):
    runs = json.loads((root / 'runs.json').read_text())
    order = list(variants(sizes, pairs, cap))
    assert [(r['size'], r['pair'], r['mode']) for r in runs] == [row[:3] for row in order]
    assert all(r['exit_code'] == 0 for r in runs)
    binaries = None
    trials = []
    for size, pair, mode, duplex, rate in order:
        directory = root / str(size) / str(pair) / mode
        path = directory / 'results.json'
        matrix = json.loads(path.read_text())
        assert matrix['solo'] and matrix['total'] == size and matrix['pairs'] == 1 and not matrix['step']
        assert matrix.get('duplex', False) == duplex
        assert matrix.get('pacing_rate', 0) == rate
        assert matrix['profiles'] == (['plain-paced', 'fec-paced', 'quic-control'] if cap else None)
        assert matrix['cpus'] == [4, 5, 7, 8, 6] and matrix['controller_cpu'] == 2
        if binaries is None:
            binaries = matrix['binaries']
        assert matrix['binaries'] == binaries and set(binaries) == {'native', 'quic'}
        checked = audit(path)
        assert checked['verified_flows'] == (3 if cap else 5)
        for row, link in zip(matrix['trials'], checked['rows']):
            label = row['label']
            assert label == link['label']
            trace = json.loads((directory / f'1-{label}' / 'relay.json').read_text())
            peers, resources = row['records'][0], row['resources'][0]
            cpu = sum(r['user_s'] + r['system_s'] for r in resources.values())
            trials.append(dict(size=size, pair=pair, mode=mode, label=label,
                               mbps=size * 8000 / peers['client']['elapsed_ns'],
                               cpu_s=cpu, peak_rss_kib=sum(r['process_peak_rss_kib'] for r in resources.values()),
                               wire_bytes=sum(p['sent_bytes'] for p in peers.values()),
                               retries=link['retransmits'][0], drops=link['drops'][0], phases=phases(trace)))
    result = dict(verified_transfers=len(trials), pairs=pairs, binaries=binaries,
                  summary=summarize(trials, 'shared', 'duplex'), trials=trials)
    if cap:
        result['ceiling'] = cap
        result['ceiling_impact'] = {mode: summarize(trials, mode, mode + '-capped')
                                    for mode in ('shared', 'duplex')}
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    parser.add_argument('--pairs', type=int, default=8)
    parser.add_argument('--sizes', nargs='+', type=int, default=[524288, 2097152])
    parser.add_argument('--cap', type=int, default=0)
    args = parser.parse_args()
    print(json.dumps(inspect(args.output, args.sizes, args.pairs, args.cap), indent=2))
