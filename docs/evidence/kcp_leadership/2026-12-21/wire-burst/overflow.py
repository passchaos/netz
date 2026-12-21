"""Measure forward wire ingress before the first duplex queue drop."""
import argparse
import json
from pathlib import Path
from statistics import median

WINDOW_NS = 20_000_000


def inspect(path):
    matrix = json.loads(path.read_text())
    assert matrix['solo'] and matrix['duplex'] and not matrix['failures']
    rows = {}
    for trial in matrix['trials']:
        label = trial['label']
        if label == 'quic-control':
            continue
        trace = json.loads((path.parent / f"{trial['pair']}-{label}" / 'relay.json').read_text())
        forward = [(arrival, size, finish) for flow, direction, size, arrival, finish, _, _ in trace['events']
                   if flow == 0 and direction == 0]
        start = next(at for at, size, _ in forward if size >= 1000)
        drops = [at for at, _, finish in forward if finish is None]
        row = dict(pair=trial['pair'], forward_drops=len(drops))
        if drops:
            at = drops[0]
            assert at - start >= WINDOW_NS
            incoming = sum(size for t, size, _ in forward if at - WINDOW_NS <= t < at)
            row.update(first_drop_ms=(at - start) / 1_000_000,
                       ingress_before_drop_mbit_s=incoming * 8000 / WINDOW_NS)
        rows.setdefault(label, []).append(row)
    result = {}
    for label, trials in rows.items():
        dropped = [row for row in trials if row['forward_drops']]
        result[label] = dict(drop_trials=len(dropped),
                             median_forward_drops=median(row['forward_drops'] for row in trials),
                             trials=trials)
        for metric in ('first_drop_ms', 'ingress_before_drop_mbit_s'):
            result[label]['median_' + metric] = median(row[metric] for row in dropped) if dropped else None
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('results', nargs='+', type=Path)
    args = parser.parse_args()
    print(json.dumps({path.parent.name: inspect(path) for path in args.results}, indent=2))
