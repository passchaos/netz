"""Compare default and narrow wire bursts on one fixed native image."""
import argparse
import json
from pathlib import Path
from statistics import median
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'duplex-cap'))
from analyze import audit, differences, paired, phases


def summarize(path):
    matrix = json.loads(path.read_text())
    assert matrix['candidate_wire_burst'] > 0
    assert matrix['binaries']['candidate'] == matrix['binaries']['native']
    labels = [row[0] for row in matrix['rows']]
    for pair in range(1, matrix['pairs'] + 1):
        order = [row['label'] for row in matrix['trials'] if row['pair'] == pair]
        assert order == (labels if pair % 2 else labels[::-1])
    checked = audit(path)
    records = {}
    for trial, link in zip(matrix['trials'], checked['rows'], strict=True):
        label, pair = trial['label'], trial['pair']
        assert (label, pair) == (link['label'], link['pair'])
        peers, resources = trial['records'][0], trial['resources'][0]
        receipt = dict(
            mbps=matrix['total'] * 8000 / peers['client']['elapsed_ns'],
            cpu=sum(r['user_s'] + r['system_s'] for r in resources.values()),
            rss=sum(r['process_peak_rss_kib'] for r in resources.values()),
            wire=sum(r['sent_bytes'] for r in peers.values()),
            retries=link['retransmits'][0], drops=link['drops'][0],
        )
        if matrix['solo'] and not matrix['step']:
            trace = json.loads((path.parent / f'{pair}-{label}' / 'relay.json').read_text())
            # Match the previous ACK serialization experiment's phase
            # definitions and ingress window.
            for phase, metrics in phases(trace).items():
                receipt.update({f'{phase}_{metric}': value for metric, value in metrics.items()})
        records[label, pair] = receipt

    rows = {}
    for label, metrics in checked['candidate'].items():
        pairs = [(records[label, i], records[label + '-candidate', i]) for i in range(1, matrix['pairs'] + 1)]
        report = {}
        for metric in pairs[0][0]:
            base, candidate = zip(*[(old[metric], new[metric]) for old, new in pairs])
            if None in base or None in candidate:
                continue
            result = dict(baseline=median(base), candidate=median(candidate))
            if metric in ('mbps', 'cpu', 'wire', 'rss'):
                result.update(paired_ratio=paired([b / a for a, b in zip(base, candidate)]))
            else:
                result.update(paired_difference=differences([b - a for a, b in zip(base, candidate)]))
            report[metric] = result
        if ('quic-control', 1) in records:
            reference = [records['quic-control', i]['mbps'] for i in range(1, matrix['pairs'] + 1)]
            report['goodput_over_quic'] = {
                'baseline': paired([old['mbps'] / q for (old, _), q in zip(pairs, reference)]),
                'candidate': paired([new['mbps'] / q for (_, new), q in zip(pairs, reference)]),
            }
        rows[label] = dict(metrics=report, shared_link=metrics)

    return dict(verified_transfers=checked['verified_flows'], total=matrix['total'], solo=matrix['solo'],
                duplex=matrix.get('duplex', False), step=matrix['step'], pairs=matrix['pairs'],
                wire_burst=matrix['candidate_wire_burst'], pacing_rate=matrix.get('pacing_rate', 0),
                binaries=matrix['binaries'], rows=rows)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('results', nargs='+', type=Path)
    args = parser.parse_args()
    print(json.dumps({path.parent.name: summarize(path) for path in args.results}, indent=2))
