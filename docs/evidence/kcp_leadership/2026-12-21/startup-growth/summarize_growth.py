"""Audit and compare paced startup images with the same relay and workload."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'duplex-cap'))
from analyze import audit, phases, summarize


def inspect(path):
    matrix = json.loads(path.read_text())
    assert matrix['binaries']['native']['sha256'] != matrix['binaries']['candidate']['sha256']
    assert matrix.get('candidate_wire_burst', 0) == matrix.get('pacing_rate', 0) == 0
    labels = [row[0] for row in matrix['rows']]
    for pair in range(1, matrix['pairs'] + 1):
        order = [row['label'] for row in matrix['trials'] if row['pair'] == pair]
        assert order == (labels if pair % 2 else labels[::-1])
    checked = audit(path)
    rows = []
    for trial, link in zip(matrix['trials'], checked['rows'], strict=True):
        label, pair = trial['label'], trial['pair']
        assert (label, pair) == (link['label'], link['pair'])
        peers = trial['records'][0]
        resources = trial['resources'][0]
        phase_data = {phase: {} for phase in ('startup', 'later')}
        if matrix['solo']:
            trace = json.loads((path.parent / f'{pair}-{label}' / 'relay.json').read_text())
            phase_data = phases(trace)
        modes = ['baseline', 'candidate'] if label == 'quic-control' else [
            'candidate' if label.endswith('-candidate') else 'baseline']
        for mode in modes:
            rows.append(dict(size=matrix['total'], label=label.removesuffix('-candidate'), mode=mode,
                             pair=pair, mbps=matrix['total'] * 8_000 / peers['client']['elapsed_ns'],
                             cpu_s=sum(r['user_s'] + r['system_s'] for r in resources.values()),
                             peak_rss_kib=sum(r['process_peak_rss_kib'] for r in resources.values()),
                             wire_bytes=sum(p['sent_bytes'] for p in peers.values()),
                             retries=link['retransmits'][0], drops=link['drops'][0], phases=phase_data))
    # Odd and even pairs use opposite launch order but summaries align by pair.
    return dict(verified_transfers=checked['verified_flows'], binaries=matrix['binaries'],
                rows=summarize(rows, 'baseline', 'candidate'), shared_link=checked['candidate'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('results', type=Path, nargs='+')
    args = parser.parse_args()
    print(json.dumps({path.parent.name: inspect(path) for path in args.results}, indent=2))
