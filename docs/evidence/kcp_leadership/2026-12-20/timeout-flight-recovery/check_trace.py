"""Verify the recorded timeout sequence against the original peer log."""
import argparse
import json
from pathlib import Path
import sys

REPO = Path(__file__).resolve().parents[5]
sys.path.insert(0, str(REPO / 'tools/interop/kcp'))
from benchmark import expected_checksum, record

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('results', type=Path)
args = parser.parse_args()
result = json.loads(args.results.read_text())
assert len(result['trials']) == 12 and not result['failures']
fields = ('time', 'una', 'next', 'cwnd', 'threshold', 'srtt', 'minimum_rtt',
          'rto', 'variation', 'queued', 'inflight', 'timeouts', 'fast_retries', 'sent')
for trial in result['trials']:
    size = trial['records']['client']['total_bytes']
    checksum = expected_checksum('bulk', 1, 32768, size, 0)
    name = f"rtt20_rate10-bulk-32768-r{trial['pair']}-{trial['protocol']}"
    for role in ('client', 'server'):
        path = args.results.parent / str(size) / f'{name}-{role}.log'
        receipt = record(path)
        assert receipt == trial['records'][role] and receipt['checksum'] == checksum
    if not (size == 2097152 and trial['protocol'] == 'native_cc' and trial['pair'] == 4):
        continue
    assert trial['relay']['queue_dropped'] == [0, 0]
    lines = (args.results.parent / str(size) / f'{name}-client.log').read_text().splitlines()
    points = [dict(zip(fields, map(int, line.split()[2:]), strict=True)) for line in lines
              if line.startswith('CCTRACE ')]
    first = next(i for i, row in enumerate(points) if row['timeouts'] == 1)
    second = next(i for i, row in enumerate(points) if row['timeouts'] == 2)
    pre_cut, cut, repeat = points[first - 1], points[first], points[second]
    assert (pre_cut['cwnd'], cut['cwnd'], cut['threshold'], repeat['threshold']) == (44, 1, 22, 2)
    assert (repeat['time'] - cut['time'], repeat['una'], repeat['next']) == (1, cut['una'], cut['next'])
    flight_end = next(row for row in points[second:] if row['una'] == cut['next'])
    growth = next(row for row in points[second:] if row['cwnd'] > 1)
    sequence = dict(before=pre_cut, first_timeout=cut, second_timeout=repeat,
                    drained=flight_end, grew=growth,
                    extra_ms_after_drain=growth['time'] - flight_end['time'])
print(json.dumps(dict(verified_transfers=len(result['trials']), recovery=sequence), indent=2))
