"""Audit every paced-link transfer against raw peer and resource receipts."""
import argparse
import hashlib
import itertools
import json
from pathlib import Path

from compare_links import PROTOCOLS, summary
from benchmark import expected_checksum, record
from pacing.policy import record as pacing_record

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('results', type=Path)
parser.add_argument('--reverse-outage', action='store_true')
args = parser.parse_args()
result = json.loads(args.results.read_text())
assert not result['failures'] and result['pairs'] >= 8
assert result["native_pacing_rate"] == 0
for binary in result['binaries'].values():
    assert hashlib.sha256(Path(binary['path']).read_bytes()).hexdigest() == binary['sha256']
expected = set(itertools.product(
    map(tuple, result['cases']), PROTOCOLS, range(1, result['pairs'] + 1), result['binaries']))
checksums = {size: expected_checksum('bulk', 1, 32768, size, 0) for _, size in result['cases']}
actual = set()
for trial in result['trials']:
    condition, size, protocol, pair, label = (trial[key] for key in ('condition', 'size', 'protocol', 'pair', 'version'))
    identity = ((condition, size), protocol, pair, label)
    assert identity in expected and identity not in actual, identity
    actual.add(identity)
    for role in ('server', 'client'):
        path = args.results.parent / str(size) / label / f'{condition}-bulk-32768-r{pair}-{protocol}-{role}.log'
        peer = record(path)
        assert peer == trial['records'][role]
        assert (peer['total_bytes'], peer['checksum'], peer['role'], peer['protocol']) == (
            size, checksums[size], role, protocol), path
        receipt = trial['resources'][role]
        assert receipt['exit_code'] == 0 and receipt['rss_samples'] > 0
        fields = [json.loads(line) for line in path.read_text().splitlines() if line.startswith('{')]
        assert [row['congestion_startup'] for row in fields if 'congestion_startup' in row] == [
            dict(initial_window=1, slow_start_threshold=2, verified_connections=1)], path
        pacing_record(path, 0, 1, required=True)
    nanos = trial['records']['client']['elapsed_ns']
    assert nanos > 0 and abs(size * 1e9 / nanos / 1048576 - trial['throughput_mib_s']) < 1e-9
    if args.reverse_outage:
        outage = trial['reverse_outage']
        assert size == 2097152 and condition == 'rtt20_rate10'
        assert outage['after_large_forward_datagrams'] == 320 and outage['duration_ms'] == 120
        assert 0 < outage['dropped_datagrams'] <= trial['relay']['dropped'][1]
        assert trial['records']['client']['kcp_retransmits'] > 0
assert actual == expected and result['summary'] == summary(result['trials'])
print(json.dumps(dict(verified_transfers=len(actual), paired_rows=len(result['summary'])), indent=2))
