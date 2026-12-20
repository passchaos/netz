"""Verify completed UDP receipts, timing, hashes and negotiated record counts."""
import argparse
import hashlib
import itertools
import json
from pathlib import Path

from compare import benchmark, PROTOCOLS, VERSIONS, summarize, workload

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('results', type=Path)
args = parser.parse_args()
r = json.loads(args.results.read_text())
assert r['pairs'] >= 8 and not r['failures']
for binary in r['binaries'].values():
    assert hashlib.sha256(Path(binary['path']).read_bytes()).hexdigest() == binary['sha256']
cases = [tuple(case) for case in r['cases']]
expected = set(itertools.product(cases, PROTOCOLS, VERSIONS, range(1, r['pairs'] + 1)))
seen = set()
new_wire_records = 0
for tr in r['trials']:
    case = tuple(tr[k] for k in ('condition', 'mode', 'payload'))
    condition, mode, payload = case
    protocol, version, pair = (tr[k] for k in ('protocol', 'version', 'pair'))
    key = (case, protocol, version, pair)
    assert key in expected and key not in seen
    seen.add(key)
    total, iterations, warmup = workload(case)
    check = benchmark.expected_checksum(mode, iterations, payload, total, warmup)
    for role in ('client', 'server'):
        log = args.results.parent / version / f'{condition}-{mode}-{payload}-r{pair}-{protocol}-{role}.log'
        receipt = benchmark.record(log)
        assert receipt == tr['records'][role]
        assert (receipt['role'], receipt['protocol'], receipt['mode'], receipt['total_bytes'],
                receipt['payload_bytes'], receipt['iterations'], receipt['warmup'], receipt['checksum']) == (
                    role, protocol, mode, total, payload, iterations, warmup, check)
        resource = tr['resources'][role]
        assert resource['exit_code'] == 0 and resource['rss_samples'] > 0
        assert min(receipt['sent_bytes'], receipt['received_bytes']) > 0
    if mode == 'bulk':
        assert abs(total * 1e9 / tr['records']['client']['elapsed_ns'] / 1048576 - tr['throughput_mib_s']) < 1e-9
    else:
        assert 0 < tr['records']['client']['p50_ns'] <= tr['records']['client']['p99_ns']
    if condition == 'loopback':
        assert tr['wire_counts'] is None
    else:
        for side in ('client', 'server'):
            count = tr['wire_counts'][side]
            assert count['invalid_extent'] == 0 and count['acks'] >= count['records']
            assert 0 <= count['records'] <= tr['records'][side]['sent_datagrams']
            assert 0 <= count['bytes'] <= tr['records'][side]['sent_bytes']
            if version == 'baseline':
                assert count['records'] == 0
            else:
                new_wire_records += count['records']
assert seen == expected
assert (new_wire_records > 0) == any(case[0] != 'loopback' for case in cases)
assert r['summary'] == summarize(r['trials'], cases, r['pairs'])
print(json.dumps(dict(verified_transfers=len(seen), paired_rows=len(r['summary']),
                      compact_ack_records=new_wire_records), indent=2))
