#!/usr/bin/env python3
"""Verify paired direct ikcp results against original logs and source hashes."""
import argparse
import hashlib
import json
from pathlib import Path
import statistics


def check(path, binary, minimum):
    r = json.loads(path.read_text())
    assert hashlib.sha256(binary.read_bytes()).hexdigest() == r['binary_sha256']
    for name, digest in r['sources'].items():
        assert hashlib.sha256(Path(name).read_bytes()).hexdigest() == digest, name
    assert r['config']['mtu'] == 1280 and r['config']['send_window'] == r['config']['receive_window'] == 256
    assert r['config']['congestion_control'] is False and len(set(r['cpus'])) == 3
    groups, identities = {}, set()
    for t in r['trials']:
        key = (t['condition'], t['mode'], t['payload'])
        identity = (*key, t['pair'], t['protocol'])
        assert identity not in identities
        identities.add(identity)
        groups.setdefault(key, {}).setdefault(t['protocol'], {})[t['pair']] = t
        for role in ['client', 'server']:
            log = path.parent / f"{t['condition']}-{t['mode']}-{t['payload']}-r{t['pair']}-{t['protocol']}-{role}.log"
            records = [json.loads(x) for x in log.read_text().splitlines() if x.startswith('{"protocol":')]
            assert records == [t['records'][role]] and t['resources'][role]['exit_code'] == 0
        c, s = t['records']['client'], t['records']['server']
        assert c['checksum'] == s['checksum'] and c['total_bytes'] == s['total_bytes']
        payload = t['payload']
        block = bytes((i * 17 + 3) % 256 for i in range(payload))
        count = c['iterations'] if t['mode'] == 'echo' else (c['total_bytes'] + payload - 1) // payload
        expected = 0
        for index in range(count):
            offset = index + c['warmup'] if t['mode'] == 'echo' else index * payload
            current = offset.to_bytes(8, 'little') + block[8:]
            size = payload if t['mode'] == 'echo' else min(payload, c['total_bytes'] - offset)
            expected += sum(current[:size])
        assert c['checksum'] == expected and c['elapsed_ns'] > 0
        if t['mode'] == 'bulk':
            assert abs(t['throughput_mib_s'] - c['total_bytes'] * 1e9 / c['elapsed_ns'] / 1048576) < 1e-9
    for key, protocols in groups.items():
        assert set(protocols) == {'netz_immediate', 'ikcp_immediate', 'netz_batch', 'ikcp_batch'}
        pairs = set(protocols['netz_immediate'])
        assert pairs == set(range(1, len(pairs) + 1)) and len(pairs) >= minimum
        assert all(set(trials) == pairs for trials in protocols.values())
    for row in r['summary']:
        g = groups[row['condition'], row['mode'], row['payload']]
        native, reference = g['netz_' + row['policy']], g['ikcp_' + row['policy']]
        metric = lambda t: t['throughput_mib_s'] if row['mode'] == 'bulk' else t['records']['client']['p50_ns'] / 1e6
        ratios = [metric(native[p]) / metric(reference[p]) if row['mode'] == 'bulk' else metric(reference[p]) / metric(native[p]) for p in native]
        assert abs(row['paired_speedup'] - statistics.median(ratios)) < 1e-9
        assert row['wins'] == sum(x > 1 for x in ratios) and row['pairs'] == len(native)
    assert len(r['summary']) == len(groups) * 2
    return {'verified_trials': len(identities), 'summary_rows': len(r['summary']), 'minimum_pairs': min(len(g['netz_immediate']) for g in groups.values()), 'binary_sha256': r['binary_sha256']}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('results', type=Path)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--min-pairs', type=int, default=8)
    args = parser.parse_args()
    print(json.dumps(check(args.results, args.binary, args.min_pairs), indent=2))


if __name__ == '__main__':
    main()
