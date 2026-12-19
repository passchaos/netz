#!/usr/bin/env python3
"""Check every fixed-native scaling pair's identity, coverage and summary."""
import argparse
import json
from pathlib import Path
import compare_native as compare


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('result', type=Path)
    parser.add_argument('--qualification', action='store_true')
    args = parser.parse_args()
    r = json.loads(args.result.read_text())
    if r['failures']:
        raise ValueError('failed attempts retained')
    if args.qualification and (r['pairs'] < 8 or r['iterations'] < 100):
        raise ValueError('eight full rounds required')
    expected = {(count, payload, fec == 'on', shape, pair, label) for count in r['counts'] for payload in r['payloads']
                for fec in r['fec_profiles'] for shape in r['shapes'] for pair in range(1, r['pairs'] + 1) for label in ['baseline', 'candidate']}
    actual = set()
    for trial in r['trials']:
        key = tuple(trial[k] for k in ['count', 'payload', 'fec', 'version', 'pair', 'build'])
        if key in actual:
            raise ValueError('duplicate transfer')
        actual.add(key)
        name = f"n{trial['count']}-p{trial['payload']}-fec{int(trial['fec'])}-r{trial['pair']}-{trial['version']}"
        for role in ['client', 'server']:
            log = args.result.parent / trial['build'] / f'{name}-{role}.log'
            if compare.scaling.production.udp.record(log) != trial['records'].get(role):
                raise ValueError('raw completed record mismatch')
            if 'native_pacing_rates' in r:
                policy = compare.scaling.pacing_policy.record(log, r['native_pacing_rates'][trial['build']],
                                                             trial['count'], trial['build'] == 'candidate')
                if policy != trial.get('pacing_policies', {}).get(role):
                    raise ValueError('raw pacing policy mismatch')
        if 'native_fec_policies' in r and 'fec_policies' in trial:
            if set(trial['fec_policies']) != {'client', 'server'}:
                raise ValueError('missing FEC policy peer')
            requested = r['native_fec_policies'][trial['build']]
            for role in ['client', 'server']:
                log = args.result.parent / trial['build'] / f'{name}-{role}.log'
                policy = compare.scaling.fec_policy.record(log, required=requested is not None)
                if policy != trial['fec_policies'][role]:
                    raise ValueError('raw FEC policy mismatch')
                compare.scaling.fec_policy.validate(policy, requested, trial['fec'], trial['count'])
        elif r.get('native_fec_policies', {}).get(trial['build']) is not None:
            raise ValueError('requested FEC policy is unverified')
        checksum = compare.scaling.checksum(trial['count'], trial['iterations'], trial['payload'])
        if set(trial['records']) != {'server', 'client'} or set(trial['resources']) != {'server', 'client'}:
            raise ValueError('missing peer')
        for role, record in trial['records'].items():
            if (record['protocol'], record['role'], record['connections'], record['iterations'], record['payload_bytes'],
                record['total_bytes'], record['checksum']) != (trial['version'], role, trial['count'], trial['iterations'],
                trial['payload'], trial['count'] * trial['iterations'] * trial['payload'], checksum):
                raise ValueError('byte identity mismatch')
            resource = trial['resources'][role]
            if resource['exit_code'] != 0 or (resource.get('process_peak_rss_kib') or 0) <= 0 or resource['rss_samples'] <= 0:
                raise ValueError('failed peer or missing process memory')
            if min(record['sent_bytes'], record['received_bytes']) <= 0:
                raise ValueError('missing transport traffic')
        client = trial['records']['client']
        if not 0 < client['p50_ns'] <= client['p99_ns'] or client['elapsed_ns'] <= 0:
            raise ValueError('invalid timing')
        rate = client['total_bytes'] * 1e9 / client['elapsed_ns'] / 1048576
        if abs(rate - trial['aggregate_mib_s']) > 1e-9:
            raise ValueError('invalid completion rate')
    if actual != expected or compare.summary(r['trials']) != r['summary']:
        raise ValueError('coverage or summary mismatch')
    print(f"PASS {len(actual)} completed native scaling transfers, {len(r['summary'])} paired rows")


if __name__ == '__main__':
    main()
