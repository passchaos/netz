#!/usr/bin/env python3
"""Audit startup trials against each archived peer's original receipts."""
import hashlib
import itertools
import json
from pathlib import Path
import random
import statistics
import tarfile

ROOT = Path(__file__).resolve().parent
CONDITIONS = ('rtt20_rate10', 'rtt20_burst3', 'rtt20', 'rtt20_loss1')
PROTOCOLS = ('native_cc', 'native_fec_cc')
PAYLOAD = 32768
TOTAL = 524288


def read(archive, member):
    with archive.extractfile(member) as entry:
        return entry.read()


def verify(archive, trials, variants, pairs, identify, settings):
    block = bytes((i * 17 + 3) % 256 for i in range(8, PAYLOAD))
    checksum = sum(sum(offset.to_bytes(8, 'little') + block) for offset in range(0, TOTAL, PAYLOAD))
    expected = set(itertools.product(CONDITIONS, PROTOCOLS, range(1, pairs + 1), variants))
    actual = {}
    for trial in trials:
        condition, protocol, pair = (trial[key] for key in ('condition', 'protocol', 'pair'))
        variant, directory = identify(trial)
        identity = (condition, protocol, pair, variant)
        assert identity in expected and identity not in actual, identity
        actual[identity] = trial
        for role in ('client', 'server'):
            filename = f'{directory}/{condition}-bulk-{PAYLOAD}-r{pair}-{protocol}-{role}.log'
            lines = read(archive, filename).decode().splitlines()
            fields = [json.loads(line) for line in lines if line.startswith('{')]
            peer = trial['records'][role]
            assert [row for row in fields if 'protocol' in row] == [peer], filename
            assert (peer['checksum'], peer['total_bytes'], peer['protocol'], peer['role']) == (
                checksum, TOTAL, protocol, role), filename
            window, threshold = settings(variant)
            assert [row['congestion_startup'] for row in fields if 'congestion_startup' in row] == [
                dict(initial_window=window, slow_start_threshold=threshold, verified_connections=1)], filename
            assert [row['pacing']['enabled'] for row in fields if 'pacing' in row] == [False], filename
            assert trial['resources'][role]['exit_code'] == 0, filename
        client = trial['records']['client']
        assert client['elapsed_ns'] > 0
        assert abs(trial['throughput_mib_s'] - TOTAL * 1e9 / client['elapsed_ns'] / 1048576) < 1e-9
    assert set(actual) == expected
    return actual


def main():
    inputs = json.loads((ROOT / 'startup-inputs.json').read_text())
    for name in ('startup-screen.tar.gz', 'probe-debug.tar.gz'):
        assert hashlib.sha256((ROOT / name).read_bytes()).hexdigest() == inputs['sha256'][name]
    with tarfile.open(ROOT / 'startup-screen.tar.gz') as archive:
        screen = verify(archive, json.loads(read(archive, './results.json')),
                        map(tuple, inputs['screen_configs']), inputs['screen_pairs_per_condition_and_protocol'],
                        lambda t: (tuple(t['startup']), './' + '-'.join(map(str, t['startup']))),
                        lambda variant: variant)
    with tarfile.open(ROOT / 'probe-debug.tar.gz') as archive:
        result = json.loads(read(archive, 'paired/results.json'))
        assert not result['failures']
        paired = verify(archive, result['trials'], ('baseline', 'candidate'), result['pairs'],
                        lambda t: (t['version'], 'paired/' + t['version']),
                        lambda _: (1, 2))
    rows = []
    for condition, protocol in itertools.product(CONDITIONS, PROTOCOLS):
        ratios = []
        for pair in range(1, result['pairs'] + 1):
            baseline, candidate = (paired[condition, protocol, pair, variant]['throughput_mib_s']
                                   for variant in ('baseline', 'candidate'))
            ratios.append(candidate / baseline)
        rng = random.Random(93173)
        boot = sorted(statistics.median(rng.choices(ratios, k=len(ratios))) for _ in range(5000))
        rows.append(dict(condition=condition, protocol=protocol, throughput_ratio=statistics.median(ratios),
                         ci95=[boot[124], boot[4874]], wins=sum(r > 1 for r in ratios)))
    print(json.dumps(dict(screen_trials=len(screen), probe_paired_trials=len(paired), probe_rows=rows), indent=2))


if __name__ == '__main__':
    main()
