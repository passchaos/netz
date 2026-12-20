"""Audit scaling instruction counts and the corresponding completed transfers."""
import argparse
import hashlib
import itertools
import json
from pathlib import Path
import random
import statistics
import sys

REPO = Path(__file__).resolve().parents[5]
sys.path.insert(0, str(REPO / 'tools/interop/kcp/scaling'))
from run import checksum, production

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('results', type=Path)
args = parser.parse_args()
result = json.loads(args.results.read_text())
assert not result['baseline_pacing'] and not result['candidate_pacing']
assert result['pairs'] >= 8
for file in result['binaries'].values():
    binary = Path(file)
    manifest = json.loads(binary.with_suffix('.manifest.json').read_text())
    assert hashlib.sha256(binary.read_bytes()).hexdigest() == manifest['binary_sha256']
labels = ('baseline', 'candidate')
shapes = ('shared', 'isolated')
fecs = (False, True)
expected = set(itertools.product(labels, fecs, shapes, range(1, result['pairs'] + 1)))
actual = {}
payload, count, iterations = 1024, 256, 100
expected_checksum = checksum(count, iterations, payload)
for trial in result['trials']:
    label, fec, shape, pair = key = tuple(trial[name] for name in ('label', 'fec', 'shape', 'pair'))
    assert key in expected and key not in actual
    directory = args.results.parent / label
    stem = f'n{count}-p{payload}-fec{int(fec)}-r{pair}-{label}-{shape}'
    counts = {}
    for role in ('client', 'server'):
        log = directory / f'{stem}-{role}.log'
        receipt = production.udp.record(log)
        assert receipt == trial['records'][role]
        assert (receipt['connections'], receipt['iterations'], receipt['payload_bytes'],
                receipt['total_bytes'], receipt['role'], receipt['checksum']) == (
                    count, iterations, payload, count * iterations * payload, role, expected_checksum)
        assert min(receipt['sent_bytes'], receipt['received_bytes']) > 0
        fields = [json.loads(line) for line in log.read_text().splitlines() if line.startswith('{')]
        assert [row['congestion_startup'] for row in fields if 'congestion_startup' in row] == [
            dict(initial_window=1, slow_start_threshold=2, verified_connections=count)]
        assert [row['pacing']['enabled'] for row in fields if 'pacing' in row] == [False]
        entries = [line.strip().split()[0] for line in (directory / f'{stem}-{role}.perf').read_text().splitlines()
                   if 'instructions:u' in line]
        assert len(entries) == 1
        counts[role] = int(entries[0].replace(',', ''))
    assert counts == trial['instructions']
    actual[key] = sum(counts.values())
    assert actual[key] == trial['total_instructions']
assert set(actual) == expected
assert {(row['fec'], row['shape']) for row in result['rows']} == set(itertools.product(fecs, shapes))
for row in result['rows']:
    fec, shape = row['fec'], row['shape']
    ratios = [actual['candidate', fec, shape, pair] / actual['baseline', fec, shape, pair]
              for pair in range(1, result['pairs'] + 1)]
    rng = random.Random(93173)
    boot = sorted(statistics.median(rng.choices(ratios, k=len(ratios))) for _ in range(5000))
    assert row['paired_instruction_ratio'] == statistics.median(ratios)
    assert row['ci95'] == [boot[124], boot[4874]] and row['wins'] == sum(r < 1 for r in ratios)
print(f'PASS {len(actual)} counted transfers with verified byte receipts')
