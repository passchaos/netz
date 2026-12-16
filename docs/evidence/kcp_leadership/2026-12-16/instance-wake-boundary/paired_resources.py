"""Recompute paired throughput, tails, CPU, memory and wire ratios from scaling trials."""
import argparse
import json
import math
from pathlib import Path
import random
import statistics

def interval(ratios):
    if not ratios or any(not math.isfinite(value) or value <= 0 for value in ratios):
        raise ValueError('invalid paired metric')
    rng = random.Random(93173)
    samples = sorted(statistics.median(rng.choices(ratios, k=len(ratios))) for _ in range(5000))
    return {'ratio': statistics.median(ratios), 'wins': sum(value > 1 for value in ratios),
            'ci95': [samples[124], samples[4874]]}

def metrics(trial):
    resources = trial['resources']
    if set(resources) != {'client', 'server'} or any(value['exit_code'] != 0 for value in resources.values()):
        raise ValueError('incomplete process resources')
    rss = [value.get('process_peak_rss_kib') for value in resources.values()]
    if any(value is None or value <= 0 for value in rss):
        raise ValueError('executable-specific RSS required')
    client = trial['records']['client']
    return {'throughput_mib_s': trial['aggregate_mib_s'], 'p50_ms': client['p50_ns'] / 1e6,
            'p99_ms': client['p99_ns'] / 1e6,
            'cpu_s': sum(value['user_s'] + value['system_s'] for value in resources.values()),
            'rss_kib': sum(rss),
            'wire_bytes_per_application_byte': sum(value['sent_bytes'] for value in trial['records'].values()) / client['total_bytes']}

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('result', type=Path)
args = parser.parse_args()
r = json.loads(args.result.read_text())
if r['failures'] or r.get('pairs', 0) < 8 or r.get('iterations', 0) < 100:
    raise ValueError('complete eight-round qualified matrix required')
native = all('build' in trial for trial in r['trials'])
rows = []
for original in r['summary']:
    shape = original['shape' if native else 'version']
    reference, candidate = {}, {}
    for trial in r['trials']:
        if (trial['count'], trial['payload'], trial['fec']) != (original['count'], original['payload'], original['fec']):
            continue
        selected = (reference if trial['build'] == 'baseline' else candidate) if native and trial['version'] == shape else (
            reference if not native and trial['version'] == 'go' else candidate if not native and trial['version'] == shape else None)
        if selected is not None:
            if trial['pair'] in selected:
                raise ValueError('duplicate paired resource')
            selected[trial['pair']] = metrics(trial)
    pairs = sorted(reference)
    if pairs != sorted(candidate) or len(pairs) != r['pairs']:
        raise ValueError('incomplete paired resources')
    row = {key: original[key] for key in ['count', 'payload', 'fec']}
    row['shape'] = shape
    row['metrics'] = {}
    for name in reference[pairs[0]]:
        ratios = [candidate[pair][name] / reference[pair][name] if name == 'throughput_mib_s'
                  else reference[pair][name] / candidate[pair][name] for pair in pairs]
        row['metrics'][name] = interval(ratios) | {
            'reference_median': statistics.median(reference[pair][name] for pair in pairs),
            'candidate_median': statistics.median(candidate[pair][name] for pair in pairs)}
    throughput = row['metrics']['throughput_mib_s']
    if (throughput['ratio'], throughput['wins'], throughput['ci95']) != (original['paired_speedup'], original['wins'], original['ci95']):
        raise ValueError('throughput disagrees with independently checked matrix')
    rows.append(row)
print(json.dumps({'result': str(args.result), 'pairs': r['pairs'],
                  'ratio_direction': 'candidate/reference throughput; reference/candidate for lower-is-better metrics',
                  'resource_scope': 'process lifetime, including setup and close/drain; executable-verified RSS',
                  'rows': rows}, indent=2))
