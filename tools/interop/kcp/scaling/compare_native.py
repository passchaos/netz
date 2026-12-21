#!/usr/bin/env python3
"""Alternating fixed-native scaling pairs with identical payloads and CPUs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import statistics
import run as scaling


def summary(trials):
    rows = []
    for count, payload, fec, shape in sorted({(t['count'], t['payload'], t['fec'], t['version']) for t in trials}):
        selected = {label: {t['pair']: t for t in trials if t['build'] == label and
                    (t['count'], t['payload'], t['fec'], t['version']) == (count, payload, fec, shape)}
                    for label in ['baseline', 'candidate']}
        pairs = sorted(selected['baseline'].keys() & selected['candidate'].keys())
        if not pairs:
            continue
        ratios = [selected['candidate'][p]['aggregate_mib_s'] / selected['baseline'][p]['aggregate_mib_s'] for p in pairs]
        rng = random.Random(93173)
        boot = sorted(statistics.median(rng.choices(ratios, k=len(ratios))) for _ in range(5000))
        row = {'count': count, 'payload': payload, 'fec': fec, 'shape': shape, 'pairs': len(pairs),
               'paired_speedup': statistics.median(ratios), 'wins': sum(r > 1 for r in ratios), 'ci95': [boot[124], boot[4874]]}
        for label, records in selected.items():
            row[label + '_mib_s'] = statistics.median(records[p]['aggregate_mib_s'] for p in pairs)
            row[label + '_p99_ms'] = statistics.median(records[p]['records']['client']['p99_ns'] / 1e6 for p in pairs)
            row[label + '_cpu_s'] = statistics.median(sum(r['user_s'] + r['system_s'] for r in records[p]['resources'].values()) for p in pairs)
            row[label + '_rss_kib'] = statistics.median(sum(r['process_peak_rss_kib'] for r in records[p]['resources'].values()) for p in pairs)
        rows.append(row)
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--counts', nargs='+', type=int, default=[1, 8, 64, 256])
    parser.add_argument('--payloads', nargs='+', type=int, default=[64, 1024])
    parser.add_argument('--fec', nargs='+', choices=['off', 'on'], default=['off', 'on'])
    parser.add_argument('--shapes', nargs='+', choices=['native_shared', 'native_isolated'], default=['native_shared'])
    parser.add_argument('--pairs', type=int, default=8)
    parser.add_argument('--iterations', type=int, default=100)
    parser.add_argument('--executors', type=int, default=1)
    parser.add_argument('--cpus', nargs=2, type=int)
    parser.add_argument('--baseline-fec-policy', nargs=4, type=int, metavar=('GROUP_MS', 'RETAINED_MS', 'MIN_DATA', 'GAP_MS'))
    parser.add_argument('--candidate-fec-policy', nargs=4, type=int, metavar=('GROUP_MS', 'RETAINED_MS', 'MIN_DATA', 'GAP_MS'))
    parser.add_argument('--baseline-pacing-rate', type=int, help='Enable baseline pacing; zero derives rate from congestion')
    parser.add_argument('--candidate-pacing-rate', type=int, help='Enable candidate pacing; zero derives rate from congestion')
    args = parser.parse_args()
    if not 1 <= args.pairs <= 64 or not 1 <= args.iterations <= 10000 or not 1 <= args.executors <= 16:
        parser.error('invalid rounds/iterations/executors')
    if any(not 1 <= n <= 1024 for n in args.counts) or any(not 8 <= p <= 32768 for p in args.payloads):
        parser.error('invalid workload')
    try:
        policies = {label: scaling.fec_policy.requested(getattr(args, label + '_fec_policy')) for label in ['baseline', 'candidate']}
        pacing_rates = {label: getattr(args, label + '_pacing_rate') for label in ['baseline', 'candidate']}
        for rate in pacing_rates.values():
            scaling.pacing_policy.validate_rate(rate)
    except ValueError as error:
        parser.error(str(error))
    allowed = sorted(os.sched_getaffinity(0))
    cpus = args.cpus or allowed[-2:]
    if len(set(cpus)) != 2 or not set(cpus) <= set(allowed):
        parser.error('two distinct allowed CPUs required')
    if args.output.exists() and any(args.output.iterdir()):
        parser.error('new or empty output required')
    binaries = {label: getattr(args, label).resolve() for label in ['baseline', 'candidate']}
    manifests = {}
    for label, binary in binaries.items():
        if not os.access(binary, os.X_OK):
            parser.error(f'nonexecutable binary: {binary}')
        manifest = json.loads(binary.with_suffix('.manifest.json').read_text())
        if manifest['binary_sha256'] != hashlib.sha256(binary.read_bytes()).hexdigest():
            parser.error(f'{label} manifest mismatch')
        manifests[label] = manifest
    args.output.mkdir(parents=True, exist_ok=True)
    for label in binaries:
        (args.output / label).mkdir()
    controller = next((c for c in allowed if c not in cpus), None)
    if controller is not None:
        os.sched_setaffinity(0, {controller})
    result = {'schema': 1, 'pairs': args.pairs, 'iterations': args.iterations, 'counts': args.counts,
              'payloads': args.payloads, 'fec_profiles': args.fec, 'shapes': args.shapes,
              'executors': args.executors, 'cpus': cpus, 'binaries': manifests,
              'native_fec_policies': policies,
              'native_pacing_rates': pacing_rates,
              'runner_sources': {str(p): p.read_text() for p in [Path(__file__), Path(scaling.__file__), Path(__file__).with_name('resources.py'), Path(scaling.fec_policy.__file__), Path(scaling.pacing_policy.__file__)]},
              'load_before': os.getloadavg(), 'trials': [], 'failures': []}
    for count in args.counts:
        for payload in args.payloads:
            for fec in args.fec:
                for shape in args.shapes:
                    for pair in range(1, args.pairs + 1):
                        for label in (['baseline', 'candidate'] if pair % 2 else ['candidate', 'baseline']):
                            print(f'RUN {label} {shape} n={count} p={payload} fec={fec} r={pair}', flush=True)
                            try:
                                trial = scaling.trial({'native': binaries[label]}, args.output / label, shape, count,
                                                      args.iterations, payload, fec == 'on', pair, cpus, args.executors, policies[label],
                                                      native_pacing_rate=pacing_rates[label],
                                                      require_pacing_policy=label == 'candidate' or pacing_rates[label] is not None)
                                trial['build'] = label
                                result['trials'].append(trial)
                                print(f"PASS {trial['aggregate_mib_s']:.3f} MiB/s", flush=True)
                            except Exception as exc:
                                result['failures'].append({'build': label, 'count': count, 'payload': payload,
                                                           'fec': fec, 'shape': shape, 'pair': pair, 'error': str(exc)})
                                print(f'FAIL {exc}', flush=True)
                            result['summary'] = summary(result['trials'])
                            (args.output / 'results.partial.json').write_text(json.dumps(result, indent=2) + '\n')
    result['load_after'] = os.getloadavg()
    (args.output / 'results.json').write_text(json.dumps(result, indent=2) + '\n')
    (args.output / 'results.partial.json').unlink()
    print(json.dumps(result['summary'], indent=2), flush=True)
    if result['failures']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
