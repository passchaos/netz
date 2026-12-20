#!/usr/bin/env python3
"""Recompute paired metric ratios, bootstrap intervals and classifications."""
import json
from pathlib import Path
import random
import statistics

ROOT = Path(__file__).resolve().parent


def analyze(path):
    result = json.loads(path.read_text())
    groups = {}
    for trial in result['trials']:
        key = (trial['count'], trial['payload'], trial['fec'], trial['version'])
        groups.setdefault(key, {}).setdefault(trial['pair'], {})[trial['build']] = trial
    rows = []
    for key, pairs in sorted(groups.items()):
        ratios = {name: [] for name in ('throughput', 'p50', 'p99', 'cpu', 'rss', 'wire')}
        for _, record in sorted(pairs.items()):
            if set(record) != {'baseline', 'candidate'}:
                continue
            baseline, candidate = record['baseline'], record['candidate']
            ratios['throughput'].append(candidate['aggregate_mib_s'] / baseline['aggregate_mib_s'])
            for name, field in (('p50', 'p50_ns'), ('p99', 'p99_ns')):
                ratios[name].append(candidate['records']['client'][field] / baseline['records']['client'][field])
            base_cpu = sum(v['user_s'] + v['system_s'] for v in baseline['resources'].values())
            cand_cpu = sum(v['user_s'] + v['system_s'] for v in candidate['resources'].values())
            ratios['cpu'].append(cand_cpu / base_cpu)
            base_rss = sum(v['process_peak_rss_kib'] for v in baseline['resources'].values())
            cand_rss = sum(v['process_peak_rss_kib'] for v in candidate['resources'].values())
            ratios['rss'].append(cand_rss / base_rss)
            base_wire = sum(v['sent_bytes'] for v in baseline['records'].values()) / baseline['records']['client']['total_bytes']
            cand_wire = sum(v['sent_bytes'] for v in candidate['records'].values()) / candidate['records']['client']['total_bytes']
            ratios['wire'].append(cand_wire / base_wire)
        row = dict(count=key[0], payload=key[1], fec=key[2], shape=key[3], pairs=len(ratios['throughput']), metrics={})
        for name, values in ratios.items():
            rng = random.Random(93173)
            boot = sorted(statistics.median(rng.choices(values, k=len(values))) for _ in range(5000))
            median = statistics.median(values)
            ci = [boot[124], boot[4874]]
            lower_better = name in ('cpu', 'rss', 'wire')
            if lower_better:
                classification = 'win' if ci[1] < 1 else ('loss' if ci[0] > 1 else 'crossing')
                wins = sum(value < 1 for value in values)
            else:
                classification = 'win' if ci[0] > 1 else ('loss' if ci[1] < 1 else 'crossing')
                wins = sum(value > 1 for value in values)
            row['metrics'][name] = dict(median=median, ci95=ci, wins=wins, classification=classification,
                                        ratios=values)
        rows.append(row)
    return rows


def main():
    for name in ('enabled-old-vs-new', 'enabled-scaling'):
        path = ROOT / name / 'results.json'
        if not path.exists():
            continue
        rows = analyze(path)
        (ROOT / (name + '-summary.json')).write_text(json.dumps(rows, indent=2) + '\n')
        print(name, len(rows), 'rows')
        for metric in ('throughput', 'p50', 'p99', 'cpu', 'rss', 'wire'):
            counts = {}
            for row in rows:
                value = row['metrics'][metric]['classification']
                counts[value] = counts.get(value, 0) + 1
            print(' ', metric, counts)
        for row in rows:
            if row['count'] == 256 and row['payload'] == 1024:
                m = row['metrics']
                print(f"  N256/p1024 {row['shape']:<16} fec={row['fec']} "
                      f"thr={m['throughput']['median']:.3f}[{m['throughput']['ci95'][0]:.3f},{m['throughput']['ci95'][1]:.3f}] "
                      f"cpu={m['cpu']['median']:.3f}[{m['cpu']['ci95'][0]:.3f},{m['cpu']['ci95'][1]:.3f}] "
                      f"p99={m['p99']['median']:.3f}[{m['p99']['ci95'][0]:.3f},{m['p99']['ci95'][1]:.3f}]")


if __name__ == '__main__':
    main()
