"""Pair every scaling resource and latency receipt after the raw audit."""
import argparse
import json
from pathlib import Path
import random
import statistics


def interval(values):
    rng = random.Random(93173)
    samples = sorted(statistics.median(rng.choices(values, k=len(values))) for _ in range(5000))
    return dict(ratio=statistics.median(values), ci95=[samples[124], samples[4874]],
                wins=sum(value > 1 for value in values))


def metrics(trial):
    client = trial['records']['client']
    return dict(throughput=trial['aggregate_mib_s'], p50=client['p50_ns'], p99=client['p99_ns'],
                cpu=sum(value['user_s'] + value['system_s'] for value in trial['resources'].values()),
                rss=sum(value['process_peak_rss_kib'] for value in trial['resources'].values()),
                wire=sum(value['sent_bytes'] for value in trial['records'].values()))


def summarize(path):
    result = json.loads(path.read_text())
    assert not result['failures'] and result['pairs'] >= 8
    rows = []
    for item in result['summary']:
        key = item['count'], item['payload'], item['fec'], item['shape']
        selected = {(trial['build'], trial['pair']): metrics(trial) for trial in result['trials']
                    if (trial['count'], trial['payload'], trial['fec'], trial['version']) == key}
        assert len(selected) == 2 * result['pairs']
        report = {}
        for metric in ('throughput', 'p50', 'p99', 'cpu', 'rss', 'wire'):
            before = [selected['baseline', pair][metric] for pair in range(1, result['pairs'] + 1)]
            after = [selected['candidate', pair][metric] for pair in range(1, result['pairs'] + 1)]
            assert all(value > 0 for value in before + after)
            report[metric] = dict(baseline=statistics.median(before), candidate=statistics.median(after),
                                  **interval([new / old for old, new in zip(before, after)]))
        assert report['throughput']['ratio'] == item['paired_speedup']
        assert report['throughput']['ci95'] == item['ci95']
        rows.append(dict(count=key[0], payload=key[1], fec=key[2], shape=key[3], metrics=report))
    return dict(verified_transfers=len(result['trials']), pairs=result['pairs'],
                pacing_rates=result['native_pacing_rates'], rows=rows)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('results', nargs='+', type=Path)
    args = parser.parse_args()
    print(json.dumps({path.parent.name: summarize(path) for path in args.results}, indent=2))
