"""Paired completed-delivery and process-resource statistics against QUIC."""
import random
import statistics


def metrics(trial):
    client = trial['records']['client']
    values = {
        'cpu_s': sum(r['user_s'] + r['system_s'] for r in trial['resources'].values()),
        'rss_kib': sum(r['process_peak_rss_kib'] for r in trial['resources'].values()),
        'wire_bytes_per_application_byte': sum(r['sent_bytes'] for r in trial['records'].values()) / client['total_bytes'],
    }
    if trial['mode'] == 'bulk':
        values['throughput_mib_s'] = trial['throughput_mib_s']
    else:
        values.update(p50_ms=client['p50_ns'] / 1e6, p99_ms=client['p99_ns'] / 1e6)
    return values


def summarize(trials):
    rows = []
    keys = sorted({(t['condition'], t['mode'], t['payload'], t['protocol'])
                   for t in trials if t['protocol'] != 'quic'})
    for condition, mode, payload, protocol in keys:
        selected = {t['pair']: metrics(t) for t in trials if
                    (t['condition'], t['mode'], t['payload'], t['protocol']) ==
                    (condition, mode, payload, protocol)}
        reference = {t['pair']: metrics(t) for t in trials if
                     (t['condition'], t['mode'], t['payload'], t['protocol']) ==
                     (condition, mode, payload, 'quic')}
        pairs = sorted(selected.keys() & reference.keys())
        if not pairs:
            continue
        report = {}
        for name in selected[pairs[0]]:
            ratios = [(selected[p][name] / reference[p][name] if name == 'throughput_mib_s'
                       else reference[p][name] / selected[p][name]) for p in pairs]
            rng = random.Random(93173)
            boot = sorted(statistics.median(rng.choices(ratios, k=len(pairs))) for _ in range(5000))
            ci = [boot[124], boot[4874]]
            report[name] = {
                'native_median': statistics.median(selected[p][name] for p in pairs),
                'quic_median': statistics.median(reference[p][name] for p in pairs),
                'paired_speedup': statistics.median(ratios), 'ci95': ci,
                'wins': sum(r > 1 for r in ratios), 'pairs': len(pairs),
                'outcome': 'win' if ci[0] > 1 else 'loss' if ci[1] < 1 else 'crossing',
                'paired_ratios': ratios,
            }
        rows.append(dict(condition=condition, mode=mode, payload=payload,
                         protocol=protocol, metrics=report))
    return rows
