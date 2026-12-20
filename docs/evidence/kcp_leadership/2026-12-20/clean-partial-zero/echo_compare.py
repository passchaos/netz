#!/usr/bin/env python3
"""Alternating paired native FEC echo comparison: slow-start baseline versus clean partial zero."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import statistics

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[4]
TOOLS = REPO / 'tools/interop/kcp'


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


benchmark = load('kcp_benchmark', TOOLS / 'benchmark.py')
resources = load('kcp_peer_resources', TOOLS / 'scaling/resources.py')
ROWS = [('loopback', 64), ('loopback', 1024), ('rtt20', 64), ('rtt20_loss1', 64), ('rtt20_rate10', 64)]
PROTOCOLS = ['native_fec_cc']


def wire_ratio(record):
    return sum(v['sent_bytes'] for v in record['records'].values()) / record['records']['client']['total_bytes']


def cpu(record):
    return sum(v['user_s'] + v['system_s'] for v in record['resources'].values())


def bootstrap_ci(ratios):
    rng = random.Random(93173)
    boot = sorted(statistics.median(rng.choices(ratios, k=len(ratios))) for _ in range(5000))
    return [boot[124], boot[4874]]


def summary(trials):
    rows = []
    for condition, payload in ROWS:
        for protocol in PROTOCOLS:
            selected = {label: {t['pair']: t for t in trials if t['version'] == label and
                        (t['condition'], t['payload'], t['protocol']) == (condition, payload, protocol)}
                        for label in ('baseline', 'candidate')}
            pairs = sorted(selected['baseline'].keys() & selected['candidate'].keys())
            if not pairs:
                continue
            def median(label, fn):
                return statistics.median(fn(selected[label][p]) for p in pairs)
            p50_b = median('baseline', lambda t: t['records']['client']['p50_ns'] / 1e6)
            p50_c = median('candidate', lambda t: t['records']['client']['p50_ns'] / 1e6)
            p99_b = median('baseline', lambda t: t['records']['client']['p99_ns'] / 1e6)
            p99_c = median('candidate', lambda t: t['records']['client']['p99_ns'] / 1e6)
            wire_b = median('baseline', wire_ratio)
            wire_c = median('candidate', wire_ratio)
            p50_ratios = [selected['baseline'][p]['records']['client']['p50_ns'] / selected['candidate'][p]['records']['client']['p50_ns'] for p in pairs]
            p99_ratios = [selected['baseline'][p]['records']['client']['p99_ns'] / selected['candidate'][p]['records']['client']['p99_ns'] for p in pairs]
            wire_ratios = [wire_ratio(selected['candidate'][p]) / wire_ratio(selected['baseline'][p]) for p in pairs]
            row = dict(condition=condition, payload=payload, protocol=protocol, pairs=len(pairs),
                       baseline_p50_ms=p50_b, candidate_p50_ms=p50_c,
                       p50_speedup=statistics.median(p50_ratios), p50_ci95=bootstrap_ci(p50_ratios),
                       p50_wins=sum(r > 1 for r in p50_ratios),
                       baseline_p99_ms=p99_b, candidate_p99_ms=p99_c,
                       p99_speedup=statistics.median(p99_ratios), p99_ci95=bootstrap_ci(p99_ratios),
                       p99_wins=sum(r > 1 for r in p99_ratios),
                       baseline_wire=wire_b, candidate_wire=wire_c,
                       wire_ratio=statistics.median(wire_ratios), wire_ci95=bootstrap_ci(wire_ratios),
                       wire_wins=sum(r < 1 for r in wire_ratios))
            for label, records in selected.items():
                row[label + '_retx'] = statistics.median(records[p]['records']['client']['kcp_retransmits'] for p in pairs)
                row[label + '_cpu_s'] = statistics.median(cpu(records[p]) for p in pairs)
                row[label + '_rss_kib'] = statistics.median(sum(v['process_peak_rss_kib'] for v in records[p]['resources'].values()) for p in pairs)
            rows.append(row)
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--pairs', type=int, default=8)
    parser.add_argument('--cpus', nargs=3, type=int, required=True)
    args = parser.parse_args()
    if not 1 <= args.pairs <= 64 or len(set(args.cpus)) != 3:
        parser.error('invalid pairs or CPUs')
    if args.output.exists() and any(args.output.iterdir()):
        parser.error('new or empty output required')
    allowed = sorted(os.sched_getaffinity(0))
    if not set(args.cpus) <= set(allowed):
        parser.error('CPUs not allowed')
    controller = next((cpu for cpu in allowed if cpu not in args.cpus), None)
    if controller is not None:
        os.sched_setaffinity(0, {controller})
    args.output.mkdir(parents=True, exist_ok=True)
    binaries = {label: getattr(args, label).resolve() for label in ('baseline', 'candidate')}
    manifests = {}
    for label, binary in binaries.items():
        if not os.access(binary, os.X_OK):
            parser.error(f'nonexecutable binary: {binary}')
        manifest = json.loads(binary.with_suffix('.manifest.json').read_text())
        if manifest['binary_sha256'] != hashlib.sha256(binary.read_bytes()).hexdigest():
            parser.error(f'{label} manifest mismatch')
        manifests[label] = dict(manifest, path=str(binary))
        (args.output / label).mkdir()
    for key in list(os.environ):
        if key.startswith('NETZ_KCP_'):
            os.environ.pop(key)
    result = dict(schema=1, pairs=args.pairs, cpus=args.cpus, rows=ROWS, protocols=PROTOCOLS,
                  binaries=manifests, load_before=os.getloadavg(), trials=[], failures=[])
    for condition, payload in ROWS:
        iterations = 300 if condition == 'loopback' else 60
        warmup = 30 if condition == 'loopback' else 5
        total = 4194304 if condition == 'loopback' else 524288
        for protocol in PROTOCOLS:
            for pair in range(1, args.pairs + 1):
                for label in (['baseline', 'candidate'] if pair % 2 else ['candidate', 'baseline']):
                    print(f'RUN {condition} echo {payload} {protocol} r={pair} {label}', flush=True)
                    try:
                        record = benchmark.trial(binaries[label], args.output / label, condition, 'echo', payload,
                                                 total, iterations, warmup, pair, protocol, args.cpus,
                                                 resource_collector=resources.wait_peers, require_fec_policy=True)
                        record['version'] = label
                        result['trials'].append(record)
                        print(f"PASS p50={record['records']['client']['p50_ns']/1e6:.4f} ms wire={wire_ratio(record):.3f}", flush=True)
                    except Exception as exc:
                        result['failures'].append(dict(condition=condition, payload=payload, protocol=protocol,
                                                       pair=pair, version=label, error=str(exc)))
                        print('FAIL', exc, flush=True)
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
