#!/usr/bin/env python3
"""Alternating paired native comparison across impaired links with startup 10/128 and derived pacing."""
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
CONDITIONS = ['rtt20_rate10', 'rtt20', 'rtt20_loss1', 'rtt20_burst3', 'rtt20_reorder5']
PROTOCOLS = ['native_cc', 'native_fec_cc']


def wire_ratio(record):
    return sum(v['sent_bytes'] for v in record['records'].values()) / record['records']['client']['total_bytes']


def cpu(record):
    return sum(v['user_s'] + v['system_s'] for v in record['resources'].values())


def summary(trials):
    rows = []
    for condition in CONDITIONS:
        for protocol in PROTOCOLS:
            selected = {label: {t['pair']: t for t in trials if t['version'] == label and
                        (t['condition'], t['protocol']) == (condition, protocol)}
                        for label in ('baseline', 'candidate')}
            pairs = sorted(selected['baseline'].keys() & selected['candidate'].keys())
            if not pairs:
                continue
            ratios = [selected['candidate'][p]['throughput_mib_s'] / selected['baseline'][p]['throughput_mib_s'] for p in pairs]
            rng = random.Random(93173)
            boot = sorted(statistics.median(rng.choices(ratios, k=len(ratios))) for _ in range(5000))
            row = dict(condition=condition, protocol=protocol, pairs=len(pairs),
                       paired_speedup=statistics.median(ratios), wins=sum(r > 1 for r in ratios),
                       ci95=[boot[124], boot[4874]])
            for label, records in selected.items():
                row[label + '_mib_s'] = statistics.median(records[p]['throughput_mib_s'] for p in pairs)
                row[label + '_retx'] = statistics.median(records[p]['records']['client']['kcp_retransmits'] for p in pairs)
                row[label + '_wire'] = statistics.median(wire_ratio(records[p]) for p in pairs)
                row[label + '_cpu_s'] = statistics.median(cpu(records[p]) for p in pairs)
                row[label + '_rss_kib'] = statistics.median(sum(v['process_peak_rss_kib'] for v in records[p]['resources'].values()) for p in pairs)
                row[label + '_queue_dropped'] = statistics.median(sum(records[p]['relay']['queue_dropped']) for p in pairs)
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
        manifests[label] = manifest
        (args.output / label).mkdir()
    for key in list(os.environ):
        if key.startswith('NETZ_KCP_'):
            os.environ.pop(key)
    os.environ['NETZ_KCP_INITIAL_CWND'] = '10'
    os.environ['NETZ_KCP_INITIAL_SSTHRESH'] = '128'
    os.environ['NETZ_KCP_PACING'] = '1'
    os.environ['NETZ_KCP_PACING_RATE'] = '0'
    result = dict(schema=1, pairs=args.pairs, cpus=args.cpus, conditions=CONDITIONS, protocols=PROTOCOLS,
                  startup={'initial_window': 10, 'slow_start_threshold': 128},
                  pacing={'enabled': True, 'max_bytes_per_second': 0},
                  binaries=manifests, load_before=os.getloadavg(), trials=[], failures=[])
    for condition in CONDITIONS:
        for protocol in PROTOCOLS:
            for pair in range(1, args.pairs + 1):
                for label in (['baseline', 'candidate'] if pair % 2 else ['candidate', 'baseline']):
                    print(f'RUN {condition} {protocol} r={pair} {label}', flush=True)
                    try:
                        record = benchmark.trial(binaries[label], args.output / label, condition, 'bulk', 32768,
                                                 524288, 1, 0, pair, protocol, args.cpus,
                                                 resource_collector=resources.wait_peers)
                        record['version'] = label
                        result['trials'].append(record)
                        print(f"PASS {record['throughput_mib_s']:.3f} MiB/s retx={record['records']['client']['kcp_retransmits']}", flush=True)
                    except Exception as exc:
                        result['failures'].append(dict(condition=condition, protocol=protocol, pair=pair,
                                                       version=label, error=str(exc)))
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
