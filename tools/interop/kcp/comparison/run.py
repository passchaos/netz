#!/usr/bin/env python3
"""Compare netz and pinned ikcp on one UDP driver and matching ACK policies."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import statistics
import subprocess

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("kcp_udp_trials", ROOT / "benchmark.py")
trials = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trials)
PROTOCOLS = ["netz_immediate", "ikcp_immediate", "netz_batch", "ikcp_batch"]


def summary(records):
    rows = []
    groups = sorted({(r['condition'], r['mode'], r['payload']) for r in records})
    for condition, mode, payload in groups:
        selected = [r for r in records if (r['condition'], r['mode'], r['payload']) == (condition, mode, payload)]
        metric = lambda r: r['throughput_mib_s'] if mode == 'bulk' else r['records']['client']['p50_ns'] / 1e6
        for policy in ['immediate', 'batch']:
            reference = {r['pair']: r for r in selected if r['protocol'] == 'ikcp_' + policy}
            native = [r for r in selected if r['protocol'] == 'netz_' + policy]
            if not native:
                continue
            ratios = [metric(r) / metric(reference[r['pair']]) if mode == 'bulk' else metric(reference[r['pair']]) / metric(r) for r in native]
            rng = random.Random(93173)
            boot = sorted(statistics.median(rng.choices(ratios, k=len(ratios))) for _ in range(5000))
            rows.append({'condition': condition, 'mode': mode, 'payload': payload, 'policy': policy, 'pairs': len(native),
                         'netz_median': statistics.median(metric(r) for r in native),
                         'ikcp_median': statistics.median(metric(r) for r in reference.values()),
                         'paired_speedup': statistics.median(ratios), 'wins': sum(r > 1 for r in ratios),
                         'bootstrap_median_ci95': [boot[124], boot[4874]]})
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--pairs', type=int, default=8)
    parser.add_argument('--quick', action='store_true')
    parser.add_argument('--conditions', nargs='+', choices=['loopback', 'rtt20', 'rtt20_loss1'], default=['loopback', 'rtt20', 'rtt20_loss1'])
    parser.add_argument('--cases', nargs='+', choices=['echo', 'bulk'], default=['echo', 'bulk'])
    parser.add_argument('--bulk-bytes', type=int)
    parser.add_argument('--output', type=Path, default=Path('zig-out/kcp-ikcp-comparison'))
    args = parser.parse_args()
    if not 1 <= args.pairs <= 64 or (args.bulk_bytes is not None and not 1 <= args.bulk_bytes <= 1073741824):
        parser.error('invalid pair count or transfer size')
    cpus = sorted(os.sched_getaffinity(0))[-3:]
    if len(cpus) != 3:
        parser.error('three allowed CPUs required')
    binary = args.binary.resolve()
    args.output.mkdir(parents=True, exist_ok=True)
    sources = [ROOT / 'bench_peer.zig', ROOT / 'benchmark.py'] + sorted(Path(__file__).parent.glob('*.zig')) + sorted(Path(__file__).parent.glob('*.c')) + [Path(__file__).resolve()]
    result = {'schema': 1, 'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
              'binary_sha256': hashlib.sha256(binary.read_bytes()).hexdigest(),
              'sources': {str(p.relative_to(Path.cwd())): hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
              'ikcp_commit': 'b1a7a2101dcbb96017681a500d6b82bbe5a88766',
              'cpus': cpus, 'quick': args.quick, 'load_before': os.getloadavg(),
              'config': {'mtu': 1280, 'send_window': 256, 'receive_window': 256, 'stream': True,
                         'nodelay': 1, 'interval_ms': 10, 'fast_resend': 2, 'congestion_control': False,
                         'immediate': {'threshold': 1, 'delay_ms': 0}, 'batch': {'threshold': 16, 'delay_ms': 1}},
              'retransmission_counter': 'timeout-only for both engines', 'trials': []}
    for condition in args.conditions:
        workloads = ([('echo', 64), ('echo', 1024)] if condition == 'loopback' else [('echo', 64)]) if 'echo' in args.cases else []
        if 'bulk' in args.cases:
            workloads.append(('bulk', 32768))
        iterations = 8 if args.quick else (300 if condition == 'loopback' else 60)
        warmup = 2 if args.quick else (30 if condition == 'loopback' else 5)
        total = args.bulk_bytes or (65536 if args.quick else (4194304 if condition == 'loopback' else 524288))
        for mode, payload in workloads:
            for pair in range(1, args.pairs + 1):
                for protocol in PROTOCOLS if pair % 2 else list(reversed(PROTOCOLS)):
                    print(f'RUN {condition} {mode} {payload} r{pair} {protocol}', flush=True)
                    record = trials.trial(binary, args.output, condition, mode, payload, total,
                                          iterations if mode == 'echo' else 1, warmup if mode == 'echo' else 0, pair, protocol, cpus)
                    result['trials'].append(record)
                    (args.output / 'results.partial.json').write_text(json.dumps(result, indent=2) + '\n')
                    value = record['throughput_mib_s'] if mode == 'bulk' else record['records']['client']['p50_ns'] / 1e6
                    print(f'PASS {protocol} {value:.4f}', flush=True)
    result['load_after'] = os.getloadavg()
    result['summary'] = summary(result['trials'])
    (args.output / 'results.json').write_text(json.dumps(result, indent=2) + '\n')
    (args.output / 'results.partial.json').unlink(missing_ok=True)
    print(json.dumps(result['summary'], indent=2), flush=True)


if __name__ == '__main__':
    main()
