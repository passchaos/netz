"""Pair layout-compatible KCP builds across verified reliable UDP workloads."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import statistics
import sys

REPO = Path(__file__).resolve().parents[5]
sys.path.insert(0, str(REPO / 'tools/interop/kcp'))
import benchmark
from scaling.resources import wait_peers
from wire_counts import attach

CASES = (
    ('loopback', 'echo', 64), ('loopback', 'echo', 1024), ('loopback', 'bulk', 32768),
    ('rtt20', 'echo', 64), ('rtt20', 'bulk', 32768), ('rtt20_rate10', 'bulk', 32768),
    ('rtt20_loss1', 'bulk', 32768), ('rtt20_reorder5', 'bulk', 32768),
)
PROTOCOLS = ('native_cc', 'native_fec_cc')
VERSIONS = ('baseline', 'candidate')


def workload(case):
    condition, mode, payload = case
    if mode == 'bulk':
        return (4194304 if condition == 'loopback' else 524288), 1, 0
    iterations, warmup = (300, 30) if condition == 'loopback' else (60, 5)
    return iterations * payload, iterations, warmup


def distribution(values):
    rng = random.Random(93173)
    samples = sorted(statistics.median(rng.choices(values, k=len(values))) for _ in range(5000))
    return dict(ratio=statistics.median(values), interval=[samples[124], samples[4874]])


def summarize(trials, cases, pairs):
    by_id = {((r['condition'], r['mode'], r['payload']), r['protocol'], r['version'], r['pair']): r for r in trials}
    rows = []
    for case in cases:
        for protocol in PROTOCOLS:
            groups = [(by_id[case, protocol, 'baseline', p], by_id[case, protocol, 'candidate', p])
                      for p in range(1, pairs + 1)]
            def wire(row):
                return sum(peer['sent_bytes'] for peer in row['records'].values())
            def cpu(row):
                return sum(peer['user_s'] + peer['system_s'] for peer in row['resources'].values())
            elapsed = (lambda row: row['records']['client']['elapsed_ns']) if case[1] == 'bulk' else (
                lambda row: row['records']['client']['p50_ns'])
            rows.append(dict(condition=case[0], mode=case[1], payload=case[2], protocol=protocol, pairs=pairs,
                             speedup=distribution([elapsed(old) / elapsed(new) for old, new in groups]),
                             cpu=distribution([cpu(new) / cpu(old) for old, new in groups]),
                             wire=distribution([wire(new) / wire(old) for old, new in groups]),
                             wire_bytes=[statistics.median(wire(group[i]) for group in groups) for i in range(2)],
                             compact_acks=sum(sum(c['acks'] for c in new['wire_counts'].values())
                                              for _, new in groups if new['wire_counts'])))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--pairs', type=int, default=8)
    parser.add_argument('--cpus', nargs=3, type=int, default=[4, 5, 6])
    parser.add_argument('--conditions', nargs='+')
    parser.add_argument('--modes', nargs='+', choices=['bulk', 'echo'], default=['bulk', 'echo'])
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    controller = min(os.sched_getaffinity(0) - set(args.cpus))
    os.sched_setaffinity(0, {controller})
    for key in list(os.environ):
        if key.startswith('NETZ_KCP_'):
            del os.environ[key]
    capture = attach(benchmark)
    cases = tuple(case for case in CASES if case[1] in args.modes and
                  (args.conditions is None or case[0] in args.conditions))
    binaries = {label: getattr(args, label).resolve() for label in VERSIONS}
    result = dict(binaries={label: dict(path=str(path), sha256=hashlib.sha256(path.read_bytes()).hexdigest())
                            for label, path in binaries.items()},
                  cases=cases, pairs=args.pairs, cpus=args.cpus, controller_cpu=controller, load_before=os.getloadavg(),
                  trials=[], failures=[])
    args.output.mkdir(parents=True)
    for version in VERSIONS:
        (args.output / version).mkdir()
    partial = args.output / 'results.partial.json'
    for case in cases:
        condition, mode, payload = case
        total, iterations, warmup = workload(case)
        for protocol in PROTOCOLS:
            for pair in range(1, args.pairs + 1):
                for version in (VERSIONS if pair % 2 else reversed(VERSIONS)):
                    capture.clear()
                    ident = dict(condition=condition, mode=mode, payload=payload, pair=pair, protocol=protocol,
                                 version=version)
                    try:
                        tr = benchmark.trial(binaries[version], args.output / version, condition, mode, payload,
                                             total, iterations, warmup, pair, protocol, args.cpus,
                                             resource_collector=wait_peers, require_fec_policy=True)
                        result['trials'].append(dict(tr, version=version, wire_counts=capture[0] if capture else None))
                        print('PASS', ident, flush=True)
                    except Exception as error:
                        result['failures'].append(dict(ident, error=str(error)))
                        print('FAIL', ident, str(error), flush=True)
                    partial.write_text(json.dumps(result, indent=2) + '\n')
    result['load_after'] = os.getloadavg()
    if not result['failures']:
        result['summary'] = summarize(result['trials'], cases, args.pairs)
    partial.write_text(json.dumps(result, indent=2) + '\n')
    partial.rename(args.output / 'results.json')
    return bool(result['failures'])


if __name__ == '__main__':
    sys.exit(main())
