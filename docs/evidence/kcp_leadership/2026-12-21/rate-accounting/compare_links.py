"""Pair fixed paced KCP peers over delayed, lossy and reordered links."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import statistics
import sys

sys.path.insert(0, str(Path.cwd() / 'tools/interop/kcp'))
from benchmark import trial
from scaling.resources import wait_peers

CASES = (
    ('rtt20_rate10', 524288),
    ('rtt20_rate10', 2097152),
    ('rtt20', 524288),
    ('rtt20_loss1', 524288),
    ('rtt20_burst3', 524288),
    ('rtt20_reorder5', 524288),
    ('loopback', 4194304),
)
PROTOCOLS = ('native_cc', 'native_fec_cc')


def ratio_interval(ratios):
    rng = random.Random(93173)
    samples = sorted(statistics.median(rng.choices(ratios, k=len(ratios))) for _ in range(5000))
    return statistics.median(ratios), [samples[124], samples[4874]]


def summary(trials):
    rows = []
    for condition, size in CASES:
        for protocol in PROTOCOLS:
            selected = {label: {row['pair']: row for row in trials
                                if (row['condition'], row['size'], row['protocol'], row['version'])
                                == (condition, size, protocol, label)}
                        for label in ('baseline', 'candidate')}
            baseline, candidate = selected['baseline'], selected['candidate']
            pairs = sorted(baseline.keys() & candidate.keys())
            if not pairs:
                continue
            ratios = [candidate[p]['throughput_mib_s'] / baseline[p]['throughput_mib_s'] for p in pairs]
            ratio, ci = ratio_interval(ratios)
            def cpu(t):
                return sum(r['user_s'] + r['system_s'] for r in t['resources'].values())
            def wire(t):
                return sum(r['sent_bytes'] for r in t['records'].values())
            cpu_ratios = [cpu(candidate[p]) / cpu(baseline[p]) for p in pairs]
            wire_ratios = [wire(candidate[p]) / wire(baseline[p]) for p in pairs]
            rows.append(dict(condition=condition, size=size, protocol=protocol, ratio=ratio, ci95=ci,
                             pairs=len(ratios), wins=sum(x > 1 for x in ratios),
                             cpu_ratio=list(ratio_interval(cpu_ratios)), wire_ratio=list(ratio_interval(wire_ratios)),
                             retransmits={label: statistics.median(versions[p]['records']['client']['kcp_retransmits']
                                                                   for p in pairs)
                                          for label, versions in selected.items()}))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--pairs', type=int, default=8)
    parser.add_argument('--cpus', nargs=3, type=int, default=[4, 5, 6])
    parser.add_argument('--conditions', nargs='+', choices=sorted({c for c, _ in CASES}))
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    allowed = os.sched_getaffinity(0)
    if not 1 <= args.pairs <= 64 or len(set(args.cpus)) != 3 or not set(args.cpus) <= allowed:
        parser.error('require valid pairs and three distinct allowed worker CPUs')
    controller = next(iter(sorted(allowed - set(args.cpus))), None)
    if controller is not None:
        os.sched_setaffinity(0, {controller})
    for key in list(os.environ):
        if key.startswith('NETZ_KCP_'):
            del os.environ[key]
    os.environ.update(NETZ_KCP_PACING="1", NETZ_KCP_PACING_RATE="0")
    bins = {name: getattr(args, name).resolve() for name in ('baseline', 'candidate')}
    args.output.mkdir(parents=True)
    cases = [case for case in CASES if not args.conditions or case[0] in args.conditions]
    result = dict(
        binaries={name: dict(path=str(binary), sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
                  for name, binary in bins.items()},
        cases=cases, native_pacing_rate=0, pairs=args.pairs, cpus=args.cpus, controller_cpu=controller,
        load_before=os.getloadavg(), trials=[], failures=[],
    )
    partial = args.output / 'results.partial.json'
    for condition, size in cases:
        for name in bins:
            (args.output / str(size) / name).mkdir(parents=True, exist_ok=True)
        for protocol in PROTOCOLS:
            for pair in range(1, args.pairs + 1):
                order = list(bins) if pair % 2 else list(reversed(bins))
                for name in order:
                    ident = dict(condition=condition, size=size, protocol=protocol, pair=pair, version=name)
                    try:
                        transfer = trial(bins[name], args.output / str(size) / name, condition, 'bulk',
                                         32768, size, 1, 0, pair, protocol, args.cpus,
                                         resource_collector=wait_peers, require_fec_policy=True)
                    except Exception as exc:
                        result['failures'].append(dict(**ident, error=str(exc)))
                        print('FAIL', ident, exc, flush=True)
                    else:
                        result['trials'].append(dict(transfer, **ident))
                        print('PASS', ident, round(transfer['throughput_mib_s'], 3),
                              transfer['records']['client']['kcp_retransmits'], flush=True)
                    partial.write_text(json.dumps(result, indent=2) + '\n')
    result.update(summary=summary(result['trials']), load_after=os.getloadavg())
    partial.write_text(json.dumps(result, indent=2) + '\n')
    partial.rename(args.output / 'results.json')
    print(json.dumps(result['summary'], indent=2), flush=True)
    return bool(result['failures'])


if __name__ == '__main__':
    sys.exit(main())
