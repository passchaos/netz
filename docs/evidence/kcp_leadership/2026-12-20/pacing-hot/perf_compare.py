#!/usr/bin/env python3
"""Paired retired user-instruction comparison with pacing enabled on both images."""
import argparse
import json
import os
from pathlib import Path
import random
import re
import socket
import statistics
import subprocess
import time

ROOT = Path(__file__).resolve().parent


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def parse_instructions(path):
    for line in path.read_text().splitlines():
        if 'instructions:u' in line:
            value = line.strip().split()[0].replace(',', '')
            return int(value)
    raise ValueError('missing instructions counter: ' + str(path))


def run_peer(binary, role, port, count, iterations, payload, fec, shared, cpu, log, perf, pacing):
    command = ['perf', 'stat', '-e', 'instructions:u', '-o', str(perf), '--', str(binary),
               role, str(port), str(count), str(iterations), str(payload), str(fec), str(shared), '1']
    environment = os.environ.copy()
    for key in list(environment):
        if key.startswith('NETZ_KCP_'):
            environment.pop(key)
    if pacing:
        environment['NETZ_KCP_PACING'] = '1'
        environment['NETZ_KCP_PACING_RATE'] = '0'
    with log.open('w') as handle:
        return subprocess.Popen(command, cwd=ROOT.parents[4], env=environment, stdout=handle,
                                stderr=subprocess.STDOUT,
                                preexec_fn=lambda cpu=cpu: os.sched_setaffinity(0, {cpu}))


def trial(binary, label, count, payload, fec, shared, pair, cpus, out, pacing):
    port = free_port()
    name = f'n{count}-p{payload}-fec{int(fec)}-r{pair}-{label}-{"shared" if shared else "isolated"}'
    logs = {role: out / f'{name}-{role}.log' for role in ('server', 'client')}
    perfs = {role: out / f'{name}-{role}.perf' for role in ('server', 'client')}
    processes = {}
    try:
        processes['server'] = run_peer(binary, 'server', port, count, 100, payload, int(fec), int(shared), cpus[1],
                                       logs['server'], perfs['server'], pacing)
        time.sleep(0.1)
        processes['client'] = run_peer(binary, 'client', port, count, 100, payload, int(fec), int(shared), cpus[0],
                                       logs['client'], perfs['client'], pacing)
        deadline = time.monotonic() + 180
        for role, process in processes.items():
            remaining = max(0.0, deadline - time.monotonic())
            try:
                process.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                raise RuntimeError(f'{label} {role} timeout')
            if process.returncode != 0:
                raise RuntimeError(f'{label} {role} exit {process.returncode}: {logs[role].read_text()[-1000:]}')
    finally:
        for process in processes.values():
            if process.poll() is None:
                process.kill()
                process.wait()
    instructions = {role: parse_instructions(perfs[role]) for role in ('server', 'client')}
    records = {}
    for role, path in logs.items():
        records[role] = [json.loads(line) for line in path.read_text().splitlines()
                         if line.startswith('{') and '"protocol"' in line][-1]
    for role, record in records.items():
        if record['role'] != role or record['connections'] != count or record['iterations'] != 100 or record['payload_bytes'] != payload:
            raise ValueError('wrong peer identity')
    return dict(label=label, count=count, payload=payload, fec=fec, shape='shared' if shared else 'isolated', pair=pair,
                instructions=instructions, total_instructions=sum(instructions.values()),
                records=records)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--pairs', type=int, default=8)
    parser.add_argument('--cpus', nargs=2, type=int, required=True)
    parser.add_argument('--baseline-pacing', type=int, choices=[0, 1], default=1)
    parser.add_argument('--candidate-pacing', type=int, choices=[0, 1], default=1)
    args = parser.parse_args()
    if args.output.exists() and any(args.output.iterdir()):
        parser.error('new or empty output required')
    args.output.mkdir(parents=True, exist_ok=True)
    for label in ('baseline', 'candidate'):
        (args.output / label).mkdir()
    binaries = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}
    trials = []
    for count in (256,):
        for payload in (1024,):
            for fec in (False, True):
                for shared in (True, False):
                    for pair in range(1, args.pairs + 1):
                        for label in (['baseline', 'candidate'] if pair % 2 else ['candidate', 'baseline']):
                            pacing = bool(args.baseline_pacing if label == 'baseline' else args.candidate_pacing)
                            trial_row = trial(binaries[label], label, count, payload, fec, shared, pair,
                                              args.cpus, args.output / label, pacing)
                            trials.append(trial_row)
                            print(f"PASS {label} fec={int(fec)} {'shared' if shared else 'isolated'} r={pair} "
                                  f"instructions={trial_row['total_instructions']}", flush=True)
    rows = []
    for count, payload, fec, shape in sorted({(t['count'], t['payload'], t['fec'], t['shape']) for t in trials}):
        selected = {label: {t['pair']: t for t in trials if t['label'] == label and
                    (t['count'], t['payload'], t['fec'], t['shape']) == (count, payload, fec, shape)}
                    for label in ('baseline', 'candidate')}
        pairs = sorted(selected['baseline'].keys() & selected['candidate'].keys())
        ratios = [selected['candidate'][p]['total_instructions'] / selected['baseline'][p]['total_instructions']
                  for p in pairs]
        rng = random.Random(93173)
        boot = sorted(statistics.median(rng.choices(ratios, k=len(ratios))) for _ in range(5000))
        rows.append(dict(count=count, payload=payload, fec=fec, shape=shape, pairs=len(pairs),
                         paired_instruction_ratio=statistics.median(ratios), wins=sum(r < 1 for r in ratios),
                         ci95=[boot[124], boot[4874]],
                         baseline_instructions=statistics.median(selected['baseline'][p]['total_instructions'] for p in pairs),
                         candidate_instructions=statistics.median(selected['candidate'][p]['total_instructions'] for p in pairs)))
    result = dict(schema=1, pairs=args.pairs, cpus=args.cpus, binaries={k: str(v) for k, v in binaries.items()},
                  baseline_pacing=bool(args.baseline_pacing), candidate_pacing=bool(args.candidate_pacing),
                  load=os.getloadavg(), rows=rows, trials=trials)
    (args.output / 'results.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(rows, indent=2))


if __name__ == '__main__':
    main()
