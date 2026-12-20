"""Run fixed native KCP and QUIC peers through one competitive UDP bottleneck."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from benchmark import expected_checksum, record, reserve_ports
from pacing.policy import environment as pacing_environment
from scaling.resources import wait_peers
from relay import Relay

PAYLOAD = 32768
TOTAL = 2097152
ROWS = (
    ('plain-unpaced', 'native_cc', False),
    ('plain-paced', 'native_cc', True),
    ('fec-unpaced', 'native_fec_cc', False),
    ('fec-paced', 'native_fec_cc', True),
    ('quic-control', 'quic', False),
)


def profiles(candidate=False, selected=None):
    rows = []
    for label, protocol, paced in ROWS:
        if selected is not None and label not in selected:
            continue
        rows.append((label, protocol, paced, 'native'))
        if candidate and protocol != 'quic':
            rows.append((label + '-candidate', protocol, paced, 'candidate'))
    return rows


def transfer(binaries, directory, protocol, paced, cpus, head_start_ms, solo=False, build='native', native_lead_ms=0):
    directory.mkdir(parents=True)
    protocols = [protocol, 'quic'] if not solo else [protocol]
    socket_pairs = [reserve_ports() for _ in protocols]
    ports = [tuple(sock.getsockname()[1] for sock in pair) for pair in socket_pairs]
    relay = Relay(ports, protocols, cpus[-1])
    processes = [{} for _ in protocols]
    handles = []
    executables = [binaries['quic' if name == 'quic' else build] for name in protocols]
    env = {k: v for k, v in os.environ.items() if not k.startswith('NETZ_KCP_')}
    paced_env = pacing_environment(env, 0) if paced else env
    relay.start()
    try:
        def start(flow, direction):
            role = ('client', 'server')[direction]
            local = ports[flow][direction]
            socket_pairs[flow][direction].close()
            log = (directory / f'{flow}-{role}.log').open('w')
            handles.append(log)
            args = ['taskset', '-c', str(cpus[2 * flow + direction]), str(executables[flow]),
                    role, protocols[flow], str(local), str(relay.port), 'bulk', '1', '0',
                    str(PAYLOAD), str(TOTAL)]
            policy = paced_env if flow == 0 else env
            processes[flow][role] = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT, env=policy)

        for flow in range(len(protocols)):
            start(flow, 1)
        time.sleep(0.1)
        if solo:
            start(0, 0)
        elif protocol != 'quic' and native_lead_ms:
            start(0, 0)
            time.sleep(native_lead_ms / 1000)
            start(1, 0)
        else:
            start(1, 0)
            if head_start_ms:
                time.sleep(head_start_ms / 1000)
            start(0, 0)
        deadline = time.monotonic() + 120
        with ThreadPoolExecutor(max_workers=len(protocols)) as pool:
            futures = [pool.submit(wait_peers, group, binary, deadline)
                       for group, binary in zip(processes, executables)]
            resources = [future.result() for future in futures]
        checksum = expected_checksum('bulk', 1, PAYLOAD, TOTAL, 0)
        records = []
        for flow, name in enumerate(protocols):
            peers = {}
            for role in ('client', 'server'):
                assert resources[flow][role]['exit_code'] == 0, (flow, role)
                peer = record(directory / f'{flow}-{role}.log')
                assert (peer['protocol'], peer['role'], peer['total_bytes'], peer['checksum']) == (name, role, TOTAL, checksum)
                peers[role] = peer
            records.append(peers)
        assert all(item['client']['elapsed_ns'] > 0 for item in records)
    finally:
        for group in processes:
            for process in group.values():
                if process.returncode is not None:
                    continue
                try:
                    os.kill(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    _, status, _ = os.wait4(process.pid, 0)
                    process.returncode = os.waitstatus_to_exitcode(status)
                except ChildProcessError:
                    process.returncode = -9
        for pair in socket_pairs:
            for sock in pair:
                sock.close()
        for handle in handles:
            handle.close()
        relay.close()
        (directory / 'relay.json').write_text(json.dumps(dict(peak_bytes=relay.peak_bytes, events=relay.events)) + '\n')
    return dict(records=records, resources=resources)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('native', type=Path)
    parser.add_argument('quic', type=Path)
    parser.add_argument('--candidate', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--cpus', nargs=5, type=int, default=[4, 5, 7, 8, 6])
    parser.add_argument('--pairs', type=int, default=8)
    parser.add_argument('--profiles', nargs='+', choices=[row[0] for row in ROWS])
    parser.add_argument('--head-start-ms', type=int, default=0)
    parser.add_argument('--native-lead-ms', type=int, default=0)
    parser.add_argument('--solo', action='store_true')
    args = parser.parse_args()
    allowed = os.sched_getaffinity(0)
    if not set(args.cpus) <= allowed or len(set(args.cpus)) != 5 or not (allowed - set(args.cpus)):
        parser.error('five distinct worker CPUs and one separate controller CPU required')
    leads = (args.head_start_ms, args.native_lead_ms)
    if not 1 <= args.pairs <= 64 or not all(0 <= ms <= 1000 for ms in leads):
        parser.error('require 1..64 repetitions and a process head start of 0..1000 ms')
    if all(leads) or (args.solo and any(leads)):
        parser.error('a two-flow workload can give either KCP or QUIC the lead')
    if args.profiles and len(set(args.profiles)) != len(args.profiles):
        parser.error('duplicate profile')
    controller = min(allowed - set(args.cpus))
    os.sched_setaffinity(0, {controller})
    binaries = {name: getattr(args, name).resolve() for name in ('native', 'quic')}
    if args.candidate:
        binaries['candidate'] = args.candidate.resolve()
    cases = profiles(args.candidate is not None, args.profiles)
    result = dict(binaries={name: dict(path=str(binary), sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
                            for name, binary in binaries.items()},
                  pairs=args.pairs, rows=cases, profiles=args.profiles, cpus=args.cpus, controller_cpu=controller,
                  solo=args.solo, head_start_ms=args.head_start_ms, native_lead_ms=args.native_lead_ms,
                  load_before=os.getloadavg(),
                  trials=[], failures=[])
    args.output.mkdir(parents=True)
    partial = args.output / 'results.partial.json'
    for pair in range(1, args.pairs + 1):
        for label, protocol, paced, build in (cases if pair % 2 else reversed(cases)):
            where = args.output / f'{pair}-{label}'
            identity = dict(pair=pair, label=label)
            try:
                receipt = transfer(binaries, where, protocol, paced, args.cpus, args.head_start_ms,
                                   solo=args.solo, build=build, native_lead_ms=args.native_lead_ms)
            except Exception as error:
                result['failures'].append(dict(identity, error=str(error)))
                print('FAIL', identity, error, flush=True)
            else:
                result['trials'].append(dict(identity, **receipt))
                print('PASS', identity, [p['client']['elapsed_ns'] for p in receipt['records']], flush=True)
            partial.write_text(json.dumps(result) + '\n')
    result['load_after'] = os.getloadavg()
    partial.write_text(json.dumps(result, indent=2) + '\n')
    partial.rename(args.output / 'results.json')
    return bool(result['failures'])


if __name__ == '__main__':
    sys.exit(main())
