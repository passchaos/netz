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
from pacing.policy import validate_rate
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


def flow_policies(protocol, paced, solo, competitor):
    selected = [(protocol, paced)]
    if not solo:
        selected.append((protocol, paced) if competitor == 'matched' else ('quic', False))
    return selected


def transfer(binaries, directory, protocol, paced, cpus, head_start_ms, solo=False, build='native',
             native_lead_ms=0, competitor='quic', step=False, total=TOTAL, primary_first=False,
             duplex=False, pacing_rate=0):
    directory.mkdir(parents=True)
    policies = flow_policies(protocol, paced, solo, competitor)
    protocols = [name for name, _ in policies]
    socket_pairs = [reserve_ports() for _ in protocols]
    ports = [tuple(sock.getsockname()[1] for sock in pair) for pair in socket_pairs]
    relay = Relay(ports, protocols, cpus[-1], step=step, duplex=duplex)
    processes = [{} for _ in protocols]
    handles = []
    executables = [binaries['quic' if name == 'quic' else build if i == 0 else 'native']
                   for i, name in enumerate(protocols)]
    env = {k: v for k, v in os.environ.items() if not k.startswith('NETZ_KCP_')}
    environments = [pacing_environment(env, pacing_rate if enabled else None) for _, enabled in policies]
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
                    str(PAYLOAD), str(total)]
            processes[flow][role] = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT, env=environments[flow])

        for flow in range(len(protocols)):
            start(flow, 1)
        time.sleep(0.1)
        if solo:
            start(0, 0)
        elif primary_first:
            start(0, 0)
            start(1, 0)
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
        checksum = expected_checksum('bulk', 1, PAYLOAD, total, 0)
        records = []
        for flow, name in enumerate(protocols):
            peers = {}
            for role in ('client', 'server'):
                assert resources[flow][role]['exit_code'] == 0, (flow, role)
                peer = record(directory / f'{flow}-{role}.log')
                assert (peer['protocol'], peer['role'], peer['total_bytes'], peer['checksum']) == (name, role, total, checksum)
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
        trace = dict(peak_bytes=relay.peak_bytes, events=relay.events, origin_ns=relay.origin_ns)
        if step:
            trace['steps'] = relay.schedule.steps
        if duplex:
            trace['duplex'] = True
        (directory / 'relay.json').write_text(json.dumps(trace) + '\n')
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
    parser.add_argument('--competitor', choices=('quic', 'matched'), default='quic')
    parser.add_argument('--step', action='store_true')
    parser.add_argument('--duplex', action='store_true', help='serialize forward and reverse traffic independently')
    parser.add_argument('--pacing-rate', type=int, default=0, metavar='BYTES_PER_SECOND',
                        help='limit paced KCP rows to this wire rate (zero leaves the derived rate uncapped)')
    parser.add_argument('--bytes', type=int, default=TOTAL, dest='total')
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
    if args.native_lead_ms and args.competitor == 'matched':
        parser.error('use a process lead for matching native and QUIC setup times')
    if not PAYLOAD <= args.total <= 32 * TOTAL:
        parser.error('invalid transfer size for the requested profile')
    try:
        validate_rate(args.pacing_rate)
    except ValueError as error:
        parser.error(str(error))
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
                  competitor=args.competitor, step=args.step, total=args.total,
                  load_before=os.getloadavg(),
                  trials=[], failures=[])
    if args.duplex:
        result['duplex'] = True
    if args.pacing_rate:
        result['pacing_rate'] = args.pacing_rate
    args.output.mkdir(parents=True)
    partial = args.output / 'results.partial.json'
    for pair in range(1, args.pairs + 1):
        swap = not args.solo and args.competitor == 'matched' and args.head_start_ms == 0 and pair % 2 == 0
        cpus = [*args.cpus[2:4], *args.cpus[:2], args.cpus[4]] if swap else args.cpus
        for label, protocol, paced, build in (cases if pair % 2 else reversed(cases)):
            where = args.output / f'{pair}-{label}'
            identity = dict(pair=pair, label=label)
            try:
                receipt = transfer(binaries, where, protocol, paced, cpus, args.head_start_ms,
                                   solo=args.solo, build=build, native_lead_ms=args.native_lead_ms,
                                   competitor=args.competitor, step=args.step, total=args.total,
                                   primary_first=swap, duplex=args.duplex, pacing_rate=args.pacing_rate)
            except Exception as error:
                result['failures'].append(dict(identity, error=str(error)))
                print('FAIL', identity, error, flush=True)
            else:
                result['trials'].append(dict(identity, worker_cpus=cpus, primary_first=swap, **receipt))
                print('PASS', identity, [p['client']['elapsed_ns'] for p in receipt['records']], flush=True)
            partial.write_text(json.dumps(result) + '\n')
    result['load_after'] = os.getloadavg()
    partial.write_text(json.dumps(result, indent=2) + '\n')
    partial.rename(args.output / 'results.json')
    return bool(result['failures'])


if __name__ == '__main__':
    sys.exit(main())
