#!/usr/bin/env python3
"""Byte-verified native isolated-endpoint CPU profile; timings are instrumented."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time
import sys
sys.path.insert(0, str(Path("tools/interop/kcp/scaling").resolve()))
import run as scaling


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--count', type=int, default=256)
    parser.add_argument('--iterations', type=int, default=1000)
    parser.add_argument('--payload', type=int, default=1024)
    parser.add_argument('--fec', choices=['on', 'off'], default='on')
    parser.add_argument('--cpus', nargs=2, type=int, required=True)
    args = parser.parse_args()
    if not 1 <= args.count <= 1024 or not 1 <= args.iterations <= 10000 or not 8 <= args.payload <= 32768:
        parser.error('invalid workload')
    allowed = sorted(os.sched_getaffinity(0))
    if len(set(args.cpus)) != 2 or not set(args.cpus) <= set(allowed):
        parser.error('two distinct allowed CPUs required')
    controller = next((c for c in allowed if c not in args.cpus), None)
    if controller is not None:
        os.sched_setaffinity(0, {controller})
    if args.output.exists() and any(args.output.iterdir()):
        parser.error('new or empty output required')
    binary = args.binary.resolve()
    manifest = json.loads(binary.with_suffix('.manifest.json').read_text())
    if manifest['binary_sha256'] != hashlib.sha256(binary.read_bytes()).hexdigest():
        parser.error('fixed binary mismatch')
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / 'native-build.json').write_text(json.dumps(manifest, indent=2) + '\n')
    port = scaling.production.udp.free_ports()[1]
    processes, handles, resources, commands = {}, {}, {}, {}
    try:
        for role, cpu in [('server', args.cpus[1]), ('client', args.cpus[0])]:
            data = args.output / (role + '.data')
            command = ['perf', 'record', '-e', 'cycles:u', '-F', '199', '--call-graph', 'dwarf', '-o', str(data), '--',
                       'taskset', '-c', str(cpu), str(binary), role, str(port), str(args.count), str(args.iterations),
                       str(args.payload), str(int(args.fec == 'on')), '1', '0']
            commands[role] = command
            (args.output / 'commands.json').write_text(json.dumps(commands, indent=2) + '\n')
            handles[role] = (args.output / (role + '.log')).open('w')
            processes[role] = subprocess.Popen(command, stdout=handles[role], stderr=subprocess.STDOUT)
            if role == 'server':
                time.sleep(0.1)
        deadline = time.monotonic() + 180
        for role in ['client', 'server']:
            resources[role] = scaling.production.udp.wait_child(processes[role], deadline)
            if resources[role]['exit_code'] != 0:
                raise RuntimeError(f'{role} profile failed')
    finally:
        for process in processes.values():
            if process.returncode is None:
                try:
                    os.kill(process.pid, 9)
                except ProcessLookupError:
                    pass
                try:
                    _, status, _ = os.wait4(process.pid, 0)
                    process.returncode = os.waitstatus_to_exitcode(status)
                except ChildProcessError:
                    process.returncode = -9
        for handle in handles.values():
            handle.close()
    expected = scaling.checksum(args.count, args.iterations, args.payload)
    records = {}
    for role in ['client', 'server']:
        record = scaling.production.udp.record(args.output / (role + '.log'))
        if (record['protocol'], record['role'], record['connections'], record['iterations'], record['payload_bytes'],
            record['total_bytes'], record['checksum']) != ('native_isolated', role, args.count, args.iterations,
            args.payload, args.count * args.iterations * args.payload, expected):
            raise ValueError('profile byte identity mismatch')
        records[role] = record
        data = args.output / (role + '.data')
        with (args.output / (role + '-flat.txt')).open('w') as report:
            subprocess.run(['perf', 'report', '-i', str(data), '--stdio', '--no-children', '--sort', 'comm,dso,symbol',
                            '--percent-limit', '1'], stdout=report, check=True)
        raw = data.read_bytes()
        (args.output / (role + '.perf.data.gz')).write_bytes(gzip.compress(raw))
    result = {'schema': 1, 'native_build': manifest, 'commands': commands,
              'count': args.count, 'iterations': args.iterations, 'payload': args.payload, 'fec': args.fec,
              'records': records, 'instrumented_process_resources': resources,
              'raw_data_sha256': {role: hashlib.sha256((args.output / (role + '.data')).read_bytes()).hexdigest()
                                  for role in ['client', 'server']}}
    (args.output / 'results.json').write_text(json.dumps(result, indent=2) + '\n')
    shutil.copy2(Path(__file__), args.output / 'profile-runner.py')
    print('PASS native isolated profile verifies', args.count * args.iterations * args.payload, 'bytes per direction')


if __name__ == '__main__':
    main()
