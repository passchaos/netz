#!/usr/bin/env python3
"""Run an instrumented isolated scaling pair and summarize request phases."""
import argparse
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import time


def pct(values, p):
    ordered = sorted(values)
    if not ordered:
        return 0
    index = min(len(ordered) - 1, max(0, int((len(ordered) * p + 99) // 100) - 1))
    return ordered[index]


def summary(values):
    return {
        'p50': pct(values, 50), 'p90': pct(values, 90), 'p99': pct(values, 99),
        'p999': pct(values, 999), 'max': max(values), 'mean': sum(values) / len(values),
    }


def read_u64(path):
    data = path.read_bytes()
    count = len(data) // 8
    return struct.unpack(f'<{count}Q', data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--count', type=int, default=256)
    parser.add_argument('--iterations', type=int, default=100)
    parser.add_argument('--payload', type=int, default=1024)
    parser.add_argument('--fec', type=int, default=1)
    parser.add_argument('--shared', type=int, default=0)
    parser.add_argument('--executors', type=int, default=1)
    parser.add_argument('--cpus', nargs=2, type=int, default=[12, 13])
    args = parser.parse_args()
    binary = args.binary.resolve()
    if args.output.exists() and any(args.output.iterdir()):
        parser.error('new or empty output required')
    args.output.mkdir(parents=True, exist_ok=True)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('127.0.0.1', 0))
    port = sock.getsockname()[1]
    sock.close()
    os.sched_setaffinity(0, {next(c for c in sorted(os.sched_getaffinity(0)) if c not in args.cpus)})
    environment = {**os.environ, 'NETZ_KCP_ECHO_INTERVAL_MS': '0', 'NETZ_KCP_DATAGRAM_CAPABILITY': '0'}
    processes, handles = {}, {}
    resources = {}
    try:
        for role, cpu in [('server', args.cpus[1]), ('client', args.cpus[0])]:
            env = {**environment, 'NETZ_KCP_DIAG_PATH': str(args.output / (role + '.bin'))}
            command = ['taskset', '-c', str(cpu), str(binary), role, str(port), str(args.count),
                       str(args.iterations), str(args.payload), str(args.fec), str(args.shared), str(args.executors)]
            handles[role] = (args.output / (role + '.log')).open('x')
            processes[role] = subprocess.Popen(command, stdout=handles[role], stderr=subprocess.STDOUT, env=env)
            if role == 'server':
                time.sleep(0.1)
        deadline = time.monotonic() + 180
        pending = set(processes)
        while pending:
            for role in list(pending):
                pid, status, usage = os.wait4(processes[role].pid, os.WNOHANG)
                if pid:
                    processes[role].returncode = os.waitstatus_to_exitcode(status)
                    resources[role] = {
                        'exit_code': processes[role].returncode,
                        'user_s': usage.ru_utime, 'system_s': usage.ru_stime,
                        'max_rss_kib': usage.ru_maxrss,
                    }
                    pending.remove(role)
            if pending and time.monotonic() >= deadline:
                raise TimeoutError('peers exceeded deadline')
            if pending:
                time.sleep(0.01)
        for role in ['client', 'server']:
            if resources[role]['exit_code'] != 0:
                raise RuntimeError(f'{role} failed: {(args.output / (role + ".log")).read_text()[-2000:]}')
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
    records = {}
    for role in ['client', 'server']:
        lines = (args.output / (role + '.log')).read_text().splitlines()
        records[role] = [json.loads(line) for line in lines if line.startswith('{"protocol":')][-1]
    client = read_u64(args.output / 'client.bin')
    server = read_u64(args.output / 'server.bin')
    total = args.count * args.iterations
    assert len(client) == total * 3 and len(server) == total * 2, (len(client), len(server), total)
    phases = {key: [] for key in ['total', 'write', 'read', 'forward', 'server', 'return']}
    slow_ids = {}
    for index in range(total):
        c0, c1, c2 = client[index * 3:index * 3 + 3]
        s0, s1 = server[index * 2:index * 2 + 2]
        total_ns = c2 - c0
        write_ns = c1 - c0
        read_ns = c2 - c1
        forward = s0 - c1
        server_ns = s1 - s0
        ret = c2 - s1
        phases['total'].append(total_ns)
        phases['write'].append(write_ns)
        phases['read'].append(read_ns)
        phases['forward'].append(forward)
        phases['server'].append(server_ns)
        phases['return'].append(ret)
    threshold = pct(phases['total'], 99)
    slow = [i for i in range(total) if phases['total'][i] >= threshold]
    slow_set = set(slow)
    for i in slow:
        c0, c1, c2 = client[i * 3:i * 3 + 3]
        s0, s1 = server[i * 2:i * 2 + 2]
        connection = i // args.iterations
        slow_ids[connection] = slow_ids.get(connection, 0) + 1
    # Per-connection p99 distribution.
    connection_p99 = []
    for connection in range(args.count):
        base = connection * args.iterations
        values = phases['total'][base:base + args.iterations]
        connection_p99.append({'id': connection, 'p50': pct(values, 50), 'p99': pct(values, 99),
                               'max': max(values), 'mean': sum(values) / len(values)})
    ordered_connections = sorted(connection_p99, key=lambda row: row['p99'], reverse=True)
    # Request start timeline of slow requests (relative to first client start).
    first_start = min(client[i * 3] for i in range(total))
    buckets = {}
    for i in slow:
        bucket = (client[i * 3] - first_start) // 10_000_000  # 10 ms buckets
        buckets[bucket] = buckets.get(bucket, 0) + 1
    result = {
        'binary': str(binary), 'binary_sha256': __import__('hashlib').sha256(binary.read_bytes()).hexdigest(),
        'count': args.count, 'iterations': args.iterations, 'payload': args.payload, 'fec': args.fec,
        'shared': args.shared, 'executors': args.executors, 'cpus': args.cpus,
        'records': records, 'resources': resources,
        'phase_ns': {key: summary(values) for key, values in phases.items()},
        'slow_threshold_ns': threshold,
        'slow_connection_counts': sorted(slow_ids.items(), key=lambda item: -item[1])[:20],
        'slow_connections_total': len(slow_ids),
        'slow_phase_ns': {key: summary([phases[key][i] for i in slow]) for key in ['total', 'write', 'read', 'forward', 'server', 'return']},
        'fast_phase_ns': {key: summary([phases[key][i] for i in range(total) if i not in slow_set]) for key in ['total', 'write', 'read', 'forward', 'server', 'return']},
        'worst_connections': ordered_connections[:20],
        'best_connections': ordered_connections[-5:],
        'slow_10ms_buckets': {str(k): v for k, v in sorted(buckets.items())},
        'connection_p99_ms': {
            'p50': pct([row['p99'] for row in connection_p99], 50) / 1e6,
            'p90': pct([row['p99'] for row in connection_p99], 90) / 1e6,
            'p99': pct([row['p99'] for row in connection_p99], 99) / 1e6,
            'max': max(row['p99'] for row in connection_p99) / 1e6,
        },
    }
    (args.output / 'diagnosis.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({key: result[key] for key in ['records', 'resources', 'phase_ns', 'slow_phase_ns', 'fast_phase_ns', 'connection_p99_ms']}, indent=1))
    print('slow connections', result['slow_connections_total'], result['slow_connection_counts'][:10])
    print('worst connections', result['worst_connections'][:5])
    print('slow 10ms buckets', result['slow_10ms_buckets'])


if __name__ == '__main__':
    main()
