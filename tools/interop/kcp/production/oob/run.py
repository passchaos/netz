#!/usr/bin/env python3
"""Compare authenticated native and pinned stock kcp-go unreliable OOB bursts."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import random
import statistics
import subprocess

ROOT = Path(__file__).resolve().parents[2]
REPO = ROOT.parents[2]
_spec = importlib.util.spec_from_file_location('production_trials', ROOT / 'production/run.py')
production = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(production)
_prov = importlib.util.spec_from_file_location('oob_provenance', ROOT / 'production/quic/provenance.py')
provenance = importlib.util.module_from_spec(_prov)
_prov.loader.exec_module(provenance)
_res = importlib.util.spec_from_file_location('oob_resources', ROOT / 'production/quic/resources.py')
quic_resources = importlib.util.module_from_spec(_res)
_res.loader.exec_module(quic_resources)

PROTOCOLS = [('netz', 'native_fec_cc'), ('kcp-go', 'go_fec_cc')]
CONDITIONS = ['loopback', 'rtt20', 'rtt20_loss1', 'rtt20_rate10', 'rtt20_burst3', 'rtt20_reorder5']
PAYLOADS = [64, 1024, 1240]
DATAGRAM_QUEUE = {'datagrams': 2048, 'bytes': 4194304}
QUIET_WINDOW_MS = 20
NATIVE_MAX_PAYLOAD = 1247
GO_MAX_PAYLOAD = 1240
ENVIRONMENT = [
    'NETZ_KCP_ECHO_INTERVAL_MS', 'NETZ_KCP_WRITE_RATE', 'NETZ_KCP_WRITE_BURST',
    'NETZ_KCP_FEC_GROUP_AGE_MS', 'NETZ_KCP_FEC_RETAINED_AGE_MS',
    'NETZ_KCP_FEC_MIN_PARITY_DATA', 'NETZ_KCP_FEC_SKIP_GAP_MS',
    'NETZ_KCP_INITIAL_CWND', 'NETZ_KCP_INITIAL_SSTHRESH',
    'NETZ_KCP_PACING', 'NETZ_KCP_PACING_RATE',
    'NETZ_KCP_DATAGRAM_CAPABILITY', 'NETZ_KCP_DATAGRAM_QUEUE', 'NETZ_KCP_DATAGRAM_QUEUE_BYTES',
]


def oob_count(condition, quick):
    if quick:
        return 32 if condition == 'loopback' else 16
    return 300 if condition == 'loopback' else 128


def payload_block(payload):
    return bytes((i * 17 + 3) & 255 for i in range(payload))


def payload_checksum(index, payload):
    block = payload_block(payload)
    current = index.to_bytes(8, 'little') + block[8:] if payload >= 8 else block
    return sum(current)


def sent_checksum(count, payload):
    return sum(payload_checksum(index, payload) for index in range(count))


def metric_values(trial):
    client = trial['records']['client']
    server = trial['records']['server']
    oob = client['oob']
    count, payload = trial['oob_count'], trial['payload']
    delivered = oob['delivered']
    elapsed = client['elapsed_ns']
    return {
        'delivery_ratio': delivered / count,
        'completion_ms': elapsed / 1e6,
        'send_ms': oob['send_ns'] / 1e6,
        'goodput_mib_s': delivered * payload * 1e9 / elapsed / 1048576,
        'cpu_s': sum(r['user_s'] + r['system_s'] for r in trial['resources'].values()),
        'rss_kib': sum(r['process_peak_rss_kib'] for r in trial['resources'].values()),
        'wire_bytes_per_attempted_byte': sum(r['sent_bytes'] for r in trial['records'].values()) / (count * payload),
        'duplicates': oob['duplicates'],
    }


def safe_ratio(numerator, denominator):
    if denominator > 0:
        return numerator / denominator
    if numerator == 0:
        return 1.0
    return 2.0


def bootstrap_ci(values):
    rng = random.Random(93173)
    boot = sorted(statistics.median(rng.choices(values, k=len(values))) for _ in range(5000))
    return [boot[124], boot[4874]]


def paired_ratio(selected, reference, pairs, name, higher_is_better):
    ratios = []
    for pair in pairs:
        left, right = selected[pair][name], reference[pair][name]
        ratios.append(safe_ratio(left, right) if higher_is_better else safe_ratio(right, left))
    ci = bootstrap_ci(ratios)
    return {
        'netz_median': statistics.median(selected[p][name] for p in pairs),
        'kcp_go_median': statistics.median(reference[p][name] for p in pairs),
        'paired_speedup': statistics.median(ratios), 'ci95': ci,
        'wins': sum(ratio > 1 for ratio in ratios), 'pairs': len(pairs),
        'outcome': 'win' if ci[0] > 1 else 'loss' if ci[1] < 1 else 'crossing',
        'paired_ratios': ratios,
    }


def paired_delta(selected, reference, pairs, name):
    deltas = [selected[p][name] - reference[p][name] for p in pairs]
    ci = bootstrap_ci(deltas)
    return {
        'netz_median': statistics.median(selected[p][name] for p in pairs),
        'kcp_go_median': statistics.median(reference[p][name] for p in pairs),
        'paired_delta_median': statistics.median(deltas), 'ci95': ci,
        'wins_or_ties': sum(delta >= 0 for delta in deltas), 'pairs': len(pairs),
        'outcome': 'win' if ci[0] > 0 else 'loss' if ci[1] < 0 else 'crossing',
        'paired_deltas': deltas,
    }


def summarize(trials):
    rows = []
    keys = sorted({(t['condition'], t['payload']) for t in trials})
    for condition, payload in keys:
        group = [t for t in trials if (t['condition'], t['payload']) == (condition, payload)]
        selected = {t['pair']: metric_values(t) for t in group if t['implementation'] == 'netz'}
        reference = {t['pair']: metric_values(t) for t in group if t['implementation'] == 'kcp-go'}
        pairs = sorted(selected.keys() & reference.keys())
        if not pairs:
            continue
        metrics = {'delivery_ratio': paired_delta(selected, reference, pairs, 'delivery_ratio')}
        for name, higher in [('completion_ms', False), ('send_ms', False), ('goodput_mib_s', True),
                             ('cpu_s', False), ('rss_kib', False),
                             ('wire_bytes_per_attempted_byte', False), ('duplicates', False)]:
            metrics[name] = paired_ratio(selected, reference, pairs, name, higher)
        rows.append({'condition': condition, 'payload': payload, 'count': group[0]['oob_count'],
                     'pairs': len(pairs), 'metrics': metrics})
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('native', type=Path)
    parser.add_argument('reference', type=Path)
    parser.add_argument('--pairs', type=int, default=8)
    parser.add_argument('--conditions', nargs='+', choices=CONDITIONS, default=CONDITIONS)
    parser.add_argument('--payloads', nargs='+', type=int, choices=PAYLOADS, default=PAYLOADS)
    parser.add_argument('--cpus', nargs=3, type=int)
    parser.add_argument('--quick', action='store_true')
    parser.add_argument('--output', type=Path, default=Path('zig-out/kcp-oob-comparison'))
    args = parser.parse_args()
    if not 1 <= args.pairs <= 64 or len(set(args.conditions)) != len(args.conditions) or len(set(args.payloads)) != len(args.payloads):
        parser.error('require 1..64 pairs and unique conditions/payloads')
    allowed = sorted(os.sched_getaffinity(0))
    cpus = args.cpus or allowed[-3:]
    if len(set(cpus)) != 3 or not set(cpus) <= set(allowed):
        parser.error('three distinct allowed CPUs required')
    controller_cpu = next((cpu for cpu in allowed if cpu not in cpus), None)
    if controller_cpu is None:
        parser.error('one additional allowed CPU required for the resource observer')
    os.sched_setaffinity(0, {controller_cpu})
    if args.output.exists() and any(args.output.iterdir()):
        parser.error('output must be new or empty; preserve earlier evidence')
    args.output.mkdir(parents=True, exist_ok=True)
    binaries = {'netz': args.native.resolve(), 'kcp-go': args.reference.resolve()}
    for implementation, binary in binaries.items():
        if not binary.is_file() or not os.access(binary, os.X_OK):
            parser.error(f'{implementation} binary is missing or not executable: {binary}')
    manifest = json.loads(args.reference.with_suffix('.manifest.json').read_text())
    reference_hash = hashlib.sha256(binaries['kcp-go'].read_bytes()).hexdigest()
    if manifest['reference_commit'] != 'f7d332cad5a5abc5ded9bc02f89f81803ffff866' or manifest['binary_sha256'] != reference_hash:
        parser.error('reference manifest does not match pinned binary')
    native_manifest_path = args.native.with_suffix('.manifest.json')
    native_manifest = json.loads(native_manifest_path.read_text()) if native_manifest_path.exists() else None
    if native_manifest and native_manifest['binary_sha256'] != hashlib.sha256(binaries['netz'].read_bytes()).hexdigest():
        parser.error('native source manifest does not match fixed binary')
    sources = [
        ROOT / 'bench_peer.zig', ROOT / 'oob.zig', ROOT / 'native/peer.zig', ROOT / 'native/transport.zig',
        ROOT / 'transport.zig', ROOT / 'protection/peer.zig', ROOT / 'protection/policy.py',
        ROOT / 'congestion/peer.zig', ROOT / 'congestion/records.py', ROOT / 'pacing/peer.zig',
        ROOT / 'pacing/policy.py', ROOT / 'benchmark.py', ROOT / 'scaling/resources.py',
        ROOT / 'production/run.py', ROOT / 'production/oob/run.py', ROOT / 'production/reference/main.go',
        REPO / 'build/kcp.zig',
    ]
    runner_commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=REPO, text=True).strip()
    runtime_sources = native_manifest['runtime_sources'] if native_manifest else {
        str(p.relative_to(REPO)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted((REPO / 'src/kcp').rglob('*.zig'))}
    result = {
        'schema': 1,
        'source_commit': native_manifest['source_commit'] if native_manifest else runner_commit,
        'runner_source_commit': runner_commit,
        'native_build': native_manifest,
        'reference_build': manifest,
        'binaries': {k: {'path': str(v), 'sha256': hashlib.sha256(v.read_bytes()).hexdigest()} for k, v in binaries.items()},
        'sources': {str(p.relative_to(REPO)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
        'runtime_sources': runtime_sources,
        'zig_version': subprocess.check_output(['zig', 'version'], text=True).strip(),
        'host': platform.platform(), 'cpus': dict(zip(['client', 'server', 'relay'], cpus)),
        'controller_cpu': controller_cpu, 'load_before': os.getloadavg(),
        'requested_pairs': args.pairs, 'requested_conditions': args.conditions,
        'requested_payloads': args.payloads, 'quick': args.quick, 'mtu': 1280,
        'protocols': [{'implementation': implementation, 'protocol': protocol} for implementation, protocol in PROTOCOLS],
        'setup_timed': False, 'termination_timed': False,
        'traffic_scope': 'process lifetime, including distinct handshake and close/barrier overhead',
        'resource_scope': 'executable-verified per-process VmHWM; 0.5ms sampling',
        'security': {'netz': 'PSK/X25519 authenticated handshake, AES-256-GCM and replay/key epochs',
                     'kcp-go': 'static AES-256-GCM PSK, random nonces, FEC OOB framing'},
        'datagram_policy': {
            'native': {'capability': True, 'queue_datagrams': DATAGRAM_QUEUE['datagrams'],
                       'queue_bytes': DATAGRAM_QUEUE['bytes'], 'max_payload_bytes': NATIVE_MAX_PAYLOAD,
                       'wire_overhead_bytes': 33, 'fec_profile': [10, 3], 'congestion': True,
                       'immediate_ack': True},
            'kcp-go': {'requires_fec': True, 'sender_backlog': 2048,
                       'max_payload_bytes': GO_MAX_PAYLOAD, 'wire_overhead_bytes': 40,
                       'fec_profile': [10, 3], 'congestion': True, 'immediate_ack': True},
        },
        'workload': {'mode': 'oob', 'quiet_window_ms': QUIET_WINDOW_MS,
                     'loopback_count': 300, 'impaired_count': 128,
                     'quick_loopback_count': 32, 'quick_impaired_count': 16,
                     'payload_pattern': 'little-endian u64 index in first 8 bytes, byte(j*17+3) tail',
                     'receipt': 'reliable stream magic/count/delivered/duplicates/checksum/bitmap'},
        'trials': [], 'failures': [],
    }
    provenance.snapshot_differences(result['sources'], REPO, args.output / 'source-snapshots', runner_commit)
    saved_environment = {name: os.environ.get(name) for name in ENVIRONMENT}
    for name in ENVIRONMENT:
        os.environ.pop(name, None)
    os.environ['NETZ_KCP_DATAGRAM_CAPABILITY'] = '1'
    os.environ['NETZ_KCP_DATAGRAM_QUEUE'] = str(DATAGRAM_QUEUE['datagrams'])
    os.environ['NETZ_KCP_DATAGRAM_QUEUE_BYTES'] = str(DATAGRAM_QUEUE['bytes'])
    partial = args.output / 'results.partial.json'
    try:
        for condition in args.conditions:
            for payload in args.payloads:
                count = oob_count(condition, args.quick)
                total = count * payload
                for pair in range(1, args.pairs + 1):
                    order = PROTOCOLS if pair % 2 else list(reversed(PROTOCOLS))
                    for implementation, protocol in order:
                        identity = {'condition': condition, 'mode': 'oob', 'payload': payload,
                                    'count': count, 'pair': pair, 'implementation': implementation,
                                    'protocol': protocol}
                        print('RUN ' + json.dumps(identity), flush=True)
                        trial = None
                        try:
                            trial = production.udp.trial(
                                binaries[implementation], args.output, condition, 'oob', payload, total,
                                count, 0, pair, protocol, cpus,
                                resource_collector=lambda processes, executable, deadline: quic_resources.wait_peers(
                                    processes, executable, deadline, production.peer_resources.sample_rss),
                                native_fec_policy=None, require_fec_policy=True)
                            trial.update(identity)
                            trial['oob_count'] = count
                            for role in ('client', 'server'):
                                if 'oob' not in trial['records'][role]:
                                    raise ValueError(f'missing OOB record: {role}')
                            if any(not r['rss_samples'] or not r['process_peak_rss_kib']
                                   for r in trial['resources'].values()):
                                raise ValueError('missing own-process RSS observation')
                            result['trials'].append(trial)
                            client = trial['records']['client']
                            print(f"PASS {implementation} delivered={client['oob']['delivered']}/{count} "
                                  f"elapsed_ms={client['elapsed_ns'] / 1e6:.4f}", flush=True)
                        except (RuntimeError, TimeoutError, ValueError, OSError) as error:
                            result['failures'].append({**identity, 'error': str(error), 'completed_trial': trial})
                            print('FAIL', identity, str(error), flush=True)
                        result['summary'] = summarize(result['trials'])
                        partial.write_text(json.dumps(result, indent=2) + '\n')
    finally:
        for name, value in saved_environment.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
    result.update(load_after=os.getloadavg(), summary=summarize(result['trials']))
    (args.output / 'results.json').write_text(json.dumps(result, indent=2) + '\n')
    partial.unlink(missing_ok=True)
    print('Completed', len(result['trials']), 'OOB bursts;', len(result['failures']), 'failed attempts', flush=True)
    if result['failures']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
