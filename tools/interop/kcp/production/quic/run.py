#!/usr/bin/env python3
"""Compare authenticated KCP runtime and encrypted established QUIC sessions."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import subprocess

from stats import summarize
from resources import wait_peers
from provenance import native_build, snapshot_differences

ROOT = Path(__file__).resolve().parents[2]
REPO = ROOT.parents[2]
spec = importlib.util.spec_from_file_location('production_trials', ROOT / 'production/run.py')
production = importlib.util.module_from_spec(spec)
spec.loader.exec_module(production)
PROTOCOLS = ['native_cc', 'native_fec_cc', 'quic']
CONDITIONS = ['loopback', 'rtt20', 'rtt20_loss1', 'rtt20_rate10', 'rtt20_burst3', 'rtt20_reorder5']


def workloads(condition):
    return [('echo', 64), ('echo', 1024), ('bulk', 32768)] if condition == 'loopback' else [('echo', 64), ('bulk', 32768)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('native', type=Path)
    parser.add_argument('quic', type=Path)
    parser.add_argument('--pairs', type=int, default=8)
    parser.add_argument('--conditions', nargs='+', choices=CONDITIONS, default=CONDITIONS)
    parser.add_argument('--cpus', nargs=3, type=int)
    parser.add_argument('--quick', action='store_true')
    parser.add_argument('--native-startup', nargs=2, type=int, metavar=('WINDOW', 'THRESHOLD'))
    parser.add_argument('--native-pacing-rate', type=int, help='Enable native pacing; zero derives rate from congestion')
    parser.add_argument('--output', type=Path, default=Path('zig-out/kcp-runtime-quic'))
    args = parser.parse_args()
    allowed = sorted(os.sched_getaffinity(0))
    cpus = args.cpus or allowed[-3:]
    if not 1 <= args.pairs <= 64 or len(set(cpus)) != 3 or not set(cpus) <= set(allowed):
        parser.error('require 1..64 pairs and three distinct allowed CPUs')
    if len(set(args.conditions)) != len(args.conditions):
        parser.error('duplicate condition')
    if args.native_startup is not None and not (1 <= args.native_startup[0] <= 256 and 2 <= args.native_startup[1] <= 65535):
        parser.error('invalid native congestion startup')
    if args.native_pacing_rate is not None and not 0 <= args.native_pacing_rate <= 18446744073709551615:
        parser.error('invalid native pacing ceiling')
    controller_cpu = next((cpu for cpu in allowed if cpu not in cpus), None)
    if controller_cpu is None:
        parser.error('one additional allowed CPU required for the resource observer')
    os.sched_setaffinity(0, {controller_cpu})
    args.output.mkdir(parents=True, exist_ok=False)
    binaries = {'native': args.native.resolve(), 'quic': args.quic.resolve()}
    paths = set(ROOT.rglob('*.py')) | set(ROOT.rglob('*.zig'))
    paths |= set((REPO / 'src/kcp').rglob('*.zig')) | set((REPO / 'src/quic').rglob('*.zig'))
    paths |= {REPO / 'build.zig', REPO / 'build/kcp.zig', REPO / 'build.zig.zon'}
    result = {
        'schema': 1, 'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=REPO, text=True).strip(),
        'binaries': {k: {'path': str(v), 'sha256': hashlib.sha256(v.read_bytes()).hexdigest()} for k, v in binaries.items()},
        'sources': {str(p.relative_to(REPO)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(paths)},
        'host': platform.platform(), 'cpus': cpus, 'controller_cpu': controller_cpu,
        'pairs': args.pairs, 'conditions': args.conditions,
        'quick': args.quick, 'mtu': 1280, 'protocols': PROTOCOLS,
        'setup_timed': False, 'traffic_scope': 'full session including startup, warmup and native close',
        'resource_scope': 'full process CPU and sampled resident peak, including startup/warmup/termination; 0.5ms sampling',
        'native_security': 'PSK/X25519 authenticated handshake and AES-256-GCM records',
        'quic_security': 'AES-128-GCM and header protection, pre-established directional benchmark keys; TLS excluded',
        'native_policy': '256-segment windows, immediate ACK, 10ms update, nodelay=1, fast_resend=2, congestion enabled; FEC 10+3 default policy',
        'quic_policy': 'one reliable bidirectional STREAM, CUBIC/pacing, 321536-byte windows, GSO/GRO disabled',
        'load_before': os.getloadavg(), 'trials': [], 'failures': [],
        'native_startup': args.native_startup,
        'native_pacing_rate': args.native_pacing_rate,
    }
    result['native_build'] = native_build(binaries['native'])
    # Archive uncommitted driver/worktree inputs; committed sources remain
    # replayable from the recorded revision after the live worktree advances.
    snapshot_differences(result['sources'], REPO, args.output / 'source-snapshots', result['source_commit'])
    # The production adapter verifies these explicit default settings in logs.
    environment = {name: os.environ.get(name) for name in [
        'NETZ_KCP_ECHO_INTERVAL_MS', 'NETZ_KCP_DATAGRAM_CAPABILITY', 'NETZ_KCP_WRITE_RATE',
        'NETZ_KCP_WRITE_BURST', 'NETZ_KCP_FEC_GROUP_AGE_MS', 'NETZ_KCP_FEC_RETAINED_AGE_MS',
        'NETZ_KCP_FEC_MIN_PARITY_DATA', 'NETZ_KCP_FEC_SKIP_GAP_MS',
        'NETZ_KCP_INITIAL_CWND', 'NETZ_KCP_INITIAL_SSTHRESH', 'NETZ_KCP_PACING', 'NETZ_KCP_PACING_RATE']}
    for name in environment:
        os.environ.pop(name, None)
    if args.native_startup is not None:
        os.environ['NETZ_KCP_INITIAL_CWND'], os.environ['NETZ_KCP_INITIAL_SSTHRESH'] = map(str, args.native_startup)
    if args.native_pacing_rate is not None:
        os.environ['NETZ_KCP_PACING'], os.environ['NETZ_KCP_PACING_RATE'] = '1', str(args.native_pacing_rate)
    partial = args.output / 'results.partial.json'
    partial.write_text(json.dumps(result, indent=2) + '\n')
    try:
        for condition in args.conditions:
            for mode, payload in workloads(condition):
                iterations = (8 if args.quick else 300 if condition == 'loopback' else 60) if mode == 'echo' else 1
                warmup = (2 if args.quick else 30 if condition == 'loopback' else 5) if mode == 'echo' else 0
                total = 65536 if args.quick else 4194304 if condition == 'loopback' else 524288
                for pair in range(1, args.pairs + 1):
                    for protocol in PROTOCOLS if pair % 2 else reversed(PROTOCOLS):
                        identity = dict(condition=condition, mode=mode, payload=payload, pair=pair, protocol=protocol)
                        print('RUN ' + json.dumps(identity), flush=True)
                        binary = binaries['quic' if protocol == 'quic' else 'native']
                        trial = None
                        try:
                            trial = production.udp.trial(binary, args.output, condition, mode, payload, total,
                                iterations, warmup, pair, protocol, cpus,
                                resource_collector=lambda processes, executable, deadline: wait_peers(
                                    processes, executable, deadline, production.peer_resources.sample_rss),
                                require_fec_policy=protocol != 'quic')
                            if any(not r['rss_samples'] or not r['process_peak_rss_kib']
                                   for r in trial['resources'].values()):
                                raise ValueError('missing own-process RSS observation')
                            result['trials'].append(trial)
                            print('PASS', protocol, trial['records']['client']['checksum'], flush=True)
                        except (RuntimeError, TimeoutError, ValueError, OSError) as error:
                            result['failures'].append({**identity, 'error': str(error), 'completed_trial': trial})
                            print('FAIL', identity, str(error), flush=True)
                        partial.write_text(json.dumps(result, indent=2) + '\n')
    finally:
        for name, value in environment.items():
            if value is not None:
                os.environ[name] = value
            else:
                os.environ.pop(name, None)
    result.update(load_after=os.getloadavg(), summary=summarize(result['trials']))
    (args.output / 'results.json').write_text(json.dumps(result, indent=2) + '\n')
    partial.unlink()
    print('Completed', len(result['trials']), 'transfers;', len(result['failures']), 'failed attempts', flush=True)
    if result['failures']:
        raise SystemExit(1)


if __name__ == '__main__':
    main()
