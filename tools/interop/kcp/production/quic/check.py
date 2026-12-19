#!/usr/bin/env python3
"""Audit authenticated KCP/QUIC workloads, raw receipts and complete pairing."""
import argparse
import hashlib
import json
from pathlib import Path

from run import PROTOCOLS, production, summarize, workloads
from provenance import source_bytes


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check(path, min_pairs=8):
    result = json.loads(path.read_text())
    require(result['schema'] == 1 and result['mtu'] == 1280 and not result['setup_timed'], 'wrong fixture')
    require(result['pairs'] >= min_pairs and not result['failures'], 'incomplete or failed qualification')
    require(not result['quick'] or min_pairs < 8, 'smoke does not establish performance')
    require(result['protocols'] == PROTOCOLS and len(set(result['cpus'])) == 3, 'wrong protocols/CPUs')
    require(result['controller_cpu'] not in result['cpus'], 'observer shares a peer/relay CPU')
    for binary in result['binaries'].values():
        require(hashlib.sha256(Path(binary['path']).read_bytes()).hexdigest() == binary['sha256'], 'binary changed')
    repo = Path.cwd()
    revisions = [result['source_commit']]
    revision_file = path.parent / 'source-revisions.json'
    if revision_file.exists():
        revisions += json.loads(revision_file.read_text())
    changed_test_sources = []
    for source, digest in result['sources'].items():
        # These modules are independent auditors, not inputs executed by the
        # benchmark. Their original hashes remain in the result; the receipt
        # also identifies the current auditor that verifies those observations.
        if source in {'tools/interop/kcp/production/quic/check.py',
                      'tools/interop/kcp/production/quic/check_test.py'}:
            continue
        # Zig test-only files do not enter the peer executables. Preserve their
        # experiment-time hashes, and identify later test additions separately.
        # Production code, workload, driver, resource and statistics hashes
        # remain strict; rebuilt peer identity is verified with the build gate.
        if source.startswith('src/') and Path(source).stem.endswith('_test'):
            if hashlib.sha256(Path(source).read_bytes()).hexdigest() != digest:
                changed_test_sources.append(source)
            continue
        source_bytes(source, digest, repo, path.parent / 'source-snapshots', revisions)
    manifest = result.get('native_build')
    sidecar = path.parent / 'native-build.json'
    if manifest is None and sidecar.exists():
        manifest = json.loads(sidecar.read_text())
    if manifest is not None:
        require(manifest['binary_sha256'] == result['binaries']['native']['sha256'], 'native build differs')
        for name, digest in manifest['runtime_sources'].items():
            if Path(name).stem.endswith('_test'):
                continue
            source_bytes(name, digest, repo, path.parent / 'native-source-snapshots',
                         [manifest['source_commit'], *revisions])
    expected = {(c, m, s, p, protocol) for c in result['conditions'] for m, s in workloads(c)
                for p in range(1, result['pairs'] + 1) for protocol in PROTOCOLS}
    actual = set()
    losses = 0
    for trial in result['trials']:
        condition, mode, payload, pair, protocol = (trial[k] for k in ['condition', 'mode', 'payload', 'pair', 'protocol'])
        identity = (condition, mode, payload, pair, protocol)
        require(identity in expected and identity not in actual, 'wrong or duplicate trial')
        actual.add(identity)
        iterations = (8 if result['quick'] else 300 if condition == 'loopback' else 60) if mode == 'echo' else 1
        warmup = (2 if result['quick'] else 30 if condition == 'loopback' else 5) if mode == 'echo' else 0
        total = iterations * payload if mode == 'echo' else (
            65536 if result['quick'] else 4194304 if condition == 'loopback' else 524288)
        # Reconstruct every numbered payload without the runner's checksum helper.
        checksum = 0
        for index in range(iterations if mode == 'echo' else (total + payload - 1) // payload):
            position = index + warmup if mode == 'echo' else index * payload
            length = payload if mode == 'echo' else min(payload, total - position)
            header = position.to_bytes(8, 'little')
            checksum += sum(header[i] if i < 8 else (i * 17 + 3) % 256 for i in range(length))
        for role in ['client', 'server']:
            log = path.parent / f'{condition}-{mode}-{payload}-r{pair}-{protocol}-{role}.log'
            record = production.udp.record(log)
            require(record == trial['records'][role], 'original peer log differs')
            require((record['protocol'], record['role'], record['mode'], record['iterations'],
                     record['warmup'], record['payload_bytes'], record['total_bytes'], record['checksum']) ==
                    (protocol, role, mode, iterations, warmup, payload, total, checksum), 'identity/bytes differ')
            require(min(record['sent_bytes'], record['received_bytes']) > 0, 'missing traffic')
            require(record['elapsed_ns'] > 0 if role == 'client' or mode == 'echo'
                    else record['elapsed_ns'] == 0, 'invalid timing scope')
            resource = trial['resources'][role]
            require(resource['exit_code'] == 0 and resource['rss_samples'] > 0 and
                    resource['process_peak_rss_kib'] > 0, 'missing process resources')
            require(resource['user_s'] >= 0 and resource['system_s'] >= 0, 'invalid process CPU')
            if protocol != 'quic':
                objects = [json.loads(line) for line in log.read_text().splitlines() if line.startswith('{')]
                if result.get('native_pacing_rate') is not None:
                    require([o for o in objects if 'pacing' in o] == [{'pacing': {
                        'enabled': True, 'max_bytes_per_second': result['native_pacing_rate'],
                        'burst_packets': 10, 'queue_packets': 64, 'max_queue_delay_ms': 10, 'verified_connections': 1}}],
                        'wrong native pacing policy')
                if result.get('native_startup') is not None:
                    window, threshold = result['native_startup']
                    require([o for o in objects if 'congestion_startup' in o] == [{'congestion_startup': {
                        'initial_window': window, 'slow_start_threshold': threshold, 'verified_connections': 1}}],
                        'wrong native startup policy')
                for field, value in [('echo_interval_ms', 0), ('notification_policy', 'broadcast'),
                                     ('datagram_workload', False), ('datagram_capability', False)]:
                    require([o for o in objects if field in o] == [{field: value}], 'wrong native configuration')
                policy = production.udp.fec_policy.record(log, required=True)
                production.udp.fec_policy.validate(policy, None, protocol == 'native_fec_cc', 1, required=True)
                require(policy == trial['fec_policies'][role], 'FEC log differs')
            require(production.udp.write_rate_record(log) is None, 'unexpected application write cap')
        client = trial['records']['client']
        if mode == 'bulk':
            throughput = total * 1e9 / client['elapsed_ns'] / 1048576
            require(abs(throughput - trial['throughput_mib_s']) < 1e-9, 'receiver completion rate differs')
        else:
            require(0 < client['p50_ns'] <= client['p99_ns'], 'invalid latency')
        relay = trial['relay']
        require((relay is None) == (condition == 'loopback'), 'wrong relay condition')
        if relay is not None:
            require(all(0 <= d <= s and s > 0 for s, d in zip(relay['seen'], relay['dropped'])), 'invalid loss observation')
            if condition == 'rtt20':
                require(sum(relay['dropped']) == 0, 'unexpected no-loss relay drops')
            if condition == 'rtt20_loss1':
                losses += sum(relay['dropped'])
    require(actual == expected, 'missing requested condition/workload/round/protocol')
    require(result['summary'] == summarize(result['trials']), 'paired statistics differ')
    require(min_pairs < 8 or 'rtt20_loss1' not in result['conditions'] or losses > 0, 'missing actual loss')
    return dict(verified_transfers=len(actual), paired_rows=len(result['summary']),
                pairs=result['pairs'], conditions=result['conditions'], observed_loss_datagrams=losses,
                checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                changed_test_only_sources=changed_test_sources,
                native_build_source_commit=None if manifest is None else manifest['source_commit'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('results', type=Path)
    parser.add_argument('--min-pairs', type=int, default=8)
    args = parser.parse_args()
    print(json.dumps(check(args.results, args.min_pairs), indent=2))
