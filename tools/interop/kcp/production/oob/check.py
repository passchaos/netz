#!/usr/bin/env python3
"""Audit OOB comparative bursts, raw receipts, bitmaps, resources and pairing."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REPO = ROOT.parents[2]
_spec = importlib.util.spec_from_file_location('oob_run', Path(__file__).with_name('run.py'))
run = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(run)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def payload_block(payload):
    return bytes((i * 17 + 3) & 255 for i in range(payload))


def expected_payload_checksum(index, payload):
    block = payload_block(payload)
    current = index.to_bytes(8, 'little') + block[8:] if payload >= 8 else block
    return sum(current)


def expected_sent_checksum(count, payload):
    return sum(expected_payload_checksum(index, payload) for index in range(count))


def raw_record(path):
    lines = path.read_text().splitlines()
    records = [json.loads(line) for line in lines if line.startswith('{"protocol":')]
    require(len(records) == 1, f'missing or duplicate result in {path}')
    return records[0]


def check(path, min_pairs=8):
    result = json.loads(path.read_text())
    require(result['schema'] == 1 and result['mtu'] == 1280 and not result['setup_timed']
            and not result['termination_timed'], 'wrong fixture')
    require(result['requested_pairs'] >= min_pairs and not result['failures'],
            'incomplete or failed qualification')
    require(not result['quick'] or min_pairs < 8, 'smoke does not establish performance')
    require(result['protocols'] == [{'implementation': 'netz', 'protocol': 'native_fec_cc'},
                                    {'implementation': 'kcp-go', 'protocol': 'go_fec_cc'}],
            'wrong protocols')
    cpus = result['cpus']
    require(len(set(cpus.values())) == 3 and result['controller_cpu'] not in cpus.values(),
            'wrong CPU separation')
    policy = result['datagram_policy']
    require(policy['native'] == {
        'capability': True, 'queue_datagrams': 2048, 'queue_bytes': 4194304,
        'max_payload_bytes': 1247, 'wire_overhead_bytes': 33, 'fec_profile': [10, 3],
        'congestion': True, 'immediate_ack': True}, 'wrong native datagram policy')
    require(policy['kcp-go'] == {
        'requires_fec': True, 'sender_backlog': 2048, 'max_payload_bytes': 1240,
        'wire_overhead_bytes': 40, 'fec_profile': [10, 3], 'congestion': True,
        'immediate_ack': True}, 'wrong Go datagram policy')
    require(result['workload']['quiet_window_ms'] == 20 and result['workload']['mode'] == 'oob',
            'wrong workload')
    for binary in result['binaries'].values():
        require(hashlib.sha256(Path(binary['path']).read_bytes()).hexdigest() == binary['sha256'],
                'binary changed')
    reference_manifest = result.get('reference_build')
    require(reference_manifest['reference_commit'] == 'f7d332cad5a5abc5ded9bc02f89f81803ffff866'
            and reference_manifest['binary_sha256'] == result['binaries']['kcp-go']['sha256'],
            'reference build differs')
    native_manifest = result.get('native_build')
    sidecar = path.parent / 'native-build.json'
    if native_manifest is None and sidecar.exists():
        native_manifest = json.loads(sidecar.read_text())
    revisions = [result['source_commit'], result['runner_source_commit']]
    revision_file = path.parent / 'source-revisions.json'
    if revision_file.exists():
        revisions += json.loads(revision_file.read_text())
    changed_test_sources = []
    for source, digest in result['sources'].items():
        if source in {'tools/interop/kcp/production/oob/check.py',
                      'tools/interop/kcp/production/oob/check_test.py'}:
            continue
        if source.startswith('src/') and Path(source).stem.endswith('_test'):
            if hashlib.sha256((REPO / source).read_bytes()).hexdigest() != digest:
                changed_test_sources.append(source)
            continue
        run.provenance.source_bytes(source, digest, REPO, path.parent / 'source-snapshots', revisions)
    if native_manifest is not None:
        require(native_manifest['binary_sha256'] == result['binaries']['netz']['sha256'],
                'native build differs')
        for name, digest in native_manifest['runtime_sources'].items():
            if Path(name).stem.endswith('_test'):
                continue
            run.provenance.source_bytes(name, digest, REPO, path.parent / 'native-source-snapshots',
                                        [native_manifest['source_commit'], *revisions])
    expected = {(condition, 'oob', payload, pair, implementation, protocol)
                for condition in result['requested_conditions']
                for payload in result['requested_payloads']
                for pair in range(1, result['requested_pairs'] + 1)
                for implementation, protocol in run.PROTOCOLS}
    actual = set()
    losses = 0
    relay_drops = {}
    oob_losses = {}
    loopback_bursts = 0
    native_max = go_max = None
    for trial in result['trials']:
        condition, mode, payload, pair = (trial[k] for k in ['condition', 'mode', 'payload', 'pair'])
        implementation, protocol = trial['implementation'], trial['protocol']
        identity = (condition, mode, payload, pair, implementation, protocol)
        require(identity in expected and identity not in actual, 'wrong or duplicate trial')
        actual.add(identity)
        count = run.oob_count(condition, result['quick'])
        require(trial['count'] == count and trial['oob_count'] == count, 'wrong burst count')
        require(trial['throughput_mib_s'] is None, 'unexpected throughput metric')
        total = count * payload
        sent_checksum = expected_sent_checksum(count, payload)
        records = {}
        for role in ('client', 'server'):
            log = path.parent / f'{condition}-oob-{payload}-r{pair}-{protocol}-{role}.log'
            record = raw_record(log)
            require(record == trial['records'][role], 'original peer log differs')
            records[role] = record
            require((record['protocol'], record['role'], record['mode'], record['iterations'],
                     record['warmup'], record['payload_bytes'], record['total_bytes'],
                     record['checksum']) ==
                    (protocol, role, 'oob', count, 0, payload, total, sent_checksum),
                    'identity/checksum differs')
            require(record['elapsed_ns'] > 0 if role == 'client' else record['elapsed_ns'] == 0,
                    'invalid timing scope')
            require(record['p50_ns'] == 0 and record['p99_ns'] == 0, 'invalid latency fields')
            require(min(record['sent_bytes'], record['received_bytes'],
                        record['sent_datagrams'], record['received_datagrams']) > 0,
                    'missing traffic')
            resource = trial['resources'][role]
            require(resource['exit_code'] == 0 and resource['rss_samples'] > 0
                    and resource['process_peak_rss_kib'] > 0, 'missing process resources')
            require(resource['user_s'] >= 0 and resource['system_s'] >= 0, 'invalid process CPU')
            if protocol.startswith('native'):
                objects = [json.loads(line) for line in log.read_text().splitlines()
                           if line.startswith('{')]
                for field, value in [('echo_interval_ms', 0), ('notification_policy', 'broadcast'),
                                     ('datagram_workload', False), ('datagram_capability', True)]:
                    require([o for o in objects if field in o] == [{field: value}],
                            'wrong native configuration')
                require([o for o in objects if 'datagram_queue' in o] ==
                        [{'datagram_queue': {'datagrams': 2048, 'bytes': 4194304}}],
                        'wrong native datagram queue')
                require([o for o in objects if 'congestion_startup' in o] ==
                        [{'congestion_startup': {'initial_window': 1, 'slow_start_threshold': 2,
                                                 'verified_connections': 1}}],
                        'wrong native startup policy')
                require([o for o in objects if 'pacing' in o] ==
                        [{'pacing': {'enabled': False, 'max_bytes_per_second': 0,
                                     'burst_packets': 10, 'queue_packets': 64,
                                     'max_queue_delay_ms': 10, 'verified_connections': 1}}],
                        'wrong native pacing policy')
                fec = run.production.udp.fec_policy.record(log, required=True)
                run.production.udp.fec_policy.validate(fec, None, True, 1, required=True)
                require(fec == trial['fec_policies'][role], 'FEC log differs')
            else:
                require(trial['fec_policies'][role] is None, 'unexpected Go FEC policy')
            require(run.production.udp.write_rate_record(log) is None,
                    'unexpected application write cap')
            oob = record.get('oob')
            require(isinstance(oob, dict), 'missing OOB record')
            require(oob['count'] == count and oob['payload_bytes'] == payload
                    and oob['quiet_window_ms'] == 20, 'wrong OOB identity')
            expected_max = 1247 if protocol.startswith('native') else 1240
            require(oob['max_payload_bytes'] == expected_max, 'wrong OOB max payload')
            if protocol.startswith('native'):
                native_max = oob['max_payload_bytes']
            else:
                go_max = oob['max_payload_bytes']
            delivered, duplicates = oob['delivered'], oob['duplicates']
            require(0 <= delivered <= count and duplicates >= 0, 'invalid OOB counts')
            bitmap_hex = oob['bitmap']
            require(len(bitmap_hex) == 2 * ((count + 7) // 8), 'invalid bitmap length')
            bitmap = bytes.fromhex(bitmap_hex)
            require(sum(byte.bit_count() for byte in bitmap) == delivered, 'bitmap count differs')
            if count % 8:
                used = (1 << (count % 8)) - 1
                require(bitmap[-1] & ~used == 0, 'bitmap tail bits set')
            delivered_checksum = sum(expected_payload_checksum(index, payload)
                                     for index in range(count)
                                     if bitmap[index // 8] & (1 << (index % 8)))
            require(oob['delivered_checksum'] == delivered_checksum, 'delivered checksum differs')
            if role == 'client':
                require(oob['send_ns'] > 0, 'missing client send timing')
            else:
                require(oob['send_ns'] == 0, 'unexpected server send timing')
        client_oob, server_oob = records['client']['oob'], records['server']['oob']
        for field in ['count', 'payload_bytes', 'max_payload_bytes', 'delivered', 'duplicates',
                      'bitmap', 'delivered_checksum', 'quiet_window_ms']:
            require(client_oob[field] == server_oob[field], f'OOB role mismatch: {field}')
        require(records['client']['checksum'] == records['server']['checksum'] == sent_checksum,
                'sent checksum differs between roles')
        relay = trial['relay']
        require((relay is None) == (condition == 'loopback'), 'wrong relay condition')
        if relay is not None:
            require(all(0 <= d <= s and s > 0 for s, d in zip(relay['seen'], relay['dropped'])),
                    'invalid loss observation')
            if condition == 'rtt20':
                require(sum(relay['dropped']) == 0, 'unexpected no-loss relay drops')
            if condition == 'rtt20_rate10':
                require(relay['bandwidth_bytes_s'] == 1250000 and relay['queue_limit_bytes'] == 81920
                        and relay['shared_bandwidth'] is True, 'wrong rate10 profile')
            if condition == 'rtt20_burst3':
                require(relay['burst_every'] == 100 and relay['burst_length'] == 3,
                        'wrong burst3 profile')
            if condition == 'rtt20_reorder5':
                require(abs(relay['reorder_ms'] - 5) < 1e-9, 'wrong reorder profile')
            relay_drops[condition] = relay_drops.get(condition, 0) + sum(relay['dropped'])
            if condition == 'rtt20_loss1':
                losses += sum(relay['dropped'])
        else:
            require(client_oob['delivered'] == count and client_oob['duplicates'] == 0
                    and server_oob['duplicates'] == 0, 'loopback OOB loss or duplicates')
            loopback_bursts += 1
        if client_oob['delivered'] < count:
            oob_losses[condition] = oob_losses.get(condition, 0) + 1
    require(actual == expected, 'missing requested condition/workload/payload/round/protocol')
    require(native_max == 1247 and go_max == 1240, 'missing observed OOB capacity')
    require(result['summary'] == run.summarize(result['trials']), 'paired statistics differ')
    if min_pairs >= 8 and not result['quick']:
        for condition in ['rtt20_loss1', 'rtt20_burst3']:
            if condition in result['requested_conditions']:
                require(relay_drops.get(condition, 0) > 0, f'no relay loss observed: {condition}')
                require(oob_losses.get(condition, 0) > 0, f'no OOB loss observed: {condition}')
    return dict(
        verified_bursts=len(actual), paired_rows=len(result['summary']),
        pairs=result['requested_pairs'], conditions=result['requested_conditions'],
        payloads=result['requested_payloads'], observed_loss_datagrams=losses,
        loopback_bursts=loopback_bursts, observed_oob_loss_bursts=oob_losses,
        native_max_payload=native_max, go_max_payload=go_max,
        checker_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        changed_test_only_sources=changed_test_sources,
        native_build_source_commit=None if native_manifest is None else native_manifest['source_commit'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('results', type=Path)
    parser.add_argument('--min-pairs', type=int, default=8)
    args = parser.parse_args()
    print(json.dumps(check(args.results, args.min_pairs), indent=2))
