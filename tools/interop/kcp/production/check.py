#!/usr/bin/env python3
"""Check complete paired coverage, independently recompute checksums and summary."""
import argparse
import importlib.util
import json
from pathlib import Path

spec = importlib.util.spec_from_file_location('production_run',Path(__file__).with_name('run.py'))
run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run)

def check(path, qualification):
    result = json.loads(path.read_text())
    if result['failures']:
        raise ValueError(f"{len(result['failures'])} failed attempts remain")
    if qualification and (result['quick'] or result['requested_pairs']<8):
        raise ValueError('qualification requires full workloads and at least eight pairs')
    expected = set()
    for condition in result['requested_conditions']:
        workloads = [('echo',64),('echo',1024),('bulk',32768)] if condition=='loopback' else [('echo',64),('bulk',32768)]
        for mode,payload in workloads:
            if mode not in result['requested_cases']:
                continue
            for fec in result['requested_fec']:
                for congestion in result['requested_congestion']:
                    for pair in range(1,result['requested_pairs']+1):
                        for implementation in ['netz','kcp-go']:
                            expected.add((condition,mode,payload,fec=='on',congestion=='on',pair,implementation))
    startup = None
    if 'native_startup' in result:
        if result.get('reference_startup') != run.startup_records.DEFAULT:
            raise ValueError('stock Go startup policy differs from the reference fixture')
        configured = result['native_startup']
        startup = run.startup_records.requested(None if configured is None else [
            configured['initial_window'], configured['slow_start_threshold']])
    actual = set()
    for trial in result['trials']:
        identity = tuple(trial[key] for key in ['condition','mode','payload','fec','congestion','pair','implementation'])
        if identity in actual:
            raise ValueError(f'duplicate transfer: {identity}')
        actual.add(identity)
        if 'native_pacing_rate' in result:
            values = run.pacing_policy.peer_records(path.parent, trial, result['native_pacing_rate'])
            if values != trial.get('pacing_configs'):
                raise ValueError(f'raw pacing policy mismatch: {identity}')
        if 'native_startup' in result:
            values = run.startup_records.peer_records(path.parent, trial, startup)
            if values != trial.get('congestion_startup_configs'):
                raise ValueError(f'raw startup policy mismatch: {identity}')
        if 'native_fec_policy' in result:
            name=f"{trial['condition']}-{trial['mode']}-{trial['payload']}-r{trial['pair']}-{trial['protocol']}"
            if set(trial.get('fec_policies',{}))!={'client','server'}:raise ValueError('missing FEC policy records')
            for role in ['client','server']:
                policy=run.udp.fec_policy.record(path.parent/f'{name}-{role}.log',required=trial['implementation']=='netz')
                if policy!=trial['fec_policies'][role]:raise ValueError('raw FEC policy mismatch')
                run.udp.fec_policy.validate(policy,result['native_fec_policy'],trial['fec'],1,native=trial['implementation']=='netz',required=True)
        if 'write_rate' in result:
            rate = result['write_rate']
            run.validate_rate(trial,rate['bytes_per_second'],rate['burst_bytes'])
            name = f"{trial['condition']}-{trial['mode']}-{trial['payload']}-r{trial['pair']}-{trial['protocol']}"
            raw_configs = {role:run.udp.write_rate_record(path.parent/f'{name}-{role}.log') for role in ['client','server']}
            if raw_configs!=trial['write_rate_configs']:
                raise ValueError(f'raw write rate configuration mismatch: {identity}')
            raw_records = {role:run.udp.record(path.parent/f'{name}-{role}.log') for role in ['client','server']}
            if raw_records!=trial['records']:
                raise ValueError(f'raw completed transfer mismatch: {identity}')
        for role,record in trial['records'].items():
            if record['role']!=role or record['mode']!=trial['mode'] or record['protocol']!=trial['protocol'] or record['payload_bytes']!=trial['payload']:
                raise ValueError(f'wrong record identity: {identity}')
            total = record['total_bytes']
            checksum = run.udp.expected_checksum(record['mode'],record['iterations'],record['payload_bytes'],total,record['warmup'])
            if checksum!=record['checksum']:
                raise ValueError(f'checksum mismatch: {identity} {role}')
            if min(record[k] for k in ['sent_bytes','received_bytes','sent_datagrams','received_datagrams'])<=0:
                raise ValueError(f'missing traffic: {identity} {role}')
            if trial['resources'][role]['exit_code']!=0:
                raise ValueError(f'failed peer: {identity} {role}')
            if result.get('rss_scope')=='executable-verified per-process VmHWM':
                resource = trial['resources'][role]
                if resource['rss_samples']<=0 or not resource['process_peak_rss_kib']:
                    raise ValueError(f'missing verified RSS samples: {identity} {role}')
        if trial['records']['client']['checksum']!=trial['records']['server']['checksum']:
            raise ValueError(f'completion checksum mismatch: {identity}')
        client = trial['records']['client']
        if client['elapsed_ns']<=0:
            raise ValueError(f'invalid completion timing: {identity}')
        if trial['mode']=='bulk':
            throughput = client['total_bytes']*1e9/client['elapsed_ns']/1048576
            if abs(throughput-trial['throughput_mib_s'])>1e-9:
                raise ValueError(f'invalid throughput: {identity}')
        elif not 0<client['p50_ns']<=client['p99_ns']:
            raise ValueError(f'invalid latency quantiles: {identity}')
    if actual!=expected:
        raise ValueError(f'incomplete coverage: missing={len(expected-actual)}, unexpected={len(actual-expected)}')
    if result['summary']!=run.summarize(result['trials']):
        raise ValueError('paired summary mismatch')
    if any(row['pairs']!=result['requested_pairs'] for row in result['summary']):
        raise ValueError('incomplete paired row')
    print(f"PASS {len(actual)} completed transfers, {len(result['summary'])} paired rows, no failed attempts")
    if qualification:
        print('This validates the requested matrix only; other acceptance gates remain open.')

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('result',type=Path)
    parser.add_argument('--qualification',action='store_true')
    args = parser.parse_args()
    check(args.result,args.qualification)
if __name__=='__main__':
    main()
