#!/usr/bin/env python3
"""Validate every scaling record, byte checksum, requested matrix and paired row."""
import argparse
import importlib.util
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).parent))
spec=importlib.util.spec_from_file_location('scaling',Path(__file__).with_name('run.py'))
scaling=importlib.util.module_from_spec(spec);spec.loader.exec_module(scaling)
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('result',type=Path);parser.add_argument('--qualification',action='store_true');args=parser.parse_args()
    r=json.loads(args.result.read_text())
    if r['failures']:raise ValueError(f"{len(r['failures'])} failed attempts")
    if args.qualification and (r['pairs']<8 or r['iterations']<100):raise ValueError('qualification needs eight full rounds')
    if args.qualification and (not {1,8,64,256}<=set(r['counts']) or not {64,1024}<=set(r['payloads']) or not {'off','on'}<=set(r['fec_profiles'])):raise ValueError('qualification needs the complete connection/payload/FEC matrix')
    if r['schema']>=2 and r.get('rss_source')!='proc_status_VmHWM_after_exec':raise ValueError('invalid process RSS provenance')
    expected={(count,payload,fec=='on',pair,version) for count in r['counts'] for payload in r['payloads'] for fec in r['fec_profiles'] for pair in range(1,r['pairs']+1) for version in ['native_shared','native_isolated','go']}
    startup=None
    if 'native_startup' in r:
        if r.get('reference_startup')!=scaling.startup_records.DEFAULT:raise ValueError('stock Go startup policy differs from the reference fixture')
        configured=r['native_startup']
        startup=scaling.startup_records.requested(None if configured is None else [configured['initial_window'],configured['slow_start_threshold']])
    actual=set()
    for trial in r['trials']:
        key=tuple(trial[k] for k in ['count','payload','fec','pair','version'])
        if key in actual:raise ValueError('duplicate scaling transfer')
        actual.add(key);checksum=scaling.checksum(trial['count'],trial['iterations'],trial['payload'])
        if r['schema']>=3:
            name=f"n{trial['count']}-p{trial['payload']}-fec{int(trial['fec'])}-r{trial['pair']}-{trial['version']}"
            if set(trial['records'])!={'client','server'} or set(trial['resources'])!={'client','server'} or set(trial.get('fec_policies',{}))!={'client','server'}:raise ValueError('missing peer or FEC policy record')
            if 'native_startup' in r and set(trial.get('startup_configs',{}))!={'client','server'}:raise ValueError('missing startup policy record')
            for role in ['client','server']:
                path=args.result.parent/f'{name}-{role}.log'
                if 'native_startup' in r:
                    actual_startup=scaling.startup_records.record(path,trial['count'])
                    if actual_startup!=trial['startup_configs'][role]:raise ValueError('raw startup policy mismatch')
                    scaling.startup_records.validate(actual_startup,startup,trial['version']!='go',trial['count'])
                if 'pacing_policies' in trial or r.get('native_pacing_rate') is not None:
                    actual_pacing=scaling.pacing_policy.record(path,r.get('native_pacing_rate') if trial['version']!='go' else None,trial['count'],trial['version']!='go' and r.get('native_pacing_rate') is not None)
                    if actual_pacing!=trial.get('pacing_policies',{}).get(role):raise ValueError('raw pacing policy mismatch')
                actual_policy=scaling.fec_policy.record(path,required=trial['version']!='go')
                if actual_policy!=trial['fec_policies'][role]:raise ValueError('raw FEC policy mismatch')
                scaling.fec_policy.validate(actual_policy,r['native_fec_policy'],trial['fec'],trial['count'],native=trial['version']!='go',required=True)
                if scaling.production.udp.record(path)!=trial['records'][role]:raise ValueError('raw completed transfer mismatch')
        for role,record in trial['records'].items():
            if (record['protocol'],record['role'],record['connections'],record['iterations'],record['payload_bytes'],record['total_bytes'],record['checksum'])!=(trial['version'],role,trial['count'],trial['iterations'],trial['payload'],trial['count']*trial['iterations']*trial['payload'],checksum):raise ValueError('invalid byte identity')
            if trial['resources'][role]['exit_code']!=0 or min(record['sent_bytes'],record['received_bytes'])<=0:raise ValueError('failed peer or missing traffic')
            if r['schema']>=2 and ((trial['resources'][role].get('process_peak_rss_kib') or 0)<=0 or trial['resources'][role].get('rss_samples',0)<=0):raise ValueError('missing after-exec peer RSS')
        client=trial['records']['client']
        if not 0<client['p50_ns']<=client['p99_ns'] or client['elapsed_ns']<=0:raise ValueError('invalid timing')
        throughput=client['total_bytes']*1e9/client['elapsed_ns']/1048576
        if abs(throughput-trial['aggregate_mib_s'])>1e-9:raise ValueError('invalid completion rate')
    if actual!=expected or r['summary']!=scaling.summary(r['trials']):raise ValueError('coverage or summary mismatch')
    print(f"PASS {len(actual)} completed scaling trials, {len(r['summary'])} paired rows")
if __name__=='__main__':main()
