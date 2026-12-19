#!/usr/bin/env python3
"""Byte-verified shared/isolated native and stock kcp-go connection scaling."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import statistics
import subprocess
import time
import resources as peer_resources
spec=importlib.util.spec_from_file_location('production',Path(__file__).resolve().parents[1]/'production/run.py')
production=importlib.util.module_from_spec(spec);spec.loader.exec_module(production)
spec=importlib.util.spec_from_file_location('fec_policy',Path(__file__).resolve().parents[1]/'protection/policy.py')
fec_policy=importlib.util.module_from_spec(spec);spec.loader.exec_module(fec_policy)
spec=importlib.util.spec_from_file_location('pacing_policy',Path(__file__).resolve().parents[1]/'pacing/policy.py')
pacing_policy=importlib.util.module_from_spec(spec);spec.loader.exec_module(pacing_policy)
spec=importlib.util.spec_from_file_location('startup_records',Path(__file__).resolve().parents[1]/'congestion/records.py')
startup_records=importlib.util.module_from_spec(spec);spec.loader.exec_module(startup_records)

def checksum(count,iterations,payload):
    total=0
    for index in range(count):
        template=bytes((i*17+index*13+3)&255 for i in range(payload))
        total+=sum(sum(sequence.to_bytes(8,'little')+template[8:]) for sequence in range(iterations))
    return total

def trial(binaries,out,version,count,iterations,payload,fec,pair,cpus,executors,native_fec_policy=None,require_fec_policy=False,native_pacing_rate=None,require_pacing_policy=False,native_startup=None,require_startup=False):
    port=production.udp.free_ports()[1]
    logs={role:out/f'n{count}-p{payload}-fec{int(fec)}-r{pair}-{version}-{role}.log' for role in ['server','client']}
    processes={};handles={};resources={}
    try:
        for role,cpu in [('server',cpus[1]),('client',cpus[0])]:
            handles[role]=logs[role].open('w')
            command=['taskset','-c',str(cpu),str(binaries['go' if version=='go' else 'native']),role,str(port),str(count),str(iterations),str(payload),str(int(fec)),str(int(version=='native_shared')),str(executors)]
            environment=fec_policy.environment(os.environ,native_fec_policy,version!='go' and fec)
            environment=pacing_policy.environment(environment,native_pacing_rate if version!='go' else None)
            environment={key:value for key,value in environment.items() if key not in startup_records.ENVIRONMENT}
            if version!='go' and native_startup is not None:
                environment.update({name:str(native_startup[key]) for name,key in zip(startup_records.ENVIRONMENT,['initial_window','slow_start_threshold'])})
            processes[role]=subprocess.Popen(command,stdout=handles[role],stderr=subprocess.STDOUT,env=environment)
            if role=='server':time.sleep(0.1)
        deadline=time.monotonic()+180
        resources=peer_resources.wait_peers(processes,binaries['go' if version=='go' else 'native'],deadline)
        for role in ['client','server']:
            if resources[role]['exit_code']!=0:raise RuntimeError(f'{version} {role} failed: {logs[role].read_text()[-3000:]}')
    finally:
        for process in processes.values():
            if process.returncode is None:
                try:os.kill(process.pid,9)
                except ProcessLookupError:pass
                try:_,status,_=os.wait4(process.pid,0);process.returncode=os.waitstatus_to_exitcode(status)
                except ChildProcessError:process.returncode=-9
        for handle in handles.values():handle.close()
    records={role:production.udp.record(path) for role,path in logs.items()}
    policies={role:fec_policy.record(path,required=require_fec_policy and version!='go') for role,path in logs.items()}
    for policy in policies.values():
        fec_policy.validate(policy,native_fec_policy,fec,count,native=version!='go',required=require_fec_policy)
    paced={role:pacing_policy.record(path,native_pacing_rate,count,require_pacing_policy) for role,path in logs.items()} if version!='go' else {}
    startup={role:startup_records.record(path,count) for role,path in logs.items()}
    for value in startup.values():
        startup_records.validate(value,native_startup,version!='go',count)
    expected=checksum(count,iterations,payload)
    for role,record in records.items():
        if (record['protocol'],record['role'],record['connections'],record['iterations'],record['payload_bytes'],record['total_bytes'],record['checksum'])!=(version,role,count,iterations,payload,count*iterations*payload,expected):raise ValueError(f'invalid completed identity: {record}')
        if min(record['sent_bytes'],record['received_bytes'])<=0:raise ValueError('missing transport traffic')
    client=records['client']
    if not 0<client['p50_ns']<=client['p99_ns'] or client['elapsed_ns']<=0:raise ValueError('invalid timing')
    result={'version':version,'count':count,'iterations':iterations,'payload':payload,'fec':fec,'pair':pair,'records':records,'resources':resources,
            'aggregate_mib_s':count*iterations*payload*1e9/client['elapsed_ns']/1048576}
    if require_fec_policy or native_fec_policy is not None or any(p is not None for p in policies.values()): result['fec_policies']=policies
    if paced and (require_pacing_policy or any(p is not None for p in paced.values())): result['pacing_policies']=paced
    if require_startup or native_startup is not None or any(value is not None for value in startup.values()): result['startup_configs']=startup
    return result

def summary(trials):
    rows=[]
    for count,payload,fec in sorted({(r['count'],r['payload'],r['fec']) for r in trials}):
        group=[r for r in trials if (r['count'],r['payload'],r['fec'])==(count,payload,fec)]
        reference={r['pair']:r for r in group if r['version']=='go'}
        for version in ['native_shared','native_isolated']:
            selected={r['pair']:r for r in group if r['version']==version};pairs=sorted(reference.keys() & selected.keys())
            if not pairs:continue
            ratios=[selected[p]['aggregate_mib_s']/reference[p]['aggregate_mib_s'] for p in pairs]
            rng=random.Random(93173);boot=sorted(statistics.median(rng.choices(ratios,k=len(ratios))) for _ in range(5000))
            row={'count':count,'payload':payload,'fec':fec,'version':version,'pairs':len(pairs),'native_mib_s':statistics.median(selected[p]['aggregate_mib_s'] for p in pairs),
                 'go_mib_s':statistics.median(reference[p]['aggregate_mib_s'] for p in pairs),'paired_speedup':statistics.median(ratios),'wins':sum(r>1 for r in ratios),'ci95':[boot[124],boot[4874]]}
            for label,records in [('native',selected),('go',reference)]:
                row[label+'_p50_ms']=statistics.median(records[p]['records']['client']['p50_ns']/1e6 for p in pairs)
                row[label+'_p99_ms']=statistics.median(records[p]['records']['client']['p99_ns']/1e6 for p in pairs)
                row[label+'_cpu_s']=statistics.median(sum(v['user_s']+v['system_s'] for v in records[p]['resources'].values()) for p in pairs)
                key='process_peak_rss_kib' if all(v.get('process_peak_rss_kib') is not None for p in pairs for v in records[p]['resources'].values()) else 'max_rss_kib'
                row[label+'_rss_kib']=statistics.median(sum(v[key] for v in records[p]['resources'].values()) for p in pairs)
                if any('fec_policies' in t for t in group):
                    row[label+'_wire_bytes_per_application_byte']=statistics.median(sum(v['sent_bytes'] for v in records[p]['records'].values())/records[p]['records']['client']['total_bytes'] for p in pairs)
            rows.append(row)
    return rows

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('native',type=Path);parser.add_argument('reference',type=Path)
    parser.add_argument('--output',type=Path,required=True);parser.add_argument('--counts',nargs='+',type=int,default=[1,8,64,256]);parser.add_argument('--payloads',nargs='+',type=int,default=[64,1024])
    parser.add_argument('--fec',nargs='+',choices=['off','on'],default=['off','on']);parser.add_argument('--pairs',type=int,default=8);parser.add_argument('--iterations',type=int,default=100)
    parser.add_argument('--native-fec-policy',nargs=4,type=int,metavar=('GROUP_MS','RETAINED_MS','MIN_DATA','GAP_MS'))
    parser.add_argument('--native-pacing-rate',type=int,help='Enable native pacing; zero derives rate from congestion')
    parser.add_argument('--native-startup',nargs=2,type=int,metavar=('INITIAL_WINDOW','SLOW_START_THRESHOLD'))
    parser.add_argument('--cpus',nargs=2,type=int);parser.add_argument('--executors',type=int,default=1);args=parser.parse_args()
    if not 1<=args.pairs<=64 or not 1<=args.iterations<=10000 or any(not 1<=n<=1024 for n in args.counts) or any(not 8<=p<=32768 for p in args.payloads):parser.error('invalid workload')
    try: requested_policy=fec_policy.requested(args.native_fec_policy)
    except ValueError as error: parser.error(str(error))
    try: pacing_policy.validate_rate(args.native_pacing_rate)
    except ValueError as error: parser.error(str(error))
    try: requested_startup=startup_records.requested(args.native_startup)
    except ValueError as error: parser.error(str(error))
    for name in startup_records.ENVIRONMENT: os.environ.pop(name,None)
    allowed=sorted(os.sched_getaffinity(0));cpus=args.cpus or allowed[-2:]
    if len(set(cpus))!=2 or not set(cpus)<=set(allowed):parser.error('two distinct allowed CPUs required')
    if args.output.exists() and any(args.output.iterdir()):parser.error('new or empty output required')
    args.output.mkdir(parents=True,exist_ok=True);binaries={'native':args.native.resolve(),'go':args.reference.resolve()}
    for binary in binaries.values():
        if not os.access(binary,os.X_OK):parser.error(f'nonexecutable binary {binary}')
    manifest=json.loads(args.reference.with_suffix('.manifest.json').read_text())
    if manifest['reference_commit']!='f7d332cad5a5abc5ded9bc02f89f81803ffff866' or manifest['binary_sha256']!=hashlib.sha256(binaries['go'].read_bytes()).hexdigest():parser.error('pinned reference mismatch')
    controller=next((c for c in allowed if c not in cpus),None)
    if controller is not None:os.sched_setaffinity(0,{controller})
    native_manifest_path=args.native.with_suffix('.manifest.json')
    native_manifest=json.loads(native_manifest_path.read_text()) if native_manifest_path.exists() else None
    if native_manifest and native_manifest['binary_sha256']!=hashlib.sha256(binaries['native'].read_bytes()).hexdigest():parser.error('native manifest mismatch')
    result={'native_build':native_manifest,'schema':3,'rss_source':'proc_status_VmHWM_after_exec','counts':args.counts,'payloads':args.payloads,'fec_profiles':args.fec,'pairs':args.pairs,'iterations':args.iterations,'cpus':cpus,'executors':args.executors,
            'native_fec_policy':requested_policy,'reference_fec_policy':{'data_shards':10,'parity_shards':3,'full_groups_only':True,'skip_parity_gap_ms':500,'retained_group_distance':3,'retention_expiry':'group distance, no elapsed-time age bound'},
            'wire_scope':'sum of both peers sent UDP bytes per client application byte, including setup/drain',
            'ack_fec_scope':{'native':'data and window control; pure ACKs use AEAD without FEC','kcp_go':'all ARQ output including ACKs'},
            'source_commit':subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),'binary_sha256':{k:hashlib.sha256(p.read_bytes()).hexdigest() for k,p in binaries.items()},
            'native_pacing_rate':args.native_pacing_rate,
            'reference_build':manifest,'sources':{str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in [Path(__file__),Path(__file__).with_name('resources.py'),Path(__file__).with_name('native.zig'),Path(__file__).parent/'reference/main.go',Path(fec_policy.__file__),Path(pacing_policy.__file__),Path(__file__).resolve().parents[1]/'congestion/peer.zig',Path(startup_records.__file__)]},
            'load_before':os.getloadavg(),'trials':[],'failures':[]}
    if requested_startup is not None:
        result.update(native_startup=requested_startup,reference_startup=startup_records.DEFAULT,startup_scope='explicit native policy; stock Go retains its standard one/two startup')
    for count in args.counts:
        for payload in args.payloads:
            for fec_value in args.fec:
                for pair in range(1,args.pairs+1):
                    order=['native_shared','native_isolated','go']
                    if pair%2==0:order.reverse()
                    for version in order:
                        print(f'RUN n={count} p={payload} fec={fec_value} r={pair} {version}',flush=True)
                        try:
                            record=trial(binaries,args.output,version,count,args.iterations,payload,fec_value=='on',pair,cpus,args.executors,requested_policy,True,native_pacing_rate=args.native_pacing_rate if version!='go' else None,require_pacing_policy=version!='go' and args.native_pacing_rate is not None,native_startup=requested_startup,require_startup=requested_startup is not None)
                            result['trials'].append(record);print(f"PASS {record['aggregate_mib_s']:.3f} MiB/s",flush=True)
                        except Exception as exc:
                            result['failures'].append({'count':count,'payload':payload,'fec':fec_value,'pair':pair,'version':version,'error':str(exc)});print(f'FAIL {exc}',flush=True)
                        result['summary']=summary(result['trials']);(args.output/'results.partial.json').write_text(json.dumps(result,indent=2)+'\n')
    result['load_after']=os.getloadavg();(args.output/'results.json').write_text(json.dumps(result,indent=2)+'\n');(args.output/'results.partial.json').unlink();print(json.dumps(result['summary'],indent=2),flush=True)
    if result['failures']:raise SystemExit(1)
if __name__=='__main__':main()
