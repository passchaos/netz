#!/usr/bin/env python3
"""Alternating completed-transfer comparison of native UDP and stock kcp-go."""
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

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('kcp_udp_trials', ROOT / 'benchmark.py')
udp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(udp)
resource_spec = importlib.util.spec_from_file_location('kcp_peer_resources',ROOT/'scaling/resources.py')
peer_resources = importlib.util.module_from_spec(resource_spec)
resource_spec.loader.exec_module(peer_resources)
startup_spec = importlib.util.spec_from_file_location('startup_records', ROOT/'congestion/records.py')
startup_records = importlib.util.module_from_spec(startup_spec)
startup_spec.loader.exec_module(startup_records)
pacing_spec = importlib.util.spec_from_file_location('pacing_policy', ROOT/'pacing/policy.py')
pacing_policy = importlib.util.module_from_spec(pacing_spec)
pacing_spec.loader.exec_module(pacing_policy)

def validate_rate(trial, rate, burst):
    expected = None if rate == 0 else {
        'bytes_per_second':rate,'burst_bytes':burst or rate,
        'policy':'before_arq' if trial['implementation']=='netz' else 'after_arq'}
    if trial['write_rate_configs'] != dict.fromkeys(['client','server'],expected):
        raise ValueError('peer write rate configuration differs from requested rate/burst')
    if rate and trial['implementation']=='netz' and trial['mode']=='bulk':
        client = trial['records']['client']
        # Initial credit is the full burst, even if READY already consumed it.
        if client['total_bytes']*1_000_000_000 > (burst or rate)*1_000_000_000 + rate*client['elapsed_ns']:
            raise ValueError('native completed bulk faster than the application token budget permits')

def summarize(records):
    rows = []
    for condition, mode, payload, fec, congestion in sorted({(r['condition'],r['mode'],r['payload'],r['fec'],r['congestion']) for r in records}):
        group = [r for r in records if (r['condition'],r['mode'],r['payload'],r['fec'],r['congestion']) == (condition,mode,payload,fec,congestion)]
        native = {r['pair']:r for r in group if r['implementation']=='netz'}
        reference = {r['pair']:r for r in group if r['implementation']=='kcp-go'}
        pairs = sorted(native.keys() & reference.keys())
        if not pairs:
            continue
        def metric(r):
            return r['throughput_mib_s'] if mode=='bulk' else r['records']['client']['p50_ns']/1e6
        ratios = [metric(native[p])/metric(reference[p]) if mode=='bulk' else metric(reference[p])/metric(native[p]) for p in pairs]
        rng = random.Random(93173)
        boot = sorted(statistics.median(rng.choices(ratios,k=len(ratios))) for _ in range(5000))
        row = {'condition':condition,'mode':mode,'payload':payload,'fec':fec,'congestion':congestion,'pairs':len(pairs),
               'netz_median':statistics.median(metric(native[p]) for p in pairs),
               'kcp_go_median':statistics.median(metric(reference[p]) for p in pairs),
               'paired_speedup':statistics.median(ratios),'wins':sum(r>1 for r in ratios),'bootstrap_median_ci95':[boot[124],boot[4874]]}
        for name, selected in [('netz',native),('kcp_go',reference)]:
            row[name+'_cpu_s'] = statistics.median(sum(v['user_s']+v['system_s'] for v in selected[p]['resources'].values()) for p in pairs)
            row[name+'_rss_kib'] = statistics.median(sum(v['process_peak_rss_kib'] if 'process_peak_rss_kib' in v else v['max_rss_kib'] for v in selected[p]['resources'].values()) for p in pairs)
            row[name+'_wire_bytes_per_application_byte'] = statistics.median(sum(v['sent_bytes'] for v in selected[p]['records'].values())/selected[p]['records']['client']['total_bytes'] for p in pairs)
            if mode=='echo':
                row[name+'_p99_ms'] = statistics.median(selected[p]['records']['client']['p99_ns']/1e6 for p in pairs)
        rows.append(row)
    return rows

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('native',type=Path)
    parser.add_argument('reference',type=Path)
    parser.add_argument('--pairs',type=int,default=8)
    parser.add_argument('--cpus',nargs=3,type=int)
    parser.add_argument('--quick',action='store_true')
    parser.add_argument('--conditions',nargs='+',choices=['loopback','rtt20','rtt20_loss1','rtt20_rate10','rtt20_burst3','rtt20_reorder5'],default=['loopback','rtt20','rtt20_loss1'])
    parser.add_argument('--cases',nargs='+',choices=['echo','bulk'],default=['echo','bulk'])
    parser.add_argument('--fec',nargs='+',choices=['off','on'],default=['off','on'])
    parser.add_argument('--congestion',nargs='+',choices=['off','on'],default=['off','on'])
    parser.add_argument('--output',type=Path,default=Path('zig-out/kcp-production-comparison'))
    parser.add_argument('--bulk-bytes',type=int)
    parser.add_argument('--write-rate',type=int,default=0)
    parser.add_argument('--write-burst',type=int,default=0)
    parser.add_argument('--native-fec-policy',nargs=4,type=int,metavar=('GROUP_MS','RETAINED_MS','MIN_DATA','GAP_MS'))
    parser.add_argument('--native-startup',nargs=2,type=int,metavar=('INITIAL_WINDOW','SLOW_START_THRESHOLD'))
    parser.add_argument('--native-pacing-rate',type=int,help='Enable native pacing; zero derives its wire rate from congestion')
    args = parser.parse_args()
    if not 1<=args.pairs<=64 or (args.bulk_bytes is not None and not 1<=args.bulk_bytes<=1073741824):
        parser.error('invalid pairs or bulk size')
    if not 0<=args.write_rate<=4294967295 or not 0<=args.write_burst<=9223372036854775807 or (args.write_rate==0 and args.write_burst!=0):
        parser.error('invalid rate/burst')
    try: requested_policy=udp.fec_policy.requested(args.native_fec_policy)
    except ValueError as error: parser.error(str(error))
    try: requested_startup = startup_records.requested(args.native_startup)
    except ValueError as error: parser.error(str(error))
    try: pacing_environment = pacing_policy.environment(os.environ, args.native_pacing_rate)
    except ValueError as error: parser.error(str(error))
    for name in pacing_policy.ENVIRONMENT:
        os.environ.pop(name, None)
    for name in pacing_policy.ENVIRONMENT:
        if name in pacing_environment: os.environ[name] = pacing_environment[name]
    for name in startup_records.ENVIRONMENT:
        os.environ.pop(name, None)
    if requested_startup is not None:
        for name, value in zip(startup_records.ENVIRONMENT, args.native_startup):
            os.environ[name] = str(value)
    os.environ['NETZ_KCP_WRITE_RATE']=str(args.write_rate)
    os.environ['NETZ_KCP_WRITE_BURST']=str(args.write_burst)
    allowed_cpus = sorted(os.sched_getaffinity(0))
    cpus = args.cpus or allowed_cpus[-3:]
    if len(set(cpus))!=3 or not set(cpus)<=set(allowed_cpus):
        parser.error('three distinct allowed CPUs required')
    controller_cpu = next((cpu for cpu in allowed_cpus if cpu not in cpus), None)
    if controller_cpu is not None:
        os.sched_setaffinity(0,{controller_cpu})
    if args.output.exists() and any(args.output.iterdir()):
        parser.error('output must be new or empty; preserve earlier evidence')
    args.output.mkdir(parents=True,exist_ok=True)
    binaries = {key:value.resolve() for key,value in [('netz',args.native),('kcp-go',args.reference)]}
    for implementation,binary in binaries.items():
        if not binary.is_file() or not os.access(binary,os.X_OK):
            parser.error(f'{implementation} binary is missing or not executable: {binary}')
    manifest = json.loads(args.reference.with_suffix('.manifest.json').read_text())
    reference_hash = hashlib.sha256(binaries['kcp-go'].read_bytes()).hexdigest()
    if manifest['reference_commit'] != 'f7d332cad5a5abc5ded9bc02f89f81803ffff866' or manifest['binary_sha256'] != reference_hash:
        parser.error('reference manifest does not match pinned binary')
    native_manifest_path = args.native.with_suffix('.manifest.json')
    native_manifest = json.loads(native_manifest_path.read_text()) if native_manifest_path.exists() else None
    if native_manifest and native_manifest['binary_sha256']!=hashlib.sha256(binaries['netz'].read_bytes()).hexdigest():
        parser.error('native source manifest does not match fixed binary')
    sources = [ROOT/'bench_peer.zig',ROOT/'native/peer.zig',ROOT/'native/transport.zig',ROOT/'protection/peer.zig',ROOT/'protection/policy.py',ROOT/'benchmark.py',ROOT/'scaling/resources.py',Path(__file__).resolve(),Path(__file__).resolve().parent/'reference/main.go']
    sources.extend([ROOT/'congestion/peer.zig',ROOT/'congestion/records.py'])
    sources.extend([ROOT/'pacing/peer.zig',ROOT/'pacing/policy.py'])
    runner_commit = subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip()
    result = {'schema':2,'source_commit':native_manifest['source_commit'] if native_manifest else runner_commit,'runner_source_commit':runner_commit,'native_build':native_manifest,
              'native_fec_policy':requested_policy,'reference_fec_policy':{'full_groups_only':True,'skip_parity_gap_ms':500,'retained_group_distance':3,'retention_expiry':'group distance, no elapsed-time age bound'},
              'native_startup':requested_startup,'reference_startup':startup_records.DEFAULT,
              'startup_scope':'explicit native policy; stock Go retains its standard one/two startup',
              'native_pacing_rate':args.native_pacing_rate,
              'pacing_scope':'explicit native reliable/FEC wire pacing; stock Go retains its standard scheduling',
              'binary_sha256':{key:hashlib.sha256(value.read_bytes()).hexdigest() for key,value in binaries.items()},
              'reference_build':manifest,'benchmark_sources':{str(p.relative_to(Path.cwd())):hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
              'runtime_sources':native_manifest['runtime_sources'] if native_manifest else {str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(Path('src/kcp').rglob('*.zig'))},
              'zig_version':subprocess.check_output(['zig','version'],text=True).strip(),
              'host':platform.platform(),'cpus':dict(zip(['client','server','relay'],cpus)), 'controller_cpu':controller_cpu, 'load_before':os.getloadavg(),
              'requested_pairs':args.pairs,'requested_conditions':args.conditions,'requested_cases':args.cases,'requested_fec':args.fec,'requested_congestion':args.congestion,'quick':args.quick,'mtu':1280,'windows_segments':256,'interval_ms':10,'nodelay':1,'fast_resend':2,
              'ack_policy':'immediate in both implementations','encryption':'AES-256-GCM in both; netz ephemeral authenticated keys/replay protection, kcp-go static PSK and random nonces',
              'setup_timed':False,'termination_timed':False,'traffic_scope':'process lifetime, including distinct handshake and close/barrier overhead',
              'cpu_scope':'process lifetime including setup and 500 ms drain; not isolated steady-state CPU',
              'rss_scope':'executable-verified per-process VmHWM',
              'write_rate':{'bytes_per_second':args.write_rate,'burst_bytes':args.write_burst or args.write_rate,'unit':'accepted application bytes','native_policy':'before ARQ enqueue','go_policy':'wait after ARQ enqueue'},
              'batching':'stock kcp-go batching preserved; native bounded Linux UDP batches',
              'fec_profile':[10,3],'crypto_overhead':{'netz':44,'kcp-go':28},'fec_overhead':{'netz':11,'kcp-go':8},
              'ack_fec_scope':{'native':'data and window control; pure ACKs use AEAD without FEC','kcp_go':'all ARQ output including ACKs'},
              'trials':[],'failures':[]}
    def save(final=False):
        result['summary'] = summarize(result['trials'])
        (args.output/('results.json' if final else 'results.partial.json')).write_text(json.dumps(result,indent=2)+'\n')
    save()
    for condition in args.conditions:
        workloads = [('echo',64),('echo',1024),('bulk',32768)] if condition=='loopback' else [('echo',64),('bulk',32768)]
        iterations = (8 if args.quick else 300) if condition=='loopback' else (8 if args.quick else 60)
        warmup = 2 if args.quick else (30 if condition=='loopback' else 5)
        total = args.bulk_bytes or (65536 if args.quick else (4*1048576 if condition=='loopback' else 524288))
        for mode,payload in workloads:
            if mode not in args.cases:
                continue
            for fec_value in args.fec:
                for cc_value in args.congestion:
                    fec,cc = fec_value=='on',cc_value=='on'
                    native_protocol = 'native'+('_fec' if fec else '')+('_cc' if cc else '_immediate')
                    reference_protocol = 'go'+('_fec' if fec else '')+('_cc' if cc else '')
                    for pair in range(1,args.pairs+1):
                        order = [('netz',native_protocol),('kcp-go',reference_protocol)]
                        if pair%2==0:
                            order.reverse()
                        for implementation,protocol in order:
                            identity = {'condition':condition,'mode':mode,'payload':payload,'fec':fec,'congestion':cc,'pair':pair,'implementation':implementation,'protocol':protocol}
                            print('RUN '+json.dumps(identity),flush=True)
                            record = None
                            try:
                                record = udp.trial(binaries[implementation],args.output,condition,mode,payload,total,iterations if mode=='echo' else 1,warmup if mode=='echo' else 0,pair,protocol,cpus,resource_collector=peer_resources.wait_peers,native_fec_policy=requested_policy,require_fec_policy=True)
                                record.update(identity)
                                record['congestion_startup_configs']=startup_records.peer_records(args.output,record,requested_startup)
                                record['pacing_configs']=pacing_policy.peer_records(args.output,record,args.native_pacing_rate)
                                validate_rate(record,args.write_rate,args.write_burst)
                                if any(not resource['process_peak_rss_kib'] or resource['rss_samples']<=0 for resource in record['resources'].values()):
                                    raise ValueError('missing executable-verified peer RSS samples')
                                result['trials'].append(record)
                                metric = record['throughput_mib_s'] if mode=='bulk' else record['records']['client']['p50_ns']/1e6
                                print(f'PASS {implementation} {metric:.4f} '+('MiB/s' if mode=='bulk' else 'ms'),flush=True)
                            except Exception as exc:
                                result['failures'].append({**identity,'error':str(exc),'completed_trial':record})
                                print(f'FAIL {implementation}: {exc}',flush=True)
                            save()
    result['load_after'] = os.getloadavg()
    save(final=True)
    (args.output/'results.partial.json').unlink()
    print(json.dumps(result['summary'],indent=2),flush=True)
    if result['failures']:
        raise SystemExit(1)
if __name__=='__main__':
    main()
