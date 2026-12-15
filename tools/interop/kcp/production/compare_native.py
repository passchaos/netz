#!/usr/bin/env python3
"""Direct alternating comparison of fixed native binaries on identical cases."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import statistics

spec = importlib.util.spec_from_file_location('production_run',Path(__file__).with_name('run.py'))
run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run)

def summary(records):
    rows=[]
    for protocol in sorted({r['protocol'] for r in records}):
        selected={which:{r['pair']:r for r in records if r['version']==which and r['protocol']==protocol} for which in ['baseline','candidate']}
        pairs=sorted(selected['baseline'].keys() & selected['candidate'].keys())
        if not pairs: continue
        ratios=[selected['candidate'][p]['throughput_mib_s']/selected['baseline'][p]['throughput_mib_s'] for p in pairs]
        rng=random.Random(93173)
        bootstrap=sorted(statistics.median(rng.choices(ratios,k=len(ratios))) for _ in range(5000))
        rows.append({'protocol':protocol,'pairs':len(pairs),'baseline_median':statistics.median(selected['baseline'][p]['throughput_mib_s'] for p in pairs),
                     'candidate_median':statistics.median(selected['candidate'][p]['throughput_mib_s'] for p in pairs),
                     'paired_speedup':statistics.median(ratios),'wins':sum(r>1 for r in ratios),'bootstrap_median_ci95':[bootstrap[124],bootstrap[4874]]})
    return rows

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline',type=Path)
    parser.add_argument('candidate',type=Path)
    parser.add_argument('--pairs',type=int,default=8)
    parser.add_argument('--cpus',nargs=3,type=int)
    parser.add_argument('--bytes',type=int,default=4*1048576)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if not 1<=args.pairs<=64 or not 1<=args.bytes<=1073741824: parser.error('invalid pair count or bytes')
    allowed=sorted(os.sched_getaffinity(0));cpus=args.cpus or allowed[-3:]
    if len(set(cpus))!=3 or not set(cpus)<=set(allowed): parser.error('three distinct allowed CPUs required')
    if args.output.exists() and any(args.output.iterdir()): parser.error('output must be new or empty')
    args.output.mkdir(parents=True,exist_ok=True)
    for version in ['baseline','candidate']: (args.output/version).mkdir()
    binaries={version:getattr(args,version).resolve() for version in ['baseline','candidate']}
    for binary in binaries.values():
        if not os.access(binary,os.X_OK): parser.error(f'binary not executable: {binary}')
    controller=next((c for c in allowed if c not in cpus),None)
    if controller is not None: os.sched_setaffinity(0,{controller})
    result={'schema':1,'runner_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'pairs':args.pairs,'bytes':args.bytes,'cpus':cpus,'load_before':os.getloadavg(),
            'binaries':{version:{'sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),'source':json.loads(binary.with_suffix('.manifest.json').read_text())} for version,binary in binaries.items()},
            'trials':[],'failures':[]}
    for protocol in ['native_immediate','native_cc','native_fec_immediate','native_fec_cc']:
        for pair in range(1,args.pairs+1):
            for version in (['baseline','candidate'] if pair%2 else ['candidate','baseline']):
                print(f'RUN {protocol} pair={pair} {version}',flush=True)
                try:
                    record=run.udp.trial(binaries[version],args.output/version,'loopback','bulk',32768,args.bytes,1,0,pair,protocol,cpus)
                    record['version']=version;result['trials'].append(record)
                    print(f"PASS {version} {record['throughput_mib_s']:.3f} MiB/s",flush=True)
                except Exception as exc:
                    result['failures'].append({'protocol':protocol,'pair':pair,'version':version,'error':str(exc)})
                    print(f'FAIL {version}: {exc}',flush=True)
                result['summary']=summary(result['trials'])
                (args.output/'results.partial.json').write_text(json.dumps(result,indent=2)+'\n')
    result['load_after']=os.getloadavg()
    (args.output/'results.json').write_text(json.dumps(result,indent=2)+'\n')
    (args.output/'results.partial.json').unlink()
    print(json.dumps(result['summary'],indent=2),flush=True)
    if result['failures'] or len(result['trials'])!=args.pairs*8: raise SystemExit(1)
if __name__=='__main__':main()
