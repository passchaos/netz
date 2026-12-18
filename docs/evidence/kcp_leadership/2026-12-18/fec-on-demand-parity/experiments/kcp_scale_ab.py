#!/usr/bin/env python3
import importlib.util, os, sys, statistics, json
from pathlib import Path
ROOT=Path('/nav_env/project-z/netz')
sys.path.insert(0, str(ROOT/'tools/interop/kcp/scaling'))
sys.path.insert(0, str(ROOT/'tools/interop/kcp/production'))
spec=importlib.util.spec_from_file_location('scaling', ROOT/'tools/interop/kcp/scaling/run.py')
scaling=importlib.util.module_from_spec(spec); spec.loader.exec_module(scaling)
base=Path(sys.argv[1]); cand=Path(sys.argv[2]); count=int(sys.argv[3]); payload=int(sys.argv[4]); fec=sys.argv[5]=='on'; mode=sys.argv[6]; pairs=int(sys.argv[7])
iterations=int(sys.argv[8]) if len(sys.argv)>8 else 500
out=Path('/tmp/kcp_scale_ab'); out.mkdir(exist_ok=True)
allowed=sorted(os.sched_getaffinity(0)); cpus=allowed[-2:]
# pin controller away from benchmark cpus
controller=next((c for c in allowed if c not in cpus),None)
if controller is not None: os.sched_setaffinity(0,{controller})
version='native_shared' if mode=='shared' else 'native_isolated'
rows=[]
for pair in range(1,pairs+1):
    vals={}
    order=[('base',base),('cand',cand)] if pair%2 else [('cand',cand),('base',base)]
    for label,binary in order:
        t=scaling.trial({'native':binary}, out, version, count, iterations, payload, fec, pair, cpus, 1)
        cl=t['records']['client']; sv=t['records']['server']
        cpu=sum(v['user_s']+v['system_s'] for v in t['resources'].values())
        rss=sum(v.get('process_peak_rss_kib') or v.get('max_rss_kib') or 0 for v in t['resources'].values())
        wire=(cl['sent_bytes']+sv['sent_bytes'])/cl['total_bytes']
        vals[label]=(t['aggregate_mib_s'],cpu,cl['p50_ns']/1e6,cl['p99_ns']/1e6,wire,rss,0)
    rows.append(vals)
    b=vals['base']; c=vals['cand']
    print(f"pair{pair} base thr={b[0]:.2f} cpu={b[1]:.2f} p99={b[3]:.2f} wire={b[4]:.2f} rss={b[5]} | cand thr={c[0]:.2f} cpu={c[1]:.2f} p99={c[3]:.2f} wire={c[4]:.2f} rss={c[5]}", flush=True)
for label in ('base','cand'):
    thr=[r[label][0] for r in rows]; cpu=[r[label][1] for r in rows]; p99=[r[label][3] for r in rows]; p50=[r[label][2] for r in rows]
    print(label, 'thr_med', round(statistics.median(thr),2), 'cpu_med', round(statistics.median(cpu),2), 'p50', round(statistics.median(p50),2), 'p99_med', round(statistics.median(p99),2), 'p99_mean', round(statistics.mean(p99),2))
ratios=[r['cand'][0]/r['base'][0] for r in rows]
print('paired thr cand/base median', round(statistics.median(ratios),3), 'wins', sum(x>1 for x in ratios), 'minmax', round(min(ratios),3), round(max(ratios),3))
