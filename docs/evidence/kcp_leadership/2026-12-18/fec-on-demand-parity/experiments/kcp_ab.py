import importlib.util, os, sys, statistics
from pathlib import Path
ROOT=Path('/nav_env/project-z/netz')
spec=importlib.util.spec_from_file_location('prod', ROOT/'tools/interop/kcp/production/run.py')
prod=importlib.util.module_from_spec(spec); spec.loader.exec_module(prod)
udp=prod.udp
os.environ['NETZ_KCP_DATAGRAM_CAPABILITY']='0'; os.environ['NETZ_KCP_ECHO_INTERVAL_MS']='0'
allowed=sorted(os.sched_getaffinity(0)); cpus=allowed[-3:]
base=Path(sys.argv[1]); cand=Path(sys.argv[2]); cond=sys.argv[3]; pairs=int(sys.argv[4])
out=Path('/tmp/kcp_ab'); out.mkdir(exist_ok=True)
rows=[]
for pair in range(1,pairs+1):
    vals={}
    order=[('base',base),('cand',cand)] if pair%2 else [('cand',cand),('base',base)]
    for label,binary in order:
        t=udp.trial(binary,out,cond,'echo',64,3840,60,5,pair,'native_fec_cc',cpus,prod.peer_resources.wait_peers,require_fec_policy=True)
        cl=t['records']['client']; sv=t['records']['server']
        wire=(cl['sent_bytes']+sv['sent_bytes'])/cl['total_bytes']
        vals[label]=(wire,cl['sent_datagrams'],sv['sent_datagrams'],cl['p50_ns']/1e6,cl['p99_ns']/1e6,cl['kcp_retransmits'],sv['kcp_retransmits'])
    rows.append(vals)
    print(f"pair{pair} base wire={vals['base'][0]:.2f} dg={vals['base'][1]}/{vals['base'][2]} p99={vals['base'][4]:.1f} rt={vals['base'][5]}/{vals['base'][6]}  cand wire={vals['cand'][0]:.2f} dg={vals['cand'][1]}/{vals['cand'][2]} p99={vals['cand'][4]:.1f} rt={vals['cand'][5]}/{vals['cand'][6]}")
for label in ('base','cand'):
    ws=[r[label][0] for r in rows]; p99=[r[label][4] for r in rows]; p50=[r[label][3] for r in rows]
    print(label,'wire_med',round(statistics.median(ws),3),'p50_med',round(statistics.median(p50),2),'p99_med',round(statistics.median(p99),2),'p99_mean',round(statistics.mean(p99),2))
ratios=[r['base'][0]/r['cand'][0] for r in rows]
print('paired wire base/cand median',round(statistics.median(ratios),3),'wins',sum(x>1 for x in ratios),'minmax',round(min(ratios),3),round(max(ratios),3))
