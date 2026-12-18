import socket, threading, sys, time, os, subprocess, heapq, random
bin_path=sys.argv[1]; proto=sys.argv[2]; out_path=sys.argv[3]
client_cpu,server_cpu,relay_cpu=sys.argv[4:7]
total=int(sys.argv[7]) if len(sys.argv)>7 else 524288
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('127.0.0.1',0)); relay_port=s.getsockname()[1]
def reserve():
    x=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); x.bind(('127.0.0.1',0)); p=x.getsockname()[1]; x.close(); return p
client_port=reserve(); server_port=reserve()
counts=[0,0]; phase=1; t0=None; log=open(out_path,'w')
stop=False
def run():
    os.sched_setaffinity(0,{int(relay_cpu)})
    global t0
    pending=[]; serial=0; departures=[0.0,0.0]
    while not stop:
        now=time.monotonic()
        while pending and pending[0][0]<=now:
            _,_,data,port,direction=heapq.heappop(pending); s.sendto(data,('127.0.0.1',port))
        wait=min(0.01,max(0,pending[0][0]-now)) if pending else 0.01
        import select
        if not select.select([s],[],[],wait)[0]: continue
        data,src=s.recvfrom(65535)
        if t0 is None: t0=time.monotonic()
        direction=int(src[1]==server_port); counts[direction]+=1
        burst=(counts[direction]+phase)%100<3
        if burst: continue
        port=client_port if direction else server_port
        when=time.monotonic()+0.010
        serial+=1; heapq.heappush(pending,(when,serial,data,port,direction))
        log.write(f"{time.monotonic()-t0:.6f} {'C>S' if direction==0 else 'S>C'} {len(data)}\n")
thread=threading.Thread(target=run,daemon=True); thread.start()
env=os.environ.copy()
for k in list(env):
    if k.startswith('NETZ_KCP_FEC_'): del env[k]
srv=subprocess.Popen(['taskset','-c',server_cpu,bin_path,'server',proto,str(server_port),str(relay_port),'bulk','1','0','32768',str(total)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,env=env)
time.sleep(0.2)
cli=subprocess.run(['taskset','-c',client_cpu,bin_path,'client',proto,str(client_port),str(relay_port),'bulk','1','0','32768',str(total)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,env=env,timeout=30)
time.sleep(1.0); srv.kill(); sout=srv.communicate()[0]
stop=True; log.close(); s.close()
print('CLIENT',cli.stdout.strip().splitlines()[-1])
print('SERVER',sout.strip().splitlines()[-1])
