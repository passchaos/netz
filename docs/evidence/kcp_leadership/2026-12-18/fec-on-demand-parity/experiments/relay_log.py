import socket, threading, sys, time
listen_port=int(sys.argv[1]); server_port=int(sys.argv[2]); log_path=sys.argv[3]
s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1', listen_port))
up=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
client=None; t0=time.monotonic(); f=open(log_path,'w')
def log(direction, data):
    f.write(f"{time.monotonic()-t0:.6f} {direction} {len(data)} {data[:8].hex()}\n"); f.flush()
stop=False
def from_client():
    global client
    while not stop:
        try: data, addr = s.recvfrom(65535)
        except OSError: break
        if client is None: client=addr
        log('C>S', data); up.sendto(data, ('127.0.0.1', server_port))
def from_server():
    while not stop:
        try: data, addr = up.recvfrom(65535)
        except OSError: break
        log('S>C', data)
        if client: s.sendto(data, client)
threading.Thread(target=from_client, daemon=True).start()
threading.Thread(target=from_server, daemon=True).start()
time.sleep(float(sys.argv[4]))
stop=True; f.close()
