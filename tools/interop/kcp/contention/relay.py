"""A real UDP bottleneck shared by both directions of every routed flow."""
from collections import deque
import os
import select
import socket
import threading
import time


class Relay(threading.Thread):
    def __init__(self, flows, protocols, cpu, bandwidth=1_250_000, delay_ns=10_000_000, limit=81_920):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(('127.0.0.1', 0))
        self.port = self.sock.getsockname()[1]
        self.routes = {}
        for flow, (client, server) in enumerate(flows):
            self.routes[client] = (flow, 0, ('127.0.0.1', server))
            self.routes[server] = (flow, 1, ('127.0.0.1', client))
        self.cpu = cpu
        self.native = [protocol != 'quic' for protocol in protocols]
        self.bandwidth = bandwidth
        self.delay_ns = delay_ns
        self.limit = limit
        self.stop = threading.Event()
        self.events = []
        self.error = None
        self.peak_bytes = 0

    def run(self):
        pending = deque()
        bytes_pending = 0
        available = 0
        origin = time.monotonic_ns()
        try:
            os.sched_setaffinity(0, {self.cpu})
            while not self.stop.is_set():
                now = time.monotonic_ns() - origin
                while pending and pending[0][0] <= now:
                    _, payload, target, event = pending.popleft()
                    self.sock.sendto(payload, target)
                    event[5] = time.monotonic_ns() - origin
                    bytes_pending -= len(payload)
                    now = event[5]
                wait = min(0.01, max(0, pending[0][0] - now) / 1e9) if pending else 0.01
                if not select.select([self.sock], [], [], wait)[0]:
                    continue
                payload, source = self.sock.recvfrom(65535)
                flow, direction, target = self.routes[source[1]]
                arrival = time.monotonic_ns() - origin
                # Only label compact ACKs on a known native flow. A QUIC
                # short header can share the leading byte by chance.
                entries = len(payload) - 35
                ack = (self.native[flow] and 8 <= entries <= 512 and entries % 8 == 0
                       and payload[0] & 0xbf == 0x29)
                event = [flow, direction, len(payload), arrival, None, None, ack]
                self.events.append(event)
                if bytes_pending + len(payload) > self.limit:
                    continue
                service_ns = (len(payload) * 1_000_000_000 + self.bandwidth - 1) // self.bandwidth
                available = max(arrival, available) + service_ns
                event[4] = available
                pending.append((available + self.delay_ns, payload, target, event))
                bytes_pending += len(payload)
                self.peak_bytes = max(self.peak_bytes, bytes_pending)
        except Exception as error:
            self.error = error

    def close(self):
        self.stop.set()
        self.join(2)
        self.sock.close()
        if self.is_alive():
            raise RuntimeError('relay did not stop')
        if self.error is not None:
            raise RuntimeError('relay failed') from self.error
