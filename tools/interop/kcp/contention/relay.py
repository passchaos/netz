"""A real UDP bottleneck for routed flows on shared or independent directions."""
from heapq import heappop, heappush
import os
import select
import socket
import threading
import time

from link import CAPACITY, DELAY_NS, QUEUE_BYTES, Schedule


class Relay(threading.Thread):
    def __init__(self, flows, protocols, cpu, bandwidth=CAPACITY, delay_ns=DELAY_NS, limit=QUEUE_BYTES,
                 step=False, duplex=False):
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
        self.schedule = Schedule(len(flows), step, bandwidth)
        self.duplex = duplex
        self.delay_ns = delay_ns
        self.limit = limit
        self.stop = threading.Event()
        self.events = []
        self.error = None
        self.peak_bytes = 0
        self.origin_ns = 0

    def run(self):
        pending = []
        bytes_pending = 0
        available = [0, 0]
        origin = self.origin_ns = time.monotonic_ns()
        try:
            os.sched_setaffinity(0, {self.cpu})
            while not self.stop.is_set() or pending:
                now = time.monotonic_ns() - origin
                while pending and pending[0][0] <= now:
                    _, _, payload, target, event = heappop(pending)
                    self.sock.sendto(payload, target)
                    event[5] = time.monotonic_ns() - origin
                    bytes_pending -= len(payload)
                    now = event[5]
                wait = min(0.01, max(0, pending[0][0] - now) / 1e9) if pending else 0.01
                if self.stop.is_set():
                    # Finish forwarding packets already admitted before teardown.
                    if pending:
                        time.sleep(wait)
                    continue
                if not select.select([self.sock], [], [], wait)[0] or self.stop.is_set():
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
                self.schedule.observe(flow, direction, len(payload), arrival, max(available))
                if bytes_pending + len(payload) > self.limit:
                    continue
                lane = direction if self.duplex else 0
                finish = self.schedule.finish(max(arrival, available[lane]), len(payload))
                available[lane] = event[4] = finish
                heappush(pending, (finish + self.delay_ns, len(self.events), payload, target, event))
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
