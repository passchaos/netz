"""Observe compact ACK records on the benchmark relay's authenticated UDP wire."""
class ObservedSocket:
    def __init__(self, sock, server_port, counts):
        self.sock = sock
        self.server_port = server_port
        self.counts = counts

    def __getattr__(self, name):
        return getattr(self.sock, name)

    def recvfrom(self, size):
        data, source = self.sock.recvfrom(size)
        overhead = 0
        if len(data) >= 33 and data[0] & 0xbf == 0x29:
            overhead = 33
        elif len(data) >= 44 and data[:4] == b'NK\x01\x09':
            overhead = 44
        if overhead:
            side = 'server' if source[1] == self.server_port else 'client'
            total = self.counts[side]
            total['records'] += 1
            total['bytes'] += len(data)
            entries = len(data) - overhead - 2
            if entries <= 0 or entries % 8 or entries // 8 > 64:
                total['invalid_extent'] += 1
            else:
                total['acks'] += entries // 8
        return data, source


def attach(benchmark):
    """Return a resettable list populated by each new UDP relay."""
    results = []
    original = benchmark.Relay

    class ObservedRelay(original):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            totals = {side: dict(records=0, bytes=0, acks=0, invalid_extent=0) for side in ('client', 'server')}
            self.sock = ObservedSocket(self.sock, self.server_port, totals)
            results.append(totals)

    benchmark.Relay = ObservedRelay
    return results
