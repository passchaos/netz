"""Packet serialization on a fixed or scheduled shared UDP link."""
from bisect import bisect_right

NS_PER_SECOND = 1_000_000_000
CAPACITY = 1_250_000
DELAY_NS = 10_000_000
QUEUE_BYTES = 81_920
LARGE = 1000
# Relative to the last flow's first large forward datagram at ingress.
STEPS = ((400_000_000, 625_000), (900_000_000, 1_875_000), (1_400_000_000, CAPACITY))


class Schedule:
    def __init__(self, flows, step=False, bandwidth=CAPACITY):
        self.bandwidth = bandwidth
        self.first = [None] * flows if step else None
        self.steps = []
        self.points = []

    def observe(self, flow, direction, size, arrival, available):
        if self.first is None or self.first[flow] is not None or direction != 0 or size < LARGE:
            return
        self.first[flow] = arrival
        if None not in self.first:
            self.steps = [(arrival + offset, rate) for offset, rate in STEPS]
            self.points = [at for at, _ in self.steps]
            # All previously admitted packets precede the first change.
            assert available <= self.points[0]

    def finish(self, start, size):
        work = size * NS_PER_SECOND
        if not self.steps:
            return start + (work + self.bandwidth - 1) // self.bandwidth
        index = bisect_right(self.points, start)
        rate = self.steps[index - 1][1] if index else self.bandwidth
        for boundary, following_rate in self.steps[index:]:
            capacity = (boundary - start) * rate
            if work <= capacity:
                break
            work -= capacity
            start, rate = boundary, following_rate
        return start + (work + rate - 1) // rate


def work_ns_bytes(start, end, steps):
    """Integrate capacity over a clipped interval for independent replay."""
    rate = CAPACITY
    work = 0
    for boundary, following_rate in steps:
        if boundary >= end:
            break
        if boundary > start:
            work += (boundary - start) * rate
            start = boundary
        rate = following_rate
    return work + (end - start) * rate
