"""Verify live pacing updates and summarize their adjustment by bandwidth phase."""
from bisect import bisect_right
import json
from pathlib import Path
import re
import statistics
import sys


def inspect(directory, fec):
    relay = json.loads((directory / 'relay.json').read_text())
    origin = relay['origin_ns'] // 1_000_000
    modulus = 1 << 32
    lines = [line for line in (directory / '0-client.log').read_text().splitlines() if line.startswith('DELIVERY ')]
    header = re.fullmatch(r'DELIVERY count=(\d+) overflow=0', lines[0])
    assert header and int(header[1]) == len(lines) - 1
    phases = [[] for _ in range(4)]
    for line in lines[1:]:
        time, cwnd, rtt_ns, payload_rate, wire_rate = map(int, line.split()[1:])
        time += round((origin - time) / modulus) * modulus
        relative_ns = time * 1_000_000 - relay['origin_ns']
        index = bisect_right([time for time, _ in relay['steps']], relative_ns)
        effective = (cwnd * 13 + 9) // 10 if fec else cwnd
        model = max(1, effective * 1280 * 1_000_000_000 * 5 // (rtt_ns * 4))
        if payload_rate == 0:
            assert wire_rate == model
        else:
            assert model * 3 // 4 <= wire_rate <= model * 5 // 4
            phases[index].append((payload_rate, wire_rate / model))
    assert any(phases), 'no rate updates used delivery samples'
    return [dict(index=index, updates=len(values), payload_rate_median=statistics.median(v[0] for v in values),
                 wire_ratio_median=statistics.median(v[1] for v in values),
                 below_model=sum(v[1] < 1 for v in values), above_model=sum(v[1] > 1 for v in values))
            for index, values in enumerate(phases) if values]


if __name__ == '__main__':
    where = Path(sys.argv[1])
    print(json.dumps({'plain': inspect(where / '1-plain-paced', False), 'fec': inspect(where / '1-fec-paced', True)}, indent=2))
