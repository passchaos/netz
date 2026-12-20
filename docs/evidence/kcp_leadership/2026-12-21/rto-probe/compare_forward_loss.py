"""Measure real data loss during a bounded, one-directional outage."""
import inspect
from pathlib import Path
import sys
import textwrap

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / '2026-12-20/timeout-flight-recovery'))
import compare_bulk
import benchmark

FORWARD_PAYLOAD = 320
DURATION_MS = 100


def attach():
    source = textwrap.dedent(inspect.getsource(benchmark.Relay.run))
    marker = '            self.counts[direction] += 1'
    assert source.count(marker) == 1
    source = source.replace(marker, marker + '''
            if direction == 0 and len(data) >= 1000:
                self.forward_payloads += 1
                now = time.monotonic()
                if self.forward_payloads == FORWARD_PAYLOAD:
                    self.release_at = now + DURATION_MS / 1000
                if now < self.release_at:
                    self.blocked_data += 1
                    self.dropped[0] += 1
                    continue
''')
    symbols = dict(vars(benchmark), FORWARD_PAYLOAD=FORWARD_PAYLOAD, DURATION_MS=DURATION_MS)
    exec(compile(source, '<forward payload outage>', 'exec'), symbols)
    instances = []
    original = compare_bulk.trial

    class Relay(benchmark.Relay):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.forward_payloads = 0
            self.release_at = 0.0
            self.blocked_data = 0
            instances.append(self)

        run = symbols['run']

    def trial(*args, **kwargs):
        instances.clear()
        result = original(*args, **kwargs)
        relay, = instances
        if relay.blocked_data == 0 or result['records']['client']['kcp_retransmits'] == 0:
            raise ValueError('forward loss did not exercise retransmission')
        result['forward_outage'] = dict(at_forward_payload=FORWARD_PAYLOAD, milliseconds=DURATION_MS,
                                        dropped_payloads=relay.blocked_data)
        return result

    benchmark.Relay = Relay
    compare_bulk.trial = trial
    compare_bulk.CASES = (('rtt20_rate10', 2097152),)


if __name__ == '__main__':
    attach()
    raise SystemExit(compare_bulk.main())
