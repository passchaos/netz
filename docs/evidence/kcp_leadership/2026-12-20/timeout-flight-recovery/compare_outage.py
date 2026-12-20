"""Run the capped-link bulk pair with a bounded outage of reverse packets."""
import inspect
import textwrap

import compare_bulk
import benchmark

FORWARD_PACKET = 320
DURATION_MS = 120

def add_outage():
    source = textwrap.dedent(inspect.getsource(benchmark.Relay.run))
    pivot = '            self.counts[direction] += 1'
    assert source.count(pivot) == 1
    source = source.replace(pivot, pivot + '''
            if self.bandwidth and direction == 0 and len(data) >= 1000:
                self.outage_forward_count += 1
                if self.outage_forward_count == OUTAGE_FORWARD_PACKET:
                    self.outage_end = time.monotonic() + OUTAGE_DURATION_SECONDS
            if direction == 1 and time.monotonic() < self.outage_end:
                self.outage_dropped += 1
                self.dropped[1] += 1
                continue
''')
    namespace = dict(vars(benchmark), OUTAGE_FORWARD_PACKET=FORWARD_PACKET,
                     OUTAGE_DURATION_SECONDS=DURATION_MS / 1000)
    exec(compile(source, '<reverse-outage relay>', 'exec'), namespace)
    original_relay = benchmark.Relay
    original_trial = compare_bulk.trial
    relays = []

    class OutageRelay(original_relay):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.outage_forward_count = 0
            self.outage_dropped = 0
            self.outage_end = 0.0
            relays.append(self)

        run = namespace['run']

    def outage_trial(*args, **kwargs):
        relays.clear()
        result = original_trial(*args, **kwargs)
        relay, = relays
        if relay.outage_dropped == 0 or result['records']['client']['kcp_retransmits'] == 0:
            raise ValueError('reverse outage did not exercise recovery')
        result['reverse_outage'] = dict(after_large_forward_datagrams=FORWARD_PACKET,
                                        duration_ms=DURATION_MS, dropped_datagrams=relay.outage_dropped)
        return result

    benchmark.Relay = OutageRelay
    compare_bulk.trial = outage_trial

if __name__ == '__main__':
    add_outage()
    compare_bulk.CASES = (('rtt20_rate10', 2097152),)
    raise SystemExit(compare_bulk.main())
