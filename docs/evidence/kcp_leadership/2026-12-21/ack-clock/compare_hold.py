"""Compare sender recovery when reverse UDP delivery pauses without packet loss."""
import inspect
from pathlib import Path
import sys
import textwrap

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / '2026-12-20/timeout-flight-recovery'))
import compare_bulk
import benchmark

FORWARD_PACKETS = 320
HOLD_MS = 120


def install_hold():
    source = textwrap.dedent(inspect.getsource(benchmark.Relay.run))
    ingress = '            self.counts[direction] += 1'
    propagation = '            when += self.delay'
    assert source.count(ingress) == source.count(propagation) == 1
    source = source.replace(ingress, ingress + '''
            if direction == 0 and len(data) >= 1000:
                self.forward_payloads += 1
                if self.forward_payloads == FORWARD_PACKETS:
                    self.release = time.monotonic() + HOLD_SECONDS
''')
    source = source.replace(propagation, propagation + '''
            if direction == 1 and when < self.release:
                self.held += 1
                self.longest_hold = max(self.longest_hold, self.release - when)
                when = self.release
''')
    namespace = dict(vars(benchmark), FORWARD_PACKETS=FORWARD_PACKETS, HOLD_SECONDS=HOLD_MS / 1000)
    exec(compile(source, '<reverse delivery hold>', 'exec'), namespace)
    original_trial = compare_bulk.trial
    relays = []

    class HoldRelay(benchmark.Relay):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.forward_payloads = 0
            self.release = 0.0
            self.held = 0
            self.longest_hold = 0.0
            relays.append(self)

        run = namespace['run']

    def trial(*args, **kwargs):
        relays.clear()
        result = original_trial(*args, **kwargs)
        relay, = relays
        if relay.held == 0:
            raise ValueError('the transfer did not exercise the reverse hold')
        result['reverse_hold'] = dict(at_forward_payload=FORWARD_PACKETS, milliseconds=HOLD_MS,
                                      held_datagrams=relay.held, longest_delay_ms=relay.longest_hold * 1000)
        return result

    benchmark.Relay = HoldRelay
    compare_bulk.trial = trial
    compare_bulk.CASES = (('rtt20_rate10', 2097152),)


if __name__ == '__main__':
    install_hold()
    raise SystemExit(compare_bulk.main())
