"""Provide the scheduled reverse-release timestamp for the sender traces."""
import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / '2026-12-20/timeout-flight-recovery'))
sys.path.insert(0, str(ROOT / '2026-12-21/ack-clock'))
import compare_hold
import compare_outage
import compare_bulk
import benchmark


def attach(mode):
    if mode == 'hold':
        compare_hold.install_hold()
        receipt_key, release_attribute = 'reverse_hold', 'release'
    else:
        compare_outage.add_outage()
        compare_bulk.CASES = (('rtt20_rate10', 2097152),)
        receipt_key, release_attribute = 'reverse_outage', 'outage_end'
    original = compare_bulk.trial
    created = []

    class Relay(benchmark.Relay):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            created.append(self)

    def trial(*args, **kwargs):
        created.clear()
        result = original(*args, **kwargs)
        relay, = created
        result[receipt_key]['release_monotonic_ns'] = round(getattr(relay, release_attribute) * 1e9)
        return result

    benchmark.Relay = Relay
    compare_bulk.trial = trial


if __name__ == '__main__':
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument('mode', choices=('hold', 'outage'))
    options, rest = parser.parse_known_args()
    sys.argv[1:] = rest
    attach(options.mode)
    raise SystemExit(compare_bulk.main())
