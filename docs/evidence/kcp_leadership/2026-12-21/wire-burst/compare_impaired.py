"""Pair narrow bursts on the paced UDP bulk impairment and outage fixtures."""
import argparse
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'rto-probe'))
from compare_forward_loss import attach, compare_bulk
from pacing.policy import ENVIRONMENT, environment


def main():
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument('--forward-outage', action='store_true')
    parser.add_argument('--wire-burst', type=int, required=True, choices=range(1, 11))
    options, remaining = parser.parse_known_args()
    sys.argv[1:] = remaining
    if options.forward_outage:
        attach()
    original = compare_bulk.trial

    def trial(binary, output, *args, **kwargs):
        wire_burst = options.wire_burst if output.name == 'candidate' else 0
        os.environ.update(environment({}, 0, wire_burst=wire_burst))
        try:
            return original(binary, output, *args, **kwargs)
        finally:
            for name in ENVIRONMENT:
                os.environ.pop(name, None)

    compare_bulk.trial = trial
    return compare_bulk.main()


if __name__ == '__main__':
    sys.exit(main())
