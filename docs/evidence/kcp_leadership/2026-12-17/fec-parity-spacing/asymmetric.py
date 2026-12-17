"""Apply the original seeded burst model to only one UDP direction."""
import argparse
import inspect
import json
from pathlib import Path
import textwrap

import echo

def source():
    original = textwrap.dedent(inspect.getsource(echo.production.udp.Relay.run))
    old = "burst = self.burst_every and "
    if original.count(old) != 1:
        raise ValueError("original relay burst predicate changed")
    return original, original.replace(old, "burst = direction == self.burst_direction and self.burst_every and ")

def check(path):
    echo.check(path)
    r = json.loads(path.read_text())
    original, generated = source()
    if r["original_relay_run"] != original or r["generated_relay_run"] != generated:
        raise ValueError("asymmetric relay differs from the one-predicate modification")
    direction = r["burst_direction"]
    if direction not in [0, 1] or r["conditions"] != ["rtt20_burst3"]:
        raise ValueError("wrong asymmetric workload")
    for trial in r["trials"]:
        relay = trial["relay"]
        if relay["burst_dropped"][direction] <= 0 or relay["burst_dropped"][1 - direction] != 0:
            raise ValueError("missing directed burst or loss in the opposite direction")
    print("PASS original relay timing, seeded bursts and all directed-loss counters")

def run(args):
    original, generated = source()
    namespace = dict(echo.production.udp.__dict__)
    exec(compile(generated, "<original-relay-with-directed-burst>", "exec"), namespace)
    base = echo.production.udp.Relay
    echo.production.udp.Relay = type("DirectedBurstRelay", (base,), dict(run=namespace["run"], burst_direction=args.direction))
    args.conditions = ["rtt20_burst3"]
    args.protocol = "native_fec_cc"
    echo.run(args)
    path = args.output / "results.json"
    r = json.loads(path.read_text())
    r.update(burst_direction=args.direction, original_relay_run=original, generated_relay_run=generated)
    r["driver_sources"][str(Path(__file__))] = Path(__file__).read_text()
    path.write_text(json.dumps(r, indent=2) + "\n")
    # Use the original class to inspect/replay the source in the independent check.
    echo.production.udp.Relay = base
    check(path)

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline", type=Path, nargs="?")
    p.add_argument("candidate", type=Path, nargs="?")
    p.add_argument("--output", type=Path)
    p.add_argument("--direction", type=int, choices=[0, 1], default=0)
    p.add_argument("--pairs", type=int, default=8)
    p.add_argument("--payloads", nargs="+", type=int, choices=[64, 1024], default=[64])
    p.add_argument("--check", type=Path)
    args = p.parse_args()
    if args.check:
        check(args.check)
    elif not args.baseline or not args.candidate or not args.output or not 8 <= args.pairs <= 64:
        p.error("two fixed binaries, empty output and eight or more pairs required")
    else:
        run(args)
