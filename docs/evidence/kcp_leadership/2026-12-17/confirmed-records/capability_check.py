"""Check actual authenticated datagram capability in every fixed-peer raw log."""
import argparse
import json
from pathlib import Path


def check(path, enabled):
    result = json.loads(path.read_text())
    if result["failures"]:
        raise ValueError("failed primary transfers retained")
    checked = 0
    for trial in result["trials"]:
        scaling = "build" in trial
        build = trial["build"] if scaling else trial["version"]
        if scaling:
            name = f'n{trial["count"]}-p{trial["payload"]}-fec{int(trial["fec"])}-r{trial["pair"]}-{trial["version"]}'
        else:
            name = f'loopback-bulk-32768-r{trial["pair"]}-{trial["protocol"]}'
        for role in ["client", "server"]:
            raw = path.parent / build / f"{name}-{role}.log"
            objects = [json.loads(line) for line in raw.read_text().splitlines() if line.startswith("{")]
            flags = [o for o in objects if "datagram_capability" in o]
            if flags != [{"datagram_capability": enabled}]:
                raise ValueError("missing repeated or wrong authenticated capability")
            if not scaling and [o for o in objects if "datagram_workload" in o] != [{"datagram_workload": False}]:
                raise ValueError("bulk must use the reliable stream API")
            checked += 1
    print(f"PASS {checked} actual capability records; datagrams={enabled}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("result", type=Path)
    parser.add_argument("--enabled", action="store_true")
    args = parser.parse_args()
    check(args.result, args.enabled)
