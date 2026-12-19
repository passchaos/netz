"""Re-read every completed receipt from the retained peer logs."""
import argparse
import hashlib
import json
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("result", type=Path)
args = parser.parse_args()
r = json.loads(args.result.read_text())
if r["failures"]:
    raise ValueError("failed attempts retained")
for t in r["trials"]:
    base = args.result.parent
    label = t.get("build") or t.get("version")
    if label in ("baseline", "candidate"):
        base /= label
    if "count" in t:
        name = f'n{t["count"]}-p{t["payload"]}-fec{int(t["fec"])}-r{t["pair"]}-{t["version"]}'
    else:
        name = f'{t["condition"]}-{t["mode"]}-{t["payload"]}-r{t["pair"]}-{t["protocol"]}'
    for role, expected in t["records"].items():
        path = base / f"{name}-{role}.log"
        records = [json.loads(line) for line in path.read_text().splitlines() if line.startswith('{"protocol":')]
        if records != [expected]:
            raise ValueError("raw receipt differs from saved trial: " + str(path))
print(f'PASS {len(r["trials"])} transfers and {2 * len(r["trials"])} raw peer receipts')
