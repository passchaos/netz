"""Run two instrumented, byte-verified shared N256 workloads for diagnosis."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).parent
REPO = next(p for p in ROOT.resolve().parents if (p / "build.zig").exists())
sys.path.insert(0, str(REPO / "tools/interop/kcp/scaling"))
import run as scaling

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--variant", default="mixed-ack-diagnostic")
parser.add_argument("--prefix", default="diagnostic")
args = parser.parse_args()
binary = REPO / ("zig-out/bin/netz-kcp-" + args.variant + "-scaling")
manifest = json.loads(binary.with_suffix(".manifest.json").read_text())
assert hashlib.sha256(binary.read_bytes()).hexdigest() == manifest["binary_sha256"]
allowed = sorted(os.sched_getaffinity(0))
cpus = allowed[-2:]
os.sched_setaffinity(0, {allowed[0]})
os.environ["NETZ_KCP_DATAGRAM_CAPABILITY"] = "0"
result = dict(scope="instrumented diagnosis only; not a throughput qualification", cpus=cpus,
              driver_source=Path(__file__).read_text(), command=sys.argv, binary_manifest=manifest, trials=[])
for payload in [64, 1024]:
    output = ROOT / (args.prefix + "-" + str(payload))
    output.mkdir()
    trial = scaling.trial({"native": binary}, output, "native_shared", 256, 100, payload, True, 1, cpus, 1, None)
    records = {}
    for role in ["server", "client"]:
        logs = list(output.glob("*-" + role + ".log"))
        assert len(logs) == 1
        matches = [json.loads(line)["fec_diagnostic"] for line in logs[0].read_text().splitlines()
                   if line.startswith('{"fec_diagnostic":')]
        assert len(matches) == 1
        records[role] = matches[0]
    trial["fec_diagnostic"] = records
    result["trials"].append(trial)
    (ROOT / (args.prefix + "-results.json")).write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(dict(payload=payload, diagnostics=records)), flush=True)
