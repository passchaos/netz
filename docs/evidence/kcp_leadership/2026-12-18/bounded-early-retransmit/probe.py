"""Exploratory alternating fixed-native/Go impaired bulk triples; not full qualification."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import statistics
ROOT = Path(__file__).resolve().parents[5]
spec = importlib.util.spec_from_file_location("production", ROOT / "tools/interop/kcp/production/run.py")
production = importlib.util.module_from_spec(spec); spec.loader.exec_module(production)
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("baseline", type=Path); parser.add_argument("candidate", type=Path)
parser.add_argument("reference", type=Path); parser.add_argument("--pairs", type=int, default=4)
parser.add_argument("--conditions", nargs="+", default=["rtt20", "rtt20_burst3", "rtt20_loss1", "rtt20_reorder5"])
parser.add_argument("--output", type=Path, required=True)
parser.add_argument("--fec", choices=["on", "off"], default="on")
args = parser.parse_args()
if args.output.exists() and any(args.output.iterdir()): raise ValueError("preserve previous probe")
args.output.mkdir(parents=True)
binaries = {label: getattr(args, label).resolve() for label in ["baseline", "candidate", "reference"]}
for label in binaries: (args.output / label).mkdir()
manifests = {label: json.loads(binary.with_suffix(".manifest.json").read_text()) for label, binary in binaries.items()}
for label, binary in binaries.items():
    if manifests[label]["binary_sha256"] != hashlib.sha256(binary.read_bytes()).hexdigest(): raise ValueError("manifest mismatch")
allowed = sorted(os.sched_getaffinity(0)); cpus = allowed[-3:]
os.sched_setaffinity(0, {next(c for c in allowed if c not in cpus)})
os.environ["NETZ_KCP_DATAGRAM_CAPABILITY"] = "0"; os.environ["NETZ_KCP_ECHO_INTERVAL_MS"] = "0"
r = {"exploratory": True, "pairs": args.pairs, "conditions": args.conditions, "cpus": cpus,
     "binaries": manifests, "fec": args.fec, "driver_source": Path(__file__).read_text(), "load_before": os.getloadavg(), "trials": [], "failures": []}
for condition in args.conditions:
    for pair in range(1, args.pairs + 1):
        order = ["baseline", "candidate", "reference"]
        if pair % 2 == 0: order.reverse()
        values = {}
        for label in order:
            print("RUN", condition, pair, label, flush=True)
            protocol = ("go_" if label == "reference" else "native_") + ("fec_" if args.fec == "on" else "") + "cc"
            try:
                t = production.udp.trial(binaries[label], args.output / label, condition, "bulk", 32768, 524288, 1, 0,
                    pair, protocol, cpus, production.peer_resources.wait_peers, require_fec_policy=True)
                t["version"] = label; r["trials"].append(t)
                values[label] = t["throughput_mib_s"]
            except Exception as e:
                r["failures"].append({"condition": condition, "pair": pair, "version": label, "error": str(e)})
                print("FAIL", str(e), flush=True)
            (args.output / "results.partial.json").write_text(json.dumps(r, indent=2) + "\n")
        print("PAIR", condition, pair, values, flush=True)
r["load_after"] = os.getloadavg()
(args.output / "results.json").write_text(json.dumps(r, indent=2) + "\n")
(args.output / "results.partial.json").unlink()
for condition in args.conditions:
    selected = {label: {t["pair"]: t for t in r["trials"] if t["condition"] == condition and t["version"] == label} for label in binaries}
    pairs = sorted(set.intersection(*(set(v) for v in selected.values())))
    if not pairs: continue
    for label in binaries:
        ts = [selected[label][p] for p in pairs]
        print(condition, label, "MiB/s", statistics.median(t["throughput_mib_s"] for t in ts), "wire",
              statistics.median(sum(v["sent_bytes"] for v in t["records"].values()) / 524288 for t in ts),
              "retransmits", statistics.median(t["records"]["client"]["kcp_retransmits"] for t in ts), flush=True)
    print(condition, "candidate/baseline", statistics.median(selected["candidate"][p]["throughput_mib_s"] / selected["baseline"][p]["throughput_mib_s"] for p in pairs), flush=True)
if r["failures"]: raise SystemExit(1)
