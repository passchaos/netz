#!/usr/bin/env python3
"""Alternating fixed-native comparison on impaired bulk conditions."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import statistics

ROOT = Path(__file__).resolve().parents[5]
spec = importlib.util.spec_from_file_location("production_run", ROOT / "tools/interop/kcp/production/run.py")
run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run)

def summary(records):
    rows = []
    for condition in sorted({r["condition"] for r in records}):
        selected = {which: {r["pair"]: r for r in records if r["version"] == which and r["condition"] == condition} for which in ["baseline", "candidate"]}
        pairs = sorted(selected["baseline"].keys() & selected["candidate"].keys())
        if not pairs:
            continue
        ratios = [selected["candidate"][p]["throughput_mib_s"] / selected["baseline"][p]["throughput_mib_s"] for p in pairs]
        rng = random.Random(93173)
        boot = sorted(statistics.median(rng.choices(ratios, k=len(ratios))) for _ in range(5000))
        rows.append({
            "condition": condition, "protocol": selected["candidate"][pairs[0]]["protocol"], "pairs": len(pairs),
            "baseline_median": statistics.median(selected["baseline"][p]["throughput_mib_s"] for p in pairs),
            "candidate_median": statistics.median(selected["candidate"][p]["throughput_mib_s"] for p in pairs),
            "paired_speedup": statistics.median(ratios), "wins": sum(x > 1 for x in ratios),
            "bootstrap_median_ci95": [boot[124], boot[4874]],
        })
    return rows

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--conditions", nargs="+", default=["rtt20", "rtt20_burst3"])
    parser.add_argument("--pairs", type=int, default=16)
    parser.add_argument("--protocol", choices=["native_fec_cc", "native_cc"], default="native_fec_cc")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    allowed = sorted(os.sched_getaffinity(0))
    cpus = allowed[-3:]
    controller = next((c for c in allowed if c not in cpus), None)
    if controller is not None:
        os.sched_setaffinity(0, {controller})
    if args.output.exists() and any(args.output.iterdir()):
        raise ValueError("output must be new or empty")
    args.output.mkdir(parents=True)
    for version in ["baseline", "candidate"]:
        (args.output / version).mkdir()
    binaries = {version: getattr(args, version).resolve() for version in ["baseline", "candidate"]}
    result = {
        "schema": 1, "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "pairs": args.pairs, "conditions": args.conditions, "protocol": args.protocol, "cpus": cpus, "load_before": os.getloadavg(),
        "binaries": {version: {"sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
                               "source": json.loads(binary.with_suffix(".manifest.json").read_text())}
                     for version, binary in binaries.items()},
        "trials": [], "failures": [],
    }
    os.environ["NETZ_KCP_ECHO_INTERVAL_MS"] = "0"
    os.environ["NETZ_KCP_DATAGRAM_CAPABILITY"] = "0"
    for condition in args.conditions:
        for pair in range(1, args.pairs + 1):
            for version in (["baseline", "candidate"] if pair % 2 else ["candidate", "baseline"]):
                print(f"RUN {condition} pair={pair} {version}", flush=True)
                try:
                    record = run.udp.trial(binaries[version], args.output / version, condition, "bulk", 32768, 524288, 1, 0, pair, args.protocol, cpus, resource_collector=run.peer_resources.wait_peers, require_fec_policy=True)
                    record.update(version=version, condition=condition)
                    result["trials"].append(record)
                    print(f"PASS {version} {record['throughput_mib_s']:.3f} MiB/s", flush=True)
                except Exception as exc:
                    result["failures"].append({"condition": condition, "pair": pair, "version": version, "error": str(exc)})
                    print(f"FAIL {version}: {exc}", flush=True)
                result["summary"] = summary(result["trials"])
                (args.output / "results.partial.json").write_text(json.dumps(result, indent=2) + "\n")
    result["load_after"] = os.getloadavg()
    (args.output / "results.json").write_text(json.dumps(result, indent=2) + "\n")
    (args.output / "results.partial.json").unlink()
    print(json.dumps(result["summary"], indent=2), flush=True)
    if result["failures"]:
        raise SystemExit(1)

if __name__ == "__main__":
    main()
