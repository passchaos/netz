"""Alternating fixed-binary OOB echo checks with original verified byte driver."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import statistics

ROOT = next(p for p in Path(__file__).resolve().parents if (p / "build.zig").exists())
spec = importlib.util.spec_from_file_location("production", ROOT / "tools/interop/kcp/production/run.py")
production = importlib.util.module_from_spec(spec)
spec.loader.exec_module(production)


def summary(trials):
    rows = []
    for payload, fec in sorted({(t["payload"], t["fec"]) for t in trials}):
        selected = {label: {t["pair"]: t for t in trials if t["build"] == label and
                           (t["payload"], t["fec"]) == (payload, fec)} for label in ["baseline", "candidate"]}
        pairs = sorted(selected["baseline"].keys() & selected["candidate"].keys())
        if not pairs:
            continue
        row = dict(payload=payload, fec=fec, pairs=len(pairs))
        metrics = {
            "p50_ns": lambda t: t["records"]["client"]["p50_ns"],
            "p99_ns": lambda t: t["records"]["client"]["p99_ns"],
            "elapsed_ns": lambda t: t["records"]["client"]["elapsed_ns"],
            "cpu_s": lambda t: sum(r["user_s"] + r["system_s"] for r in t["resources"].values()),
            "rss_kib": lambda t: sum(r["process_peak_rss_kib"] for r in t["resources"].values()),
            "sent_bytes": lambda t: sum(r["sent_bytes"] for r in t["records"].values()),
        }
        for name, metric in metrics.items():
            ratios = [metric(selected["baseline"][p]) / metric(selected["candidate"][p]) for p in pairs]
            rng = random.Random(93173)
            boot = sorted(statistics.median(rng.choices(ratios, k=len(ratios))) for _ in range(5000))
            row[name] = {label: statistics.median(metric(selected[label][p]) for p in pairs) for label in selected}
            row[name].update(baseline_over_candidate=statistics.median(ratios), ci95=[boot[124], boot[4874]])
        rows.append(row)
    return rows


def check(path):
    result = json.loads(path.read_text())
    if result["failures"]:
        raise ValueError("failed attempts retained")
    expected = {(payload, fec, pair, label) for payload in [64, 1024] for fec in [False, True]
                for pair in range(1, result["pairs"] + 1) for label in ["baseline", "candidate"]}
    actual = set()
    for trial in result["trials"]:
        key = tuple(trial[k] for k in ["payload", "fec", "pair", "build"])
        if key in actual:
            raise ValueError("duplicate trial")
        actual.add(key)
        expected_checksum = production.udp.expected_checksum("echo", result["iterations"], trial["payload"], 1, result["warmup"])
        for role, record in trial["records"].items():
            raw = path.parent / trial["build"] / f'loopback-echo-{trial["payload"]}-r{trial["pair"]}-{trial["protocol"]}-{role}.log'
            if production.udp.record(raw) != record:
                raise ValueError("raw byte record mismatch")
            objects = [json.loads(line) for line in raw.read_text().splitlines() if line.startswith("{")]
            if [o for o in objects if "datagram_workload" in o] != [{"datagram_workload": True}]:
                raise ValueError("missing or repeated actual OOB workload record")
            if (record["protocol"], record["role"], record["mode"], record["iterations"], record["warmup"],
                record["payload_bytes"], record["total_bytes"], record["checksum"]) != (
                trial["protocol"], role, "echo", result["iterations"], result["warmup"], trial["payload"],
                result["iterations"] * trial["payload"], expected_checksum):
                raise ValueError("completed byte identity mismatch")
            resource = trial["resources"][role]
            if resource["exit_code"] != 0 or not resource["rss_samples"] or not resource["process_peak_rss_kib"]:
                raise ValueError("failed peer or missing executable-verified RSS")
        client = trial["records"]["client"]
        if not 0 < client["p50_ns"] <= client["p99_ns"] or client["elapsed_ns"] <= 0:
            raise ValueError("invalid timing")
    if actual != expected or result["summary"] != summary(result["trials"]):
        raise ValueError("coverage or summary mismatch")
    print(f"PASS {len(actual)} OOB echo transfers, {len(result['summary'])} paired rows")


def run(args):
    if args.output.exists() and any(args.output.iterdir()):
        raise ValueError("preserve earlier output")
    args.output.mkdir(parents=True, exist_ok=True)
    binaries = {label: getattr(args, label).resolve() for label in ["baseline", "candidate"]}
    manifests = {label: json.loads(binary.with_suffix(".manifest.json").read_text()) for label, binary in binaries.items()}
    for label, binary in binaries.items():
        if hashlib.sha256(binary.read_bytes()).hexdigest() != manifests[label]["binary_sha256"]:
            raise ValueError("binary manifest mismatch")
        if manifests[label]["datagrams"] is not True:
            raise ValueError("non-OOB build")
        (args.output / label).mkdir()
    for key in ["workload_sources", "dependency_revisions", "zig_version", "build_zig_zon_sha256"]:
        if manifests["baseline"][key] != manifests["candidate"][key]:
            raise ValueError(f"baseline/candidate {key} mismatch")
    cpus = sorted(os.sched_getaffinity(0))[-3:]
    controller = next(c for c in sorted(os.sched_getaffinity(0)) if c not in cpus)
    os.sched_setaffinity(0, {controller})
    result = dict(pairs=args.pairs, iterations=500, warmup=100, cpus=cpus, binaries=manifests,
                  driver_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  load_before=os.getloadavg(), trials=[], failures=[])
    for payload in [64, 1024]:
        for fec in [False, True]:
            protocol = "native_fec_immediate" if fec else "native_immediate"
            for pair in range(1, args.pairs + 1):
                for label in (["baseline", "candidate"] if pair % 2 else ["candidate", "baseline"]):
                    print(f"RUN {label} p={payload} fec={fec} r={pair}", flush=True)
                    try:
                        trial = production.udp.trial(binaries[label], args.output / label, "loopback", "echo",
                                                    payload, 1, 500, 100, pair, protocol, cpus,
                                                    production.peer_resources.wait_peers)
                        trial.update(build=label, fec=fec)
                        result["trials"].append(trial)
                        print("PASS", flush=True)
                    except Exception as error:
                        result["failures"].append(dict(build=label, payload=payload, fec=fec, pair=pair, error=str(error)))
                        print(f"FAIL {error}", flush=True)
                    result["summary"] = summary(result["trials"])
                    (args.output / "results.partial.json").write_text(json.dumps(result, indent=2) + "\n")
    result["load_after"] = os.getloadavg()
    path = args.output / "results.json"
    path.write_text(json.dumps(result, indent=2) + "\n")
    (args.output / "results.partial.json").unlink()
    check(path)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path, nargs="?")
    parser.add_argument("candidate", type=Path, nargs="?")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--pairs", type=int, default=8)
    parser.add_argument("--check", type=Path)
    args = parser.parse_args()
    if args.check:
        check(args.check)
    else:
        if not args.baseline or not args.candidate or not args.output or not 1 <= args.pairs <= 64:
            parser.error("two binaries, output and 1..64 pairs required")
        run(args)
