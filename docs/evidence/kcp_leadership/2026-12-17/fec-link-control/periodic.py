"""Fixed-source periodic reliable echo with owned UDP timers and byte receipts."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path

ROOT = next(p for p in Path(__file__).resolve().parents if (p / "build.zig").exists())
def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value
production = module("production", ROOT / "tools/interop/kcp/production/run.py")
metrics = module("oob_metrics", Path(__file__).resolve().parents[1] / "key-confirmation/oob.py")

def check(path):
    r = json.loads(path.read_text())
    if r["failures"]:
        raise ValueError("failed attempts retained")
    expected = {(payload, pair, label) for payload in [64, 1024] for pair in range(1, r["pairs"] + 1) for label in ["baseline", "candidate"]}
    actual = set()
    for t in r["trials"]:
        key = (t["payload"], t["pair"], t["build"])
        if key in actual:
            raise ValueError("duplicate transfer")
        actual.add(key)
        checksum = production.udp.expected_checksum("echo", 100, t["payload"], 1, 10)
        for role in ["client", "server"]:
            raw = path.parent / t["build"] / f'loopback-echo-{t["payload"]}-r{t["pair"]}-{t["protocol"]}-{role}.log'
            objects = [json.loads(line) for line in raw.read_text().splitlines() if line.startswith("{")]
            if [o for o in objects if "echo_interval_ms" in o] != [{"echo_interval_ms": r["interval_ms"]}]:
                raise ValueError("wrong or repeated actual periodic interval")
            if [o for o in objects if "datagram_workload" in o] != [{"datagram_workload": False}]:
                raise ValueError("periodic workload must use reliable ARQ")
            record = production.udp.record(raw)
            if record != t["records"][role] or record["checksum"] != checksum or record["iterations"] != 100 or record["warmup"] != 10 or record["total_bytes"] != 100 * t["payload"]:
                raise ValueError("raw periodic byte receipt mismatch")
            resource = t["resources"][role]
            if resource["exit_code"] or not resource["rss_samples"] or not resource["process_peak_rss_kib"]:
                raise ValueError("missing completed executable-specific resources")
    if actual != expected or metrics.summary(r["trials"]) != r["summary"]:
        raise ValueError("coverage or paired metrics mismatch")
    print(f"PASS {len(actual)} periodic reliable transfers and all raw intervals/receipts/resources")

def run(args):
    if args.output.exists() and any(args.output.iterdir()):
        raise ValueError("preserve prior output")
    args.output.mkdir(parents=True, exist_ok=True)
    binaries = {label: getattr(args, label).resolve() for label in ["baseline", "candidate"]}
    manifests = {label: json.loads(p.with_suffix(".manifest.json").read_text()) for label, p in binaries.items()}
    for label, p in binaries.items():
        if hashlib.sha256(p.read_bytes()).hexdigest() != manifests[label]["binary_sha256"]:
            raise ValueError("binary manifest mismatch")
        (args.output / label).mkdir()
    for key in ["workload_sources", "dependency_revisions", "zig_version", "build_zig_zon_sha256"]:
        if manifests["baseline"][key] != manifests["candidate"][key]:
            raise ValueError("mismatched fixed " + key)
    allowed = sorted(os.sched_getaffinity(0)); cpus = allowed[-3:]
    os.sched_setaffinity(0, {next(c for c in allowed if c not in cpus)})
    os.environ["NETZ_KCP_ECHO_INTERVAL_MS"] = str(args.interval_ms)
    os.environ["NETZ_KCP_DATAGRAM_CAPABILITY"] = "0"
    r = dict(pairs=args.pairs, interval_ms=args.interval_ms, cpus=cpus, binaries=manifests, trials=[], failures=[], load_before=os.getloadavg())
    for payload in [64, 1024]:
        for pair in range(1, args.pairs + 1):
            for label in (["baseline", "candidate"] if pair % 2 else ["candidate", "baseline"]):
                print(f"RUN {label} periodic p={payload} r={pair}", flush=True)
                try:
                    t = production.udp.trial(binaries[label], args.output / label, "loopback", "echo", payload, 1, 100, 10, pair, "native_fec_immediate", cpus, production.peer_resources.wait_peers)
                    t.update(build=label, fec=True); r["trials"].append(t)
                    print("PASS", flush=True)
                except Exception as e:
                    r["failures"].append(dict(build=label, payload=payload, pair=pair, error=str(e)))
                    print(f"FAIL {e}", flush=True)
                r["summary"] = metrics.summary(r["trials"])
                (args.output / "results.partial.json").write_text(json.dumps(r, indent=2) + "\n")
    r["load_after"] = os.getloadavg()
    p = args.output / "results.json"; p.write_text(json.dumps(r, indent=2) + "\n")
    (args.output / "results.partial.json").unlink()
    check(p)

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline", type=Path, nargs="?"); p.add_argument("candidate", type=Path, nargs="?")
    p.add_argument("--output", type=Path); p.add_argument("--pairs", type=int, default=8)
    p.add_argument("--interval-ms", type=int, default=10); p.add_argument("--check", type=Path)
    args = p.parse_args()
    if args.check:
        check(args.check)
    else:
        if not args.baseline or not args.candidate or not args.output or not 1 <= args.pairs <= 64 or not 1 <= args.interval_ms <= 1000:
            p.error("two binaries, empty output, valid pairs and interval required")
        run(args)
