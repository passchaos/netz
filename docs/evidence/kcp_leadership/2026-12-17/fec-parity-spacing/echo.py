"""Same-driver reliable FEC echo across all six original link conditions."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path

ROOT = next(p for p in Path(__file__).resolve().parents if (p / "build.zig").exists())
CONDITIONS = ["loopback", "rtt20", "rtt20_loss1", "rtt20_rate10", "rtt20_burst3", "rtt20_reorder5"]

def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value

production = module("production", ROOT / "tools/interop/kcp/production/run.py")
metrics = module("paired_echo_metrics", Path(__file__).resolve().parents[1] / "key-confirmation/oob.py")

def workload(condition):
    return (300, 30) if condition == "loopback" else (60, 5)

def summary(trials):
    rows = []
    for condition in sorted({t["condition"] for t in trials}):
        for row in metrics.summary([t for t in trials if t["condition"] == condition]):
            rows.append(dict(condition=condition, **row))
    return rows

def manifests(paths):
    values = {}
    for label, binary in paths.items():
        value = json.loads(binary.with_suffix(".manifest.json").read_text())
        if value["binary_sha256"] != hashlib.sha256(binary.read_bytes()).hexdigest():
            raise ValueError("fixed binary manifest mismatch")
        values[label] = value
    for key in ["workload_sources", "dependency_revisions", "zig_version", "build_zig_zon_sha256", "notification_policy"]:
        if values["baseline"][key] != values["candidate"][key]:
            raise ValueError("mismatched fixed " + key)
    return values

def check(path):
    r = json.loads(path.read_text())
    if r["failures"] or r["pairs"] < 8:
        raise ValueError("complete eight-pair matrix required; failed attempts retained")
    actual_manifests = manifests({label: Path(binary) for label, binary in r["binary_paths"].items()})
    if actual_manifests != r["binaries"]:
        raise ValueError("saved fixed manifests differ from actual binaries")
    expected = {(condition, payload, pair, label) for condition in r["conditions"] for payload in r["payloads"]
                for pair in range(1, r["pairs"] + 1) for label in ["baseline", "candidate"]}
    actual = set()
    for t in r["trials"]:
        if t["fec"] is not True or t["protocol"] != r["protocol"]:
            raise ValueError("wrong actual protected protocol")
        key = (t["condition"], t["payload"], t["pair"], t["build"])
        if key in actual:
            raise ValueError("duplicate transfer")
        actual.add(key)
        iterations, warmup = workload(t["condition"])
        checksum = production.udp.expected_checksum("echo", iterations, t["payload"], 1, warmup)
        name = f'{t["condition"]}-echo-{t["payload"]}-r{t["pair"]}-{t["protocol"]}'
        for role in ["client", "server"]:
            raw = path.parent / t["build"] / f"{name}-{role}.log"
            objects = [json.loads(line) for line in raw.read_text().splitlines() if line.startswith("{")]
            for field, value in [("echo_interval_ms", 0), ("datagram_workload", False),
                                 ("datagram_capability", False), ("notification_policy", "broadcast")]:
                if [o for o in objects if field in o] != [{field: value}]:
                    raise ValueError("wrong or repeated actual " + field)
            record = production.udp.record(raw)
            if record != t["records"][role] or (record["protocol"], record["role"], record["mode"],
                record["iterations"], record["warmup"], record["payload_bytes"], record["total_bytes"], record["checksum"]) != (
                r["protocol"], role, "echo", iterations, warmup, t["payload"], iterations * t["payload"], checksum):
                raise ValueError("raw reliable byte receipt mismatch")
            if min(record[k] for k in ["sent_bytes", "received_bytes", "sent_datagrams", "received_datagrams"]) <= 0:
                raise ValueError("missing actual UDP traffic")
            policy = production.udp.fec_policy.record(raw, required=True)
            if policy != t["fec_policies"][role]:
                raise ValueError("raw FEC policy receipt mismatch")
            production.udp.fec_policy.validate(policy, None, True, 1, required=True)
            resource = t["resources"][role]
            if resource["exit_code"] or not resource["rss_samples"] or not resource["process_peak_rss_kib"]:
                raise ValueError("missing completed executable-specific resources")
        client = t["records"]["client"]
        if not 0 < client["p50_ns"] <= client["p99_ns"] or client["elapsed_ns"] <= 0:
            raise ValueError("invalid response timing")
        if t["write_rate_configs"] != {"client": None, "server": None}:
            raise ValueError("unrequested application rate limit")
    if actual != expected or summary(r["trials"]) != r["summary"]:
        raise ValueError("coverage or independently recomputed paired metrics mismatch")
    print(f"PASS {len(actual)} reliable transfers, {len(r['summary'])} paired link/payload rows")

def run(args):
    if args.output.exists() and any(args.output.iterdir()):
        raise ValueError("preserve prior output")
    paths = {label: getattr(args, label).resolve() for label in ["baseline", "candidate"]}
    fixed = manifests(paths)
    args.output.mkdir(parents=True, exist_ok=True)
    for label in paths:
        (args.output / label).mkdir()
    allowed = sorted(os.sched_getaffinity(0))
    cpus = allowed[-3:]
    os.sched_setaffinity(0, {next(cpu for cpu in allowed if cpu not in cpus)})
    os.environ["NETZ_KCP_DATAGRAM_CAPABILITY"] = "0"
    os.environ["NETZ_KCP_ECHO_INTERVAL_MS"] = "0"
    r = dict(pairs=args.pairs, conditions=args.conditions, payloads=args.payloads, protocol=args.protocol,
             cpus=cpus, binary_paths={label: str(binary) for label, binary in paths.items()}, binaries=fixed,
             driver_sources={str(p): p.read_text() for p in [Path(__file__), Path(production.__file__),
                 Path(production.udp.__file__), Path(production.peer_resources.__file__),
                 Path(production.udp.fec_policy.__file__), Path(metrics.__file__)]},
             load_before=os.getloadavg(), trials=[], failures=[])
    for condition in args.conditions:
        iterations, warmup = workload(condition)
        for payload in args.payloads:
            for pair in range(1, args.pairs + 1):
                for label in (["baseline", "candidate"] if pair % 2 else ["candidate", "baseline"]):
                    print(f"RUN {label} {condition} p={payload} r={pair}", flush=True)
                    try:
                        t = production.udp.trial(paths[label], args.output / label, condition, "echo", payload, 1,
                            iterations, warmup, pair, args.protocol, cpus, production.peer_resources.wait_peers,
                            require_fec_policy=True)
                        t.update(build=label, fec=True)
                        r["trials"].append(t)
                        print("PASS", flush=True)
                    except Exception as error:
                        r["failures"].append(dict(condition=condition, payload=payload, pair=pair, build=label, error=str(error)))
                        print(f"FAIL {error}", flush=True)
                    r["summary"] = summary(r["trials"])
                    (args.output / "results.partial.json").write_text(json.dumps(r, indent=2) + "\n")
    r["load_after"] = os.getloadavg()
    output = args.output / "results.json"
    output.write_text(json.dumps(r, indent=2) + "\n")
    (args.output / "results.partial.json").unlink()
    check(output)

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("baseline", type=Path, nargs="?")
    p.add_argument("candidate", type=Path, nargs="?")
    p.add_argument("--output", type=Path)
    p.add_argument("--conditions", nargs="+", choices=CONDITIONS, default=CONDITIONS)
    p.add_argument("--payloads", nargs="+", type=int, choices=[64, 1024], default=[64, 1024])
    p.add_argument("--protocol", choices=["native_fec_cc", "native_fec_immediate"], default="native_fec_cc")
    p.add_argument("--pairs", type=int, default=8)
    p.add_argument("--check", type=Path)
    args = p.parse_args()
    if args.check:
        check(args.check)
    elif not args.baseline or not args.candidate or not args.output or not 8 <= args.pairs <= 64:
        p.error("two fixed binaries, empty output and 8..64 pairs required")
    else:
        run(args)
