"""Verify reliable encrypted transport between fixed old and new native peers."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path

import echo

SHAPES = {"client_old": {"client": "baseline", "server": "candidate"},
          "server_old": {"client": "candidate", "server": "baseline"}}

def check(path):
    r = json.loads(path.read_text())
    if r["failures"] or r["pairs"] < 8:
        raise ValueError("complete eight-round mixed-version matrix required")
    if echo.manifests({k: Path(v) for k, v in r["binary_paths"].items()}) != r["binaries"]:
        raise ValueError("fixed mixed-version binary mismatch")
    expected = {(shape, condition, payload, pair) for shape in SHAPES for condition in r["conditions"]
                for payload in [64, 1024] for pair in range(1, r["pairs"] + 1)}
    actual = set()
    for t in r["trials"]:
        key = (t["shape"], t["condition"], t["payload"], t["pair"])
        if key in actual:
            raise ValueError("duplicate mixed transfer")
        actual.add(key)
        iterations, warmup = echo.workload(t["condition"])
        expected_checksum = echo.production.udp.expected_checksum("echo", iterations, t["payload"], 1, warmup)
        name = f'{t["condition"]}-echo-{t["payload"]}-r{t["pair"]}-{t["protocol"]}'
        for role in ["client", "server"]:
            label = SHAPES[t["shape"]][role]
            if t["role_binary_sha256"][role] != r["binaries"][label]["binary_sha256"]:
                raise ValueError("wrong mixed peer identity")
            raw = path.parent / t["shape"] / f"{name}-{role}.log"
            record = echo.production.udp.record(raw)
            if record != t["records"][role] or (record["role"], record["mode"], record["protocol"],
                record["iterations"], record["warmup"], record["payload_bytes"], record["total_bytes"], record["checksum"]) != (
                role, "echo", "native_fec_cc", iterations, warmup, t["payload"], iterations * t["payload"], expected_checksum):
                raise ValueError("mixed reliable raw receipt mismatch")
            objects = [json.loads(line) for line in raw.read_text().splitlines() if line.startswith("{")]
            for field, wanted in [("echo_interval_ms", 0), ("notification_policy", "broadcast"),
                                  ("datagram_workload", False), ("datagram_capability", False)]:
                if [o for o in objects if field in o] != [{field: wanted}]:
                    raise ValueError("wrong mixed actual " + field)
            policy = echo.production.udp.fec_policy.record(raw, required=True)
            echo.production.udp.fec_policy.validate(policy, None, True, 1, required=True)
            resource = t["resources"][role]
            if resource["exit_code"] or not resource["rss_samples"] or not resource["process_peak_rss_kib"]:
                raise ValueError("missing executable-specific mixed resources")
    if actual != expected:
        raise ValueError("incomplete mixed compatibility coverage")
    print(f"PASS {len(actual)} actual old/new encrypted reliable transfers and raw receipts")

def run(args):
    if args.output.exists() and any(args.output.iterdir()):
        raise ValueError("preserve previous mixed-version output")
    binaries = {k: getattr(args, k).resolve() for k in ["baseline", "candidate"]}
    manifests = echo.manifests(binaries)
    args.output.mkdir(parents=True, exist_ok=True)
    for shape in SHAPES:
        (args.output / shape).mkdir()
    allowed = sorted(os.sched_getaffinity(0))
    cpus = allowed[-3:]
    os.sched_setaffinity(0, {next(c for c in allowed if c not in cpus)})
    os.environ["NETZ_KCP_DATAGRAM_CAPABILITY"] = "0"
    os.environ["NETZ_KCP_ECHO_INTERVAL_MS"] = "0"
    r = dict(pairs=args.pairs, conditions=args.conditions, cpus=cpus,
             binary_paths={k: str(v) for k, v in binaries.items()}, binaries=manifests,
             driver_sources={str(p): p.read_text() for p in [Path(__file__), Path(echo.__file__),
                 Path(echo.production.udp.__file__), Path(echo.production.peer_resources.__file__)]},
             load_before=os.getloadavg(), trials=[], failures=[])
    original = echo.production.udp.subprocess.Popen
    try:
        for condition in args.conditions:
            iterations, warmup = echo.workload(condition)
            for payload in [64, 1024]:
                for pair in range(1, args.pairs + 1):
                    for shape in (["client_old", "server_old"] if pair % 2 else ["server_old", "client_old"]):
                        roles = {role: binaries[label] for role, label in SHAPES[shape].items()}
                        def launch(command, **kwargs):
                            command = list(command)
                            if command[:2] != ["taskset", "-c"] or command[4] not in roles:
                                raise ValueError("unexpected mixed peer launch")
                            command[3] = str(roles[command[4]])
                            return original(command, **kwargs)
                        def resources(processes, _, deadline):
                            with ThreadPoolExecutor(max_workers=2) as workers:
                                tasks = [workers.submit(echo.production.peer_resources.wait_peers,
                                    {role: process}, roles[role], deadline) for role, process in processes.items()]
                                return {role: value for task in tasks for role, value in task.result().items()}
                        echo.production.udp.subprocess.Popen = launch
                        print(f"RUN {shape} {condition} p={payload} r={pair}", flush=True)
                        try:
                            t = echo.production.udp.trial(binaries["candidate"], args.output / shape, condition,
                                "echo", payload, 1, iterations, warmup, pair, "native_fec_cc", cpus,
                                resource_collector=resources, require_fec_policy=True)
                            t.update(shape=shape, role_binary_sha256={role: manifests[label]["binary_sha256"]
                                for role, label in SHAPES[shape].items()})
                            r["trials"].append(t)
                            print("PASS", flush=True)
                        except Exception as error:
                            r["failures"].append(dict(shape=shape, condition=condition, payload=payload, pair=pair, error=str(error)))
                            print("FAIL", error, flush=True)
                        (args.output / "results.partial.json").write_text(json.dumps(r, indent=2) + "\n")
    finally:
        echo.production.udp.subprocess.Popen = original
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
    p.add_argument("--conditions", nargs="+", choices=["loopback", "rtt20_loss1"], default=["loopback", "rtt20_loss1"])
    p.add_argument("--pairs", type=int, default=8)
    p.add_argument("--check", type=Path)
    args = p.parse_args()
    if args.check:
        check(args.check)
    elif not args.baseline or not args.candidate or not args.output or not 8 <= args.pairs <= 64:
        p.error("fixed old/new binaries, empty output and at least eight rounds required")
    else:
        run(args)
