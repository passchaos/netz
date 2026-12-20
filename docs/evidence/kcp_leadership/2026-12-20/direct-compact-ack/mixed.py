"""Run fixed old/new bulk peers serially, including full-size FEC records."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import time
from wire_counts import attach

ROOT = Path(__file__).resolve().parents[5]
spec = importlib.util.spec_from_file_location("production", ROOT / "tools/interop/kcp/production/run.py")
run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run)
SHAPES = {"client_old": {"client": "baseline", "server": "candidate"},
          "server_old": {"client": "candidate", "server": "baseline"}}
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("baseline", type=Path)
parser.add_argument("candidate", type=Path)
parser.add_argument("--pairs", type=int, default=8)
parser.add_argument("--conditions", nargs="+", choices=["rtt20", "rtt20_loss1"], default=["rtt20", "rtt20_loss1"])
parser.add_argument("--fec", nargs="+", choices=["off", "on"], default=["off", "on"])
parser.add_argument("--deadline-seconds", type=int, default=120)
parser.add_argument("--expect-compact", action="store_true")
parser.add_argument("--output", type=Path, required=True)
args = parser.parse_args()
if args.output.exists() and any(args.output.iterdir()):
    raise ValueError("preserve previous results")
args.output.mkdir(parents=True, exist_ok=True)
for shape in SHAPES:
    (args.output / shape).mkdir()
binaries = {label: getattr(args, label).resolve() for label in ["baseline", "candidate"]}
manifests = {label: json.loads(binary.with_suffix(".manifest.json").read_text()) for label, binary in binaries.items()}
for label, binary in binaries.items():
    if hashlib.sha256(binary.read_bytes()).hexdigest() != manifests[label]["binary_sha256"]:
        raise ValueError("fixed binary mismatch")
allowed = sorted(os.sched_getaffinity(0))
cpus = allowed[-3:]
os.sched_setaffinity(0, {next(c for c in allowed if c not in cpus)})
os.environ["NETZ_KCP_DATAGRAM_CAPABILITY"] = "0"
os.environ["NETZ_KCP_ECHO_INTERVAL_MS"] = "0"
result = dict(pairs=args.pairs, conditions=args.conditions, fec=args.fec, deadline_seconds=args.deadline_seconds, expect_compact=args.expect_compact,
              bytes=524288, cpus=cpus, binaries=manifests, binary_paths={label: str(path) for label, path in binaries.items()},
              driver_sources={str(path): path.read_text() for path in [Path(__file__), Path(run.__file__), Path(run.udp.__file__), Path(run.peer_resources.__file__), Path(run.udp.fec_policy.__file__)]},
              load_before=os.getloadavg(), trials=[], failures=[])
capture = attach(run.udp)
original = run.udp.subprocess.Popen
for condition in args.conditions:
    for fec in args.fec:
        protocol = "native_fec_cc" if fec == "on" else "native_cc"
        for pair in range(1, args.pairs + 1):
            for shape in (["client_old", "server_old"] if pair % 2 else ["server_old", "client_old"]):
                roles = {role: binaries[label] for role, label in SHAPES[shape].items()}
                def launch(command, **kwargs):
                    command = list(command)
                    if command[:2] != ["taskset", "-c"] or command[4] not in roles:
                        raise ValueError("unexpected launch")
                    command[3] = str(roles[command[4]])
                    return original(command, **kwargs)
                def resources(processes, _, deadline):
                    deadline = min(deadline, time.monotonic() + args.deadline_seconds)
                    with ThreadPoolExecutor(max_workers=2) as workers:
                        tasks = [workers.submit(run.peer_resources.wait_peers, {role: process}, roles[role], deadline)
                                 for role, process in processes.items()]
                        return {role: value for task in tasks for role, value in task.result().items()}
                capture.clear()
                run.udp.subprocess.Popen = launch
                print("RUN", condition, fec, pair, shape, flush=True)
                try:
                    trial = run.udp.trial(binaries["candidate"], args.output / shape, condition, "bulk", 32768,
                                          524288, 1, 0, pair, protocol, cpus, resource_collector=resources, require_fec_policy=True)
                    trial['wire_counts'] = capture[0]
                    if not args.expect_compact and any(receipt['records'] for receipt in capture[0].values()):
                        raise ValueError('legacy mixed peers emitted compact ACK')
                    trial.update(shape=shape, fec=fec == "on", role_binary_sha256={role: manifests[label]["binary_sha256"]
                                 for role, label in SHAPES[shape].items()})
                    result["trials"].append(trial)
                    print("PASS", trial["throughput_mib_s"], flush=True)
                except Exception as error:
                    result["failures"].append(dict(condition=condition, fec=fec, pair=pair, shape=shape, error=str(error)))
                    print("FAIL", str(error), flush=True)
                finally:
                    run.udp.subprocess.Popen = original
                (args.output / "results.partial.json").write_text(json.dumps(result, indent=2) + "\n")
result["load_after"] = os.getloadavg()
(args.output / "results.json").write_text(json.dumps(result, indent=2) + "\n")
(args.output / "results.partial.json").unlink()
print("COMPLETE", len(result["trials"]), "successes", len(result["failures"]), "failures", flush=True)
if result["failures"]:
    raise SystemExit(1)
