"""Profile fixed native bulk peers; instrumented timings are diagnostics only."""
import argparse
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import time

ROOT = Path(__file__).parent
REPO = Path.cwd()
spec = importlib.util.spec_from_file_location("udp", REPO / "tools/interop/kcp/benchmark.py")
udp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(udp)
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--bytes", type=int, default=512 * 1048576)
parser.add_argument("--pairs", type=int, default=2)
parser.add_argument("--state", type=Path, default=ROOT / "initial-state.json")
parser.add_argument("--prefix", default="")
args = parser.parse_args()
initial = json.loads(args.state.read_text())
labels = list(initial["variants"])
assert len(labels) == 2
allowed = sorted(os.sched_getaffinity(0))
cpus = allowed[-3:]
os.sched_setaffinity(0, {next(cpu for cpu in allowed if cpu not in cpus)})
expected = udp.expected_checksum("bulk", 1, 32768, args.bytes, 0)
reference = initial["variants"][labels[0]]["manifest"]
for variant in initial["variants"].values():
    for key in ["workload_sources", "dependency_revisions", "optimize", "zig_version",
                "notification_policy", "build_zig_zon_sha256"]:
        assert variant["manifest"][key] == reference[key]
result = {"driver_source": Path(__file__).read_text(), "bytes": args.bytes,
          "cpus": cpus, "pairs": args.pairs, "load_before": os.getloadavg(),
          "instrumented_timings_are_diagnostic_only": True,
          "initial_state": initial, "trials": [], "failures": []}
output = ROOT / (args.prefix + "profile-receipts.json")
if output.exists():
    raise ValueError("preserve prior profile receipts")


def trial(label, protocol, pair):
    directory = ROOT / f"{args.prefix}profile-{protocol}-{label}-{pair}"
    directory.mkdir(exist_ok=False)
    binary = Path(initial["variants"][label]["binary"]).resolve()
    assert hashlib.sha256(binary.read_bytes()).hexdigest() == initial["variants"][label]["sha256"]
    reservations = dict(zip(["client", "server"], udp.reserve_ports()))
    ports = {role: sock.getsockname()[1] for role, sock in reservations.items()}
    processes, handles, resources, commands, records, hashes = {}, {}, {}, {}, {}, {}
    try:
        for role, cpu in [("server", cpus[1]), ("client", cpus[0])]:
            peer = "client" if role == "server" else "server"
            command = ["perf", "record", "-e", "cycles:u", "-F", "199", "--call-graph", "dwarf",
                       "-o", str(directory / (role + ".data")), "--", "perf", "stat", "-x", ",",
                       "-o", str(directory / (role + "-stat.csv")), "-e", "cycles:u,instructions:u", "--",
                       "taskset", "-c", str(cpu), str(binary), role, protocol, str(ports[role]),
                       str(ports[peer]), "bulk", "1", "0", "32768", str(args.bytes)]
            commands[role] = command
            (directory / "commands.json").write_text(json.dumps(commands, indent=2) + "\n")
            handles[role] = (directory / (role + ".log")).open("x")
            reservations[role].close()
            environment = {**os.environ, "NETZ_KCP_ECHO_INTERVAL_MS": "0", "NETZ_KCP_DATAGRAM_CAPABILITY": "0"}
            processes[role] = subprocess.Popen(command, stdout=handles[role], stderr=subprocess.STDOUT,
                                               env=environment, start_new_session=True)
            if role == "server":
                time.sleep(0.1)
        deadline = time.monotonic() + 120
        for role in ["client", "server"]:
            resources[role] = udp.wait_child(processes[role], deadline)
            if resources[role]["exit_code"]:
                raise RuntimeError(f"{role} profile failed: {(directory / (role + '.log')).read_text()[-2000:]}")
    finally:
        for sock in reservations.values():
            sock.close()
        for process in processes.values():
            if process.returncode is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    _, status, _ = os.wait4(process.pid, 0)
                    process.returncode = os.waitstatus_to_exitcode(status)
                except ChildProcessError:
                    process.returncode = -9
        for handle in handles.values():
            handle.close()
    for role in ["client", "server"]:
        record = udp.record(directory / (role + ".log"))
        assert (record["protocol"], record["role"], record["mode"], record["iterations"],
                record["warmup"], record["payload_bytes"], record["total_bytes"], record["checksum"]) == (
                    protocol, role, "bulk", 1, 0, 32768, args.bytes, expected)
        records[role] = record
        data = directory / (role + ".data")
        hashes[role] = hashlib.sha256(data.read_bytes()).hexdigest()
        with (directory / (role + "-flat.txt")).open("x") as flat:
            subprocess.run(["perf", "report", "-i", str(data), "--stdio", "--no-children",
                            "--sort", "comm,dso,symbol", "--percent-limit", "0.1"], stdout=flat, check=True)
        with (directory / (role + ".perf.data.gz")).open("xb") as archive:
            archive.write(gzip.compress(data.read_bytes()))
    return {"variant": label, "protocol": protocol, "pair": pair, "commands": commands,
            "records": records, "instrumented_wrapper_resources": resources, "raw_perf_sha256": hashes}


for protocol in ["native_cc", "native_fec_immediate"]:
    for pair in range(1, args.pairs + 1):
        for label in (labels if pair % 2 else labels[::-1]):
            print("START profile", protocol, pair, label, flush=True)
            try:
                result["trials"].append(trial(label, protocol, pair))
                print("PASS", args.bytes, "bytes per peer", flush=True)
            except Exception as error:
                result["failures"].append({"variant": label, "protocol": protocol, "pair": pair, "error": str(error)})
                print("FAIL", error, flush=True)
            output.write_text(json.dumps(result, indent=2) + "\n")
result["load_after"] = os.getloadavg()
output.write_text(json.dumps(result, indent=2) + "\n")
if result["failures"] or len(result["trials"]) != args.pairs * 4:
    raise SystemExit(1)
