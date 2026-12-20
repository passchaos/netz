"""Independently verify full-size encrypted old/new bulk receipts and coverage."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[5]
spec = importlib.util.spec_from_file_location("production", ROOT / "tools/interop/kcp/production/run.py")
run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run)
SHAPES = {"client_old": {"client": "baseline", "server": "candidate"},
          "server_old": {"client": "candidate", "server": "baseline"}}
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("result", type=Path)
args = parser.parse_args()
r = json.loads(args.result.read_text())
if r["failures"] or r["pairs"] < 8:
    raise ValueError("complete eight-pair successful matrix required")
for label, path in r["binary_paths"].items():
    binary = Path(path)
    manifest = json.loads(binary.with_suffix(".manifest.json").read_text())
    if manifest != r["binaries"][label] or hashlib.sha256(binary.read_bytes()).hexdigest() != manifest["binary_sha256"]:
        raise ValueError("fixed mixed peer manifest differs")
expected = {(condition, fec, pair, shape) for condition in r["conditions"] for fec in r["fec"]
            for pair in range(1, r["pairs"] + 1) for shape in SHAPES}
actual = set()
checksum = run.udp.expected_checksum("bulk", 1, 32768, r["bytes"], 0)
for trial in r["trials"]:
    if set(trial['wire_counts']) != {'client', 'server'} or any(record['records'] for record in trial['wire_counts'].values()):
        raise ValueError('mixed peer did not use the original ACK format')
    fec = "on" if trial["fec"] else "off"
    key = (trial["condition"], fec, trial["pair"], trial["shape"])
    if key in actual:
        raise ValueError("duplicate mixed transfer")
    actual.add(key)
    protocol = "native_fec_cc" if trial["fec"] else "native_cc"
    if (trial["mode"], trial["payload"], trial["protocol"]) != ("bulk", 32768, protocol):
        raise ValueError("wrong full-size workload")
    name = f'{trial["condition"]}-bulk-32768-r{trial["pair"]}-{protocol}'
    for role in ["client", "server"]:
        label = SHAPES[trial["shape"]][role]
        if trial["role_binary_sha256"][role] != r["binaries"][label]["binary_sha256"]:
            raise ValueError("wrong role executable")
        path = args.result.parent / trial["shape"] / (name + "-" + role + ".log")
        record = run.udp.record(path)
        if record != trial["records"][role] or (record["role"], record["protocol"], record["mode"],
                record["iterations"], record["warmup"], record["payload_bytes"], record["total_bytes"], record["checksum"]) != (
                role, protocol, "bulk", 1, 0, 32768, r["bytes"], checksum):
            raise ValueError("actual byte receipt differs")
        if min(record["sent_bytes"], record["received_bytes"]) <= 0:
            raise ValueError("missing actual UDP traffic")
        objects = [json.loads(line) for line in path.read_text().splitlines() if line.startswith("{")]
        for field, value in [("echo_interval_ms", 0), ("notification_policy", "broadcast"),
                             ("datagram_workload", False), ("datagram_capability", False)]:
            if [item for item in objects if field in item] != [{field: value}]:
                raise ValueError("wrong mixed workload configuration")
        policy = run.udp.fec_policy.record(path, required=True)
        run.udp.fec_policy.validate(policy, None, trial["fec"], 1, required=True)
        resource = trial["resources"][role]
        if resource["exit_code"] or not resource["rss_samples"] or not resource["process_peak_rss_kib"]:
            raise ValueError("incomplete process lifetime resources")
    rate = r["bytes"] * 1e9 / trial["records"]["client"]["elapsed_ns"] / 1048576
    if abs(rate - trial["throughput_mib_s"]) > 1e-9:
        raise ValueError("receiver-completed throughput differs")
if actual != expected:
    raise ValueError("incomplete mixed-version FEC/role/condition coverage")
print("PASS", len(actual), "full-size old/new authenticated bulk transfers and raw receipts")
