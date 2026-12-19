"""Audit the complete eight-pair core KCP/QUIC refresh from original logs."""
import hashlib
import importlib.util
import json
from pathlib import Path
import statistics
import sys

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[4]
sys.path.insert(0, str(REPO / "tools/interop/kcp/production/quic"))
from provenance import source_bytes
spec = importlib.util.spec_from_file_location(
    "original_checker", REPO / "tools/interop/kcp/check_results.py")
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify():
    inputs = json.loads((HERE / "inputs.json").read_text())
    binary = REPO / inputs["binary_path"]
    require(hashlib.sha256(binary.read_bytes()).hexdigest() ==
            inputs["binary_sha256"], "qualified binary changed")
    changed_test_sources = []
    verified_sources = 0
    for name, digest in inputs["source_sha256"].items():
        if name.startswith("src/") and Path(name).stem.endswith("_test"):
            if hashlib.sha256((REPO / name).read_bytes()).hexdigest() != digest:
                changed_test_sources.append(name)
            continue
        try:
            source_bytes(name, digest, REPO, HERE / "source-snapshots",
                         [inputs["source_commit"], "b114dff3f7", "49211fea43"])
        except ValueError:
            source_bytes(name, digest, REPO, HERE.parent / "runtime-six-link-fixed/native-source-snapshots", [])
        verified_sources += 1
    result = json.loads((HERE / "results.json").read_text())
    require(result["source_commit"] == inputs["source_commit"], "source revision differs")
    require(result["binary_sha256"] == inputs["binary_sha256"], "matrix binary differs")
    receipt = checker.check(HERE / "results.json", binary, 8)
    workloads = {("loopback", "echo", 64), ("loopback", "echo", 1024),
                 ("loopback", "bulk", 32768), ("rtt20", "echo", 64),
                 ("rtt20", "bulk", 32768), ("rtt20_loss1", "echo", 64),
                 ("rtt20_loss1", "bulk", 32768)}
    protocols = {"kcp", "kcp_fast", "kcp_turbo", "quic"}
    expected = {(*w, p, protocol) for w in workloads for p in range(1, 9)
                for protocol in protocols}
    actual = {(t["condition"], t["mode"], t["payload"], t["pair"], t["protocol"])
              for t in result["trials"]}
    require(actual == expected and len(result["trials"]) == 224,
            "full three-condition, seven-workload matrix required")
    for t in result["trials"]:
        condition, mode, payload = (t[k] for k in ("condition", "mode", "payload"))
        iterations = (300 if condition == "loopback" else 60) if mode == "echo" else 1
        warmup = (30 if condition == "loopback" else 5) if mode == "echo" else 0
        total = iterations * payload if mode == "echo" else (
            4194304 if condition == "loopback" else 524288)
        for role, r in t["records"].items():
            require((r["protocol"], r["role"], r["mode"], r["payload_bytes"],
                     r["iterations"], r["warmup"], r["total_bytes"]) ==
                    (t["protocol"], role, mode, payload, iterations, warmup, total),
                    "peer identity/workload differs")
            require(min(r["sent_bytes"], r["received_bytes"]) > 0, "missing actual packet traffic")
            require(r["elapsed_ns"] > 0 if role == "client" or mode == "echo"
                    else r["elapsed_ns"] == 0, "wrong timing scope")
    for row in result["summary"]:
        trials = [t for t in result["trials"] if
                  all(t[k] == row[k] for k in ("condition", "mode", "payload", "protocol"))]
        ratios = []
        wire = []
        for t in trials:
            q = next(q for q in result["trials"] if q["protocol"] == "quic" and
                     all(q[k] == t[k] for k in ("condition", "mode", "payload", "pair")))
            metric = lambda r: r["throughput_mib_s"] if row["mode"] == "bulk" else r["records"]["client"]["p50_ns"] / 1e6
            ratios.append(metric(t) / metric(q))
            wire.append(sum(r["sent_bytes"] for r in t["records"].values()) /
                        t["records"]["client"]["total_bytes"])
        for key, value in [("ratio_min", min(ratios)), ("ratio_max", max(ratios)),
                           ("wire_bytes_per_application_byte", statistics.median(wire))]:
            require(abs(row[key] - value) < 1e-9, "summary differs: " + key)
        if row["mode"] == "echo":
            p99 = statistics.median(t["records"]["client"]["p99_ns"] / 1e6 for t in trials)
            require(abs(row["p99_ms"] - p99) < 1e-9, "tail summary differs")
    receipt.update(recorded_source_hashes=len(inputs["source_sha256"]),
                   production_and_driver_source_hashes_verified=verified_sources,
                   full_workload_coverage=True, original_peer_identity_verified=True,
                   summary_wire_and_tail_verified=True, changed_test_only_sources=changed_test_sources)
    (HERE / "verification.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    verify()
