"""Verify fixed-native impaired bulk followup coverage, receipts and summary."""
import argparse
import importlib.util
import json
import random
import statistics
from pathlib import Path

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
    parser.add_argument("result", type=Path)
    args = parser.parse_args()
    r = json.loads(args.result.read_text())
    protocol = r.get("protocol", "native_fec_cc")
    if protocol not in ["native_fec_cc", "native_cc"]: raise ValueError("invalid protected protocol")
    if r["failures"] or r["pairs"] < 16:
        raise ValueError("complete sixteen-pair followup required")
    expected = {(c, p, v) for c in r["conditions"] for p in range(1, r["pairs"] + 1) for v in ["baseline", "candidate"]}
    actual = {(t["condition"], t["pair"], t["version"]) for t in r["trials"]}
    if actual != expected or len(r["trials"]) != len(expected):
        raise ValueError("incomplete or duplicate native condition coverage")
    for version in ["baseline", "candidate"]:
        entry = r["binaries"][version]
        if entry["sha256"] != entry["source"]["binary_sha256"]:
            raise ValueError("frozen manifest mismatch for " + version)
    checksum = run.udp.expected_checksum("bulk", 1, 32768, 524288, 0)
    for t in r["trials"]:
        if t["protocol"] != protocol or t["mode"] != "bulk" or t["payload"] != 32768:
            raise ValueError("invalid trial identity")
        for role, record in t["records"].items():
            if (record["protocol"], record["role"], record["mode"], record["iterations"], record["warmup"],
                record["payload_bytes"], record["total_bytes"], record["checksum"]) != (
                protocol, role, "bulk", 1, 0, 32768, 524288, checksum):
                raise ValueError("invalid raw receipt")
            if min(record["sent_bytes"], record["received_bytes"]) <= 0:
                raise ValueError("missing transport traffic")
        expected_rate = 524288 * 1e9 / t["records"]["client"]["elapsed_ns"] / 1048576
        if abs(t["throughput_mib_s"] - expected_rate) > 1e-9:
            raise ValueError("throughput mismatch")
    if summary(r["trials"]) != r["summary"]:
        raise ValueError("summary mismatch")
    print(f"PASS {len(actual)} fixed-native impaired bulk transfers and recomputed summary")


if __name__ == "__main__":
    main()
