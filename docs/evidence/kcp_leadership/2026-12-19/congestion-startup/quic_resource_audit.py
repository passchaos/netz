"""Independently recompute every QUIC paired resource metric from raw receipts."""
import argparse
import json
import math
from pathlib import Path
import random
import statistics


def metrics(trial, root):
    for role, expected in trial["records"].items():
        name = "-".join(str(trial[k]) for k in ("condition", "mode", "payload"))
        log = root / f'{name}-r{trial["pair"]}-{trial["protocol"]}-{role}.log'
        raw = [json.loads(line) for line in log.read_text().splitlines()
               if line.startswith('{"protocol":')]
        if raw != [expected]:
            raise ValueError("raw transfer receipt differs: " + str(log))
    resources = trial["resources"]
    if set(resources) != {"client", "server"} or any(
            r["exit_code"] != 0 or r["rss_samples"] <= 0 or r["process_peak_rss_kib"] <= 0
            for r in resources.values()):
        raise ValueError("incomplete process resources")
    client = trial["records"]["client"]
    values = {
        "cpu_s": sum(r["user_s"] + r["system_s"] for r in resources.values()),
        "rss_kib": sum(r["process_peak_rss_kib"] for r in resources.values()),
        "wire_bytes_per_application_byte": sum(r["sent_bytes"] for r in trial["records"].values()) / client["total_bytes"],
    }
    if trial["mode"] == "bulk":
        values["throughput_mib_s"] = client["total_bytes"] * 1e9 / client["elapsed_ns"] / 1048576
    else:
        values.update(p50_ms=client["p50_ns"] / 1e6, p99_ms=client["p99_ns"] / 1e6)
    if any(not math.isfinite(v) or v <= 0 for v in values.values()):
        raise ValueError("invalid resource metric")
    return values


def audit(path):
    result = json.loads(path.read_text())
    if result["failures"] or result["pairs"] < 8 or result["quick"]:
        raise ValueError("complete qualified matrix required")
    keys = ("condition", "mode", "payload", "protocol")
    observations = {}
    for trial in result["trials"]:
        key = tuple(trial[k] for k in keys)
        group = observations.setdefault(key, {})
        if trial["pair"] in group:
            raise ValueError("duplicate paired transfer")
        group[trial["pair"]] = metrics(trial, path.parent)
    expected_rows = {k for k in observations if k[-1] != "quic"}
    if expected_rows != {tuple(row[k] for k in keys) for row in result["summary"]}:
        raise ValueError("resource summary coverage differs")
    rows = []
    pairs = list(range(1, result["pairs"] + 1))
    for original in result["summary"]:
        key = tuple(original[k] for k in keys)
        native, reference = observations[key], observations[(*key[:-1], "quic")]
        if sorted(native) != pairs or sorted(reference) != pairs:
            raise ValueError("incomplete resource pair")
        row = {k: original[k] for k in keys} | {"metrics": {}}
        for name in native[1]:
            ratios = [native[p][name] / reference[p][name] if name == "throughput_mib_s"
                      else reference[p][name] / native[p][name] for p in pairs]
            rng = random.Random(93173)
            boot = sorted(statistics.median(rng.choices(ratios, k=len(pairs))) for _ in range(5000))
            computed = {
                "ratio": statistics.median(ratios), "wins": sum(v > 1 for v in ratios),
                "ci95": [boot[124], boot[4874]],
                "reference_median": statistics.median(reference[p][name] for p in pairs),
                "candidate_median": statistics.median(native[p][name] for p in pairs),
            }
            saved = original["metrics"][name]
            if (computed["ratio"], computed["wins"], computed["ci95"], ratios,
                    computed["reference_median"], computed["candidate_median"]) != (
                    saved["paired_speedup"], saved["wins"], saved["ci95"], saved["paired_ratios"],
                    saved["quic_median"], saved["native_median"]):
                raise ValueError("independent metric differs: " + str(key) + " " + name)
            row["metrics"][name] = computed
        rows.append(row)
    return {"result": str(path), "pairs": result["pairs"],
            "verified_transfers": len(result["trials"]), "raw_peer_receipts": 2 * len(result["trials"]),
            "ratio_direction": "native/QUIC throughput; QUIC/native for lower-is-better costs",
            "resource_scope": "process lifetime CPU and executable-verified peak RSS; setup and close included",
            "rows": rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("result", type=Path)
    args = parser.parse_args()
    print(json.dumps(audit(args.result), indent=2))
