"""Recompute paired production service costs from independently checked trials."""
import argparse
import importlib.util
import json
import math
from pathlib import Path
import random
import statistics


def interval(values):
    if not values or any(not math.isfinite(v) or v <= 0 for v in values):
        raise ValueError("invalid paired metric")
    rng = random.Random(93173)
    boot = sorted(statistics.median(rng.choices(values, k=len(values))) for _ in range(5000))
    return dict(ratio=statistics.median(values), wins=sum(v > 1 for v in values),
                ci95=[boot[124], boot[4874]])


def metrics(trial):
    resources = trial["resources"]
    if set(resources) != {"client", "server"} or any(r["exit_code"] for r in resources.values()):
        raise ValueError("incomplete process resources")
    if any(not r["rss_samples"] or not r["process_peak_rss_kib"] for r in resources.values()):
        raise ValueError("executable-specific RSS required")
    client = trial["records"]["client"]
    values = dict(cpu_s=sum(r["user_s"] + r["system_s"] for r in resources.values()),
                  rss_kib=sum(r["process_peak_rss_kib"] for r in resources.values()),
                  wire_bytes_per_application_byte=sum(r["sent_bytes"] for r in trial["records"].values()) / client["total_bytes"])
    if trial["mode"] == "bulk":
        values["throughput_mib_s"] = trial["throughput_mib_s"]
    else:
        values.update(p50_ms=client["p50_ns"] / 1e6, p99_ms=client["p99_ns"] / 1e6)
    return values


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("result", type=Path)
    args = parser.parse_args()
    r = json.loads(args.result.read_text())
    if r["failures"] or r["requested_pairs"] < 8:
        raise ValueError("complete eight-pair matrix required")
    root = next(p for p in Path(__file__).resolve().parents if (p / "build.zig").exists())
    spec = importlib.util.spec_from_file_location("production_run", root / "tools/interop/kcp/production/run.py")
    production = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(production)
    if production.summarize(r["trials"]) != r["summary"]:
        raise ValueError("primary summary mismatch")
    keys = ["condition", "mode", "payload", "fec", "congestion"]
    rows = []
    for original in r["summary"]:
        identity = tuple(original[k] for k in keys)
        selected = {label: {} for label in ["netz", "kcp-go"]}
        for trial in r["trials"]:
            if tuple(trial[k] for k in keys) != identity:
                continue
            group = selected[trial["implementation"]]
            if trial["pair"] in group:
                raise ValueError("duplicate paired trial")
            group[trial["pair"]] = metrics(trial)
        pairs = list(range(1, r["requested_pairs"] + 1))
        if any(sorted(group) != pairs for group in selected.values()):
            raise ValueError("incomplete paired resource coverage")
        row = {k: original[k] for k in keys} | dict(metrics={})
        for name in selected["netz"][1]:
            native = [selected["netz"][p][name] for p in pairs]
            reference = [selected["kcp-go"][p][name] for p in pairs]
            values = [n / g if name == "throughput_mib_s" else g / n for n, g in zip(native, reference)]
            row["metrics"][name] = interval(values) | dict(reference_median=statistics.median(reference),
                                                         candidate_median=statistics.median(native))
        primary = row["metrics"]["throughput_mib_s" if original["mode"] == "bulk" else "p50_ms"]
        if (primary["ratio"], primary["wins"], primary["ci95"]) != (
                original["paired_speedup"], original["wins"], original["bootstrap_median_ci95"]):
            raise ValueError("primary metric differs from independently checked result")
        rows.append(row)
    print(json.dumps(dict(result=str(args.result), pairs=r["requested_pairs"],
                          ratio_direction="netz/Go throughput; Go/netz for lower-is-better costs",
                          resource_scope="process lifetime CPU and executable-verified peak RSS; setup and close included",
                          rows=rows), indent=2))


if __name__ == "__main__":
    main()
