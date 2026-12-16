"""Recompute ordinary native bulk CPU, GNU time RSS and wire intervals."""
import argparse
import json
import math
from pathlib import Path
import random
import statistics

def interval(values):
    if any(not math.isfinite(v) or v <= 0 for v in values):
        raise ValueError("invalid paired metric")
    rng = random.Random(93173)
    samples = sorted(statistics.median(rng.choices(values, k=len(values))) for _ in range(5000))
    return dict(ratio=statistics.median(values), wins=sum(v > 1 for v in values), ci95=[samples[124], samples[4874]])

def metrics(trial):
    resources = trial["resources"]
    if set(resources) != {"client", "server"} or any(r["exit_code"] for r in resources.values()):
        raise ValueError("incomplete process resources")
    return dict(throughput_mib_s=trial["throughput_mib_s"],
                cpu_s=sum(r["user_s"] + r["system_s"] for r in resources.values()),
                gnu_time_rss_kib=sum(r["max_rss_kib"] for r in resources.values()),
                wire_bytes_per_application_byte=sum(r["sent_bytes"] for r in trial["records"].values()) / trial["records"]["client"]["total_bytes"])

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("result", type=Path)
args = parser.parse_args()
r = json.loads(args.result.read_text())
if r["failures"] or r["pairs"] < 8 or len(r["trials"]) != r["pairs"] * 8:
    raise ValueError("complete four-mode eight-pair matrix required")
rows = []
for original in r["summary"]:
    selected = {label: {} for label in ["baseline", "candidate"]}
    for trial in r["trials"]:
        if trial["protocol"] != original["protocol"]:
            continue
        group = selected[trial["version"]]
        if trial["pair"] in group:
            raise ValueError("duplicate paired trial")
        group[trial["pair"]] = metrics(trial)
    pairs = list(range(1, r["pairs"] + 1))
    if any(sorted(group) != pairs for group in selected.values()):
        raise ValueError("incomplete paired coverage")
    row = dict(protocol=original["protocol"], metrics={})
    for name in selected["baseline"][1]:
        baseline = [selected["baseline"][p][name] for p in pairs]
        candidate = [selected["candidate"][p][name] for p in pairs]
        values = [c / b if name == "throughput_mib_s" else b / c for b, c in zip(baseline, candidate)]
        row["metrics"][name] = interval(values) | dict(baseline_median=statistics.median(baseline), candidate_median=statistics.median(candidate))
    t = row["metrics"]["throughput_mib_s"]
    if (t["ratio"], t["wins"], t["ci95"]) != (original["paired_speedup"], original["wins"], original["bootstrap_median_ci95"]):
        raise ValueError("throughput differs from independently checked result")
    rows.append(row)
print(json.dumps(dict(result=str(args.result), pairs=r["pairs"],
                      ratio_direction="candidate/baseline throughput; baseline/candidate lower-is-better costs",
                      resource_scope="process lifetime CPU and GNU time maximum RSS; RSS is not executable-sampled",
                      rows=rows), indent=2))
