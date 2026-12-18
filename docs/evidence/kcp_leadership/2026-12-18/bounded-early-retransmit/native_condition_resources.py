"""Recompute impaired bulk throughput, CPU, RSS and wire against fixed native baseline."""
import argparse
import importlib.util
import json
from pathlib import Path
import statistics
ROOT = Path(__file__).resolve().parents[5]
spec = importlib.util.spec_from_file_location("production_costs", ROOT / "docs/evidence/kcp_leadership/2026-12-17/fec-coding-cost/stock-go-resources.py")
costs = importlib.util.module_from_spec(spec); spec.loader.exec_module(costs)
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("result", type=Path)
args = parser.parse_args()
r = json.loads(args.result.read_text())
if r["failures"] or r["pairs"] < 16: raise ValueError("complete sixteen-pair matrix required")
rows = []
for original in r["summary"]:
    selected = {label: {} for label in ["baseline", "candidate"]}
    for trial in r["trials"]:
        if trial["condition"] != original["condition"]: continue
        group = selected[trial["version"]]
        if trial["pair"] in group: raise ValueError("duplicate paired trial")
        group[trial["pair"]] = costs.metrics(trial)
    pairs = list(range(1, r["pairs"] + 1))
    if any(sorted(group) != pairs for group in selected.values()): raise ValueError("missing paired trial")
    row = {"condition": original["condition"], "metrics": {}}
    for name in selected["candidate"][1]:
        a = [selected["baseline"][p][name] for p in pairs]; b = [selected["candidate"][p][name] for p in pairs]
        ratios = [y / x if name == "throughput_mib_s" else x / y for x, y in zip(a, b)]
        row["metrics"][name] = costs.interval(ratios) | {"reference_median": statistics.median(a), "candidate_median": statistics.median(b)}
    m = row["metrics"]["throughput_mib_s"]
    if (m["ratio"], m["wins"], m["ci95"]) != (original["paired_speedup"], original["wins"], original["bootstrap_median_ci95"]): raise ValueError("throughput summary mismatch")
    rows.append(row)
print(json.dumps({"result": str(args.result), "pairs": r["pairs"], "ratio_direction": "candidate/baseline throughput; baseline/candidate costs", "rows": rows}, indent=2))
