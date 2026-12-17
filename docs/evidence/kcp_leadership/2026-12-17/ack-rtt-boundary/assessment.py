"""Assess every checked paired metric, retaining initial and follow-up rows."""
import argparse
import json
from pathlib import Path

ROOT = Path(__file__).parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--output", required=True)
args = parser.parse_args()


def classify(metric):
    low, high = metric["ci95"]
    return "win" if low > 1 else "loss" if high < 1 else "crossing"


def assess(path, rows):
    counts, unfavorable, records = {}, [], []
    for row in rows:
        identity = {key: value for key, value in row.items()
                    if key != "metrics" and not isinstance(value, dict)}
        metrics = row.get("metrics") or {
            key: value for key, value in row.items()
            if isinstance(value, dict) and "ci95" in value}
        for name, metric in metrics.items():
            outcome = classify(metric)
            counts.setdefault(name, {"win": 0, "loss": 0, "crossing": 0})[outcome] += 1
            record = {"row": identity, "metric": name, "outcome": outcome, **metric}
            records.append(record)
            ratio = metric.get("ratio", metric.get("baseline_over_candidate"))
            if ratio < 1:
                unfavorable.append(record)
    return {"source": str(path), "rows": len(rows), "counts": counts,
            "all_paired_metrics": records, "all_unfavorable_medians": unfavorable}


result = {"original_goal": "active", "industry_leadership_proven": False,
          "all_resources_without_regression_proven": False,
          "ratio_direction": "above one favors candidate",
          "initial_and_followup_samples_are_not_pooled": True, "assessments": []}
for path in sorted(ROOT.glob("*-resources.json")):
    value = json.loads(path.read_text())
    result["assessments"].append(assess(path, value["rows"]))
for path in sorted(ROOT.glob("*/results.json")):
    value = json.loads(path.read_text())
    if value.get("protocol") in {"native_fec_cc", "native_fec_immediate"}:
        result["assessments"].append(assess(path, value["summary"]))
receipts = json.loads((ROOT / "ack-rtt-authenticated-final-receipts.json").read_text())
assert len(receipts["stages"]) == 6
assert not any(value for stage in receipts["stages"] for key, value in stage.items()
               if key.endswith("exit_code"))
result["main_completed_transfers"] = sum(
    len(json.loads((ROOT / name / "results.json").read_text())["trials"])
    for name in ["final-critical-scaling", "full-scaling", "go-scaling", "echo", "stock-go", "bulk"])
assert result["main_completed_transfers"] == 1392
result["followup_completed_transfers"] = sum(
    len(json.loads(path.read_text())["trials"]) for path in ROOT.glob("follow-*/results.json"))
followup = json.loads((ROOT / "ack-rtt-authenticated-followup-receipts.json").read_text())
assert len(followup["stages"]) == 9 and result["followup_completed_transfers"] == 480
assert not any(value for stage in followup["stages"] for key, value in stage.items()
               if key.endswith("exit_code"))
assert not any(json.loads(path.read_text())["failures"]
               for path in ROOT.glob("*/results.json"))
result["all_main_and_followup_receipts_pass"] = True
result["assessment_source"] = Path(__file__).read_text()
with (ROOT / args.output).open("x") as output:
    output.write(json.dumps(result, indent=2) + "\n")
for value in result["assessments"]:
    print(value["source"], value["counts"])
