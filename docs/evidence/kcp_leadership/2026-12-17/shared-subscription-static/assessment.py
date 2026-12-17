"""Assess fixed direct-wait qualification without pooling distinct references."""
import argparse
import json
from pathlib import Path

ROOT = Path(__file__).parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--output", required=True)
args = parser.parse_args()


def assess(path, rows):
    counts, records = {}, []
    for row in rows:
        identity = {key: value for key, value in row.items()
                    if key != "metrics" and not isinstance(value, dict)}
        metrics = row.get("metrics") or {key: value for key, value in row.items()
                                        if isinstance(value, dict) and "ci95" in value}
        for name, value in metrics.items():
            low, high = value["ci95"]
            outcome = "win" if low > 1 else "loss" if high < 1 else "crossing"
            counts.setdefault(name, {"win": 0, "loss": 0, "crossing": 0})[outcome] += 1
            records.append({"row": identity, "metric": name, "outcome": outcome, **value})
    return {"source": str(path), "rows": len(rows), "counts": counts, "all_metrics": records}


result = {"original_goal": "active", "industry_leadership_proven": False,
          "strict_all_resource_improvement_proven": False,
          "distinct_references_and_followups_are_not_pooled": True,
          "assessment_source": Path(__file__).read_text(), "assessments": []}
for path in sorted(ROOT.glob("*-resources.json")):
    result["assessments"].append(assess(path, json.loads(path.read_text())["rows"]))
# Echo results carry paired lower-is-better ratios directly in the summary.
echo = json.loads((ROOT / "echo/results.json").read_text())
echo_rows = []
for row in echo["summary"]:
    metrics = {}
    for name in ["p50_ns", "p99_ns", "elapsed_ns", "cpu_s", "rss_kib", "sent_bytes"]:
        value = row[name]
        metrics[name] = {"ratio": value["baseline_over_candidate"],
                         "ci95": value["ci95"],
                         "reference_median": value["baseline"],
                         "candidate_median": value["candidate"]}
    echo_rows.append({"condition": row["condition"], "payload": row["payload"],
                      "fec": row["fec"], "pairs": row["pairs"], "metrics": metrics})
result["assessments"].append(assess(ROOT / "echo/results.json", echo_rows))
commands = json.loads((ROOT / "commands.json").read_text())
receipt = json.loads((ROOT / "final-receipts.json").read_text())
assert [stage["stage"] for stage in receipt["stages"]] == commands["stages"]
assert not any(value for stage in receipt["stages"] for key, value in stage.items()
               if key.endswith("exit_code"))
main = [json.loads((ROOT / stage.replace("_", "-") / "results.json").read_text())
        for stage in commands["stages"]]
assert not any(value["failures"] for value in main)
result["main_transfers"] = sum(len(value["trials"]) for value in main)
result["intermediate_transfers"] = 0
for name in ["quick-native", "quick-native-v2", "targeted-native"]:
    path = ROOT / name / "results.json"
    if path.exists():
        value = json.loads(path.read_text())
        assert not value["failures"]
        result["intermediate_transfers"] += len(value["trials"])
result["followup_transfers"] = 0
followup_stages = commands.get("followup_stages", [])
if followup_stages:
    followup_receipt = json.loads((ROOT / "followup-receipts.json").read_text())
    assert [stage["stage"] for stage in followup_receipt["stages"]] == followup_stages
    assert not any(value for stage in followup_receipt["stages"] for key, value in stage.items()
                   if key.endswith("exit_code"))
    for stage in followup_stages:
        value = json.loads((ROOT / stage / "results.json").read_text())
        assert not value["failures"]
        result["followup_transfers"] += len(value["trials"])
with (ROOT / args.output).open("x") as output:
    output.write(json.dumps(result, indent=2) + "\n")
for value in result["assessments"]:
    print(Path(value["source"]).name, value["counts"])
print("main transfers", result["main_transfers"], "intermediate", result["intermediate_transfers"], "followup", result["followup_transfers"])
