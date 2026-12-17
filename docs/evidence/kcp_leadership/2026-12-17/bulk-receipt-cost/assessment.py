"""Assess fixed transmission variants without pooling distinct references."""
import argparse
import json
from pathlib import Path

ROOT = Path(__file__).parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--output", required=True)
parser.add_argument("--followup", action="store_true")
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
for path in sorted(ROOT.glob("*/results.json")):
    value = json.loads(path.read_text())
    if value.get("protocol") in {"native_fec_cc", "native_fec_immediate"}:
        result["assessments"].append(assess(path, value["summary"]))
commands = json.loads((ROOT / "commands.json").read_text())
receipt = json.loads((ROOT / "transmission-due-final-receipts.json").read_text())
assert len(receipt["stages"]) == 8
assert not any(value for stage in receipt["stages"] for key, value in stage.items()
               if key.endswith("exit_code"))
main = [json.loads((ROOT / stage.replace("_", "-") / "results.json").read_text())
        for stage in commands["final_stages"]]
assert not any(value["failures"] for value in main)
result["main_transfers"] = sum(len(value["trials"]) for value in main)
assert result["main_transfers"] == 1584
result["intermediate_transfers"] = json.loads((ROOT / "fields-only-assessment.json").read_text())["completed_transfers"]
assert result["intermediate_transfers"] == 288
result["diagnostic_transfers"] = 0
for name in ["profile-receipts.json", "fields-profile-receipts.json", "due-profile-receipts.json"]:
    value = json.loads((ROOT / name).read_text())
    assert not value["failures"] and len(value["trials"]) == 8
    result["diagnostic_transfers"] += len(value["trials"])
result["followup_transfers"] = 0
if args.followup:
    receipt = json.loads((ROOT / "transmission-due-followup-receipts.json").read_text())
    assert not any(value for stage in receipt["stages"] for key, value in stage.items()
                   if key.endswith("exit_code"))
    for path in ROOT.glob("follow-*/results.json"):
        value = json.loads(path.read_text())
        assert not value["failures"]
        result["followup_transfers"] += len(value["trials"])
    assert result["followup_transfers"] == 544
with (ROOT / args.output).open("x") as output:
    output.write(json.dumps(result, indent=2) + "\n")
for value in result["assessments"]:
    print(Path(value["source"]).name, value["counts"])
