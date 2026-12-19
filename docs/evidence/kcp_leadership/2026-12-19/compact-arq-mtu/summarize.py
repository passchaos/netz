"""Index qualified primary/followup metrics without suppressing adverse rows."""
import json
from pathlib import Path
ROOT = Path(__file__).resolve().parent
reports = {}
for path in sorted(ROOT.glob("*-resources.json")):
    if path.stat().st_size == 0:
        continue
    r = json.loads(path.read_text())
    counts = {}
    adverse = []
    for row in r["rows"]:
        identity = {k: v for k, v in row.items() if k != "metrics"}
        for name, value in row["metrics"].items():
            status = "win" if value["ci95"][0] > 1 else "loss" if value["ci95"][1] < 1 else "crossing"
            counts.setdefault(name, {"win": 0, "loss": 0, "crossing": 0})[status] += 1
            if status == "loss":
                adverse.append({"row": identity, "metric": name, **value})
    reports[path.stem] = {"counts": counts, "adverse": adverse}
for path in sorted(ROOT.glob("echo*/results.json")):
    r = json.loads(path.read_text())
    counts = {}; adverse = []
    for row in r["summary"]:
        for name in ["p50_ns", "p99_ns", "elapsed_ns", "cpu_s", "rss_kib", "sent_bytes"]:
            value = row[name]
            status = "win" if value["ci95"][0] > 1 else "loss" if value["ci95"][1] < 1 else "crossing"
            counts.setdefault(name, {"win": 0, "loss": 0, "crossing": 0})[status] += 1
            if status == "loss":
                adverse.append({"condition": row["condition"], "payload": row["payload"], "metric": name, **value})
    reports[path.parent.name] = {"counts": counts, "adverse": adverse}
stages = []
for path in sorted(ROOT.glob("*-receipts.json")):
    if path.name in ["postpull-build-receipts.json", "raw-audit-receipts.json"]: continue
    r = json.loads(path.read_text()); stages.extend(r["stages"])
completed = []
for stage in stages:
    if any(v for k, v in stage.items() if k.endswith("exit_code")):
        continue
    command = stage["command"]
    directory = Path(command[command.index("--output") + 1])
    r = json.loads((directory / "results.json").read_text())
    completed.append({"stage": stage["stage"], "transfers": len(r["trials"]), "failures": r["failures"]})
result = {"stages": completed, "total_verified_transfers": sum(s["transfers"] for s in completed), "metric_reports": reports}
(ROOT / "summary.json").write_text(json.dumps(result, indent=2) + "\n")
print("Verified transfers:", result["total_verified_transfers"])
for name, report in reports.items():
    print(name, report["counts"])
