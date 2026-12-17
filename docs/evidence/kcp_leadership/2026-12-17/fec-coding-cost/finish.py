"""Wait for the existing qualification, then run its justified followups serially."""
import argparse
import json
import os
from pathlib import Path
import subprocess


root = Path(__file__).parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--runner-pid", type=int, required=True)
args = parser.parse_args()
receipt_path = root / "read-release-supplemental-receipts.json"
if receipt_path.exists():
    raise ValueError("preserve prior supplemental receipts")
commands = json.loads((root / "commands.json").read_text())
environment = {**os.environ, **commands["environment"]}
result = dict(driver_source=Path(__file__).read_text(), waiting_for_runner_pid=args.runner_pid, stages=[])
print("WAIT existing qualification", args.runner_pid, flush=True)
wait = subprocess.run(["tail", "--pid=" + str(args.runner_pid), "-n", "0", "-f", "/tmp/netz-kcp-read-release-full.log"],
                      stdout=subprocess.DEVNULL)
original = json.loads((root / "read-release-full-receipts.json").read_text())
expected = ["critical_small_scaling", "full_scaling", "go_scaling", "echo", "stock_go", "bulk"]
if wait.returncode or [r["stage"] for r in original["stages"]] != expected:
    raise ValueError("existing qualification did not finish all six stages")
if any(v for r in original["stages"] for k, v in r.items() if k.endswith("exit_code")):
    raise ValueError("existing qualification has failed receipts")
print("START targeted sixteen-pair followups", flush=True)
with (root / "logs/followups.log").open("x") as log:
    command = ["python3", str(root / "qualify.py"), "--name", "read-release-followups",
               "--stages", "tail_shared_scaling", "tail_isolated_scaling"]
    trial = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, env=environment)
    result["stages"].append(dict(stage="targeted_followups", command=command, exit_code=trial.returncode))
receipt_path.write_text(json.dumps(result, indent=2) + "\n")
allowed = sorted(os.sched_getaffinity(0))
os.sched_setaffinity(0, {allowed[0]})
checks = [
    ("critical_resources", ["python3", "docs/evidence/kcp_leadership/2026-12-16/instance-wake-boundary/paired_resources.py",
                            str(root / "critical-scaling/results.json")]),
    ("critical_small_resources", ["python3", "docs/evidence/kcp_leadership/2026-12-16/instance-wake-boundary/paired_resources.py",
                                  str(root / "critical-small-scaling/results.json")]),
    ("stock_go_resources", ["python3", str(root / "stock-go-resources.py"), str(root / "stock-go/results.json")]),
    ("bulk_resources", commands["checks"]["bulk_resources"]),
]
for name, command in checks:
    print("START", name, flush=True)
    with (root / (name.replace("_", "-") + ".json")).open("x") as output:
        with (root / "logs" / (name + ".log")).open("x") as log:
            check = subprocess.run(command, stdout=output, stderr=log, env=environment)
    result["stages"].append(dict(stage=name, command=command, exit_code=check.returncode))
    receipt_path.write_text(json.dumps(result, indent=2) + "\n")
    print("END", name, check.returncode, flush=True)
if any(r["exit_code"] for r in result["stages"]):
    raise SystemExit(1)
