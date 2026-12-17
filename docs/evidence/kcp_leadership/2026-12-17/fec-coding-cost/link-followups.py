"""Wait for serial scaling followups, then qualify the two unfavorable link rows."""
import argparse
import json
from pathlib import Path
import subprocess


root = Path(__file__).parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--finish-pid", type=int, required=True)
args = parser.parse_args()
output = root / "read-release-link-launch.json"
if output.exists():
    raise ValueError("preserve prior link launch receipt")
result = dict(driver_source=Path(__file__).read_text(), waiting_for_pid=args.finish_pid)
print("WAIT existing supplemental runner", args.finish_pid, flush=True)
wait = subprocess.run(["tail", "--pid=" + str(args.finish_pid), "-n", "0", "-f",
                       "/tmp/netz-kcp-read-release-followups.log"], stdout=subprocess.DEVNULL)
previous = json.loads((root / "read-release-supplemental-receipts.json").read_text())
expected = ["targeted_followups", "critical_resources", "critical_small_resources", "stock_go_resources", "bulk_resources"]
if wait.returncode or [r["stage"] for r in previous["stages"]] != expected or any(r["exit_code"] for r in previous["stages"]):
    raise ValueError("previous serial supplemental qualification did not pass")
command = ["python3", str(root / "qualify.py"), "--name", "read-release-link-followups",
           "--stages", "echo_cpu_followup", "echo_tail_followup"]
print("START sixteen-pair link followups", flush=True)
with (root / "logs/link-followups.log").open("x") as log:
    trial = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT)
result.update(command=command, exit_code=trial.returncode)
output.write_text(json.dumps(result, indent=2) + "\n")
print("END link followups", trial.returncode, flush=True)
raise SystemExit(trial.returncode)
