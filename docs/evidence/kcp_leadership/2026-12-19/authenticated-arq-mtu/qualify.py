"""Run fixed qualification stages serially and retain every stage receipt."""
import argparse
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).parent
REPO = Path(__file__).resolve().parents[5]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--name", required=True)
parser.add_argument("--stages", nargs="+", required=True)
args = parser.parse_args()
commands = json.loads((ROOT / "commands.json").read_text())
output = ROOT / (args.name + "-receipts.json")
if output.exists():
    raise ValueError("preserve prior receipts")
result = dict(driver_source=Path(__file__).read_text(), stages=[])
environment = {**os.environ, **commands["environment"]}
(ROOT / "logs").mkdir(exist_ok=True)
for stage in args.stages:
    print("START", stage, flush=True)
    with (ROOT / "logs" / (stage + ".log")).open("x") as log:
        trial = subprocess.run(commands["commands"][stage], cwd=REPO, stdout=log, stderr=subprocess.STDOUT, env=environment)
        record = dict(stage=stage, command=commands["commands"][stage], exit_code=trial.returncode)
        check = subprocess.run(commands["checks"][stage], cwd=REPO, stdout=log, stderr=subprocess.STDOUT, env=environment)
        record.update(check_command=commands["checks"][stage], check_exit_code=check.returncode)
        resource_key = stage + "_resources"
        if resource_key in commands["checks"]:
            path = ROOT / (stage.replace("_", "-") + "-resources.json")
            with path.open("x") as resource:
                check = subprocess.run(commands["checks"][resource_key], cwd=REPO, stdout=resource, stderr=log, env=environment)
            record.update(resource_command=commands["checks"][resource_key], resource_exit_code=check.returncode)
    result["stages"].append(record)
    output.write_text(json.dumps(result, indent=2) + "\n")
    print("END", stage, record, flush=True)
if any(value for record in result["stages"] for key, value in record.items() if key.endswith("exit_code")):
    raise SystemExit(1)
