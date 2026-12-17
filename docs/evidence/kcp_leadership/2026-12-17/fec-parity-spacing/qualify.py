"""Run fixed-binary qualification stages serially and preserve every receipt."""
import argparse
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--name", required=True)
parser.add_argument("--stages", nargs="+", required=True)
args = parser.parse_args()
commands = json.loads((ROOT / "commands.json").read_text())
output = ROOT / (args.name + "-receipts.json")
if output.exists():
    raise ValueError("preserve previous qualification receipts")
result = dict(driver_source=Path(__file__).read_text(), stages=[])
environment = {**os.environ, **commands["environment"]}
for stage in args.stages:
    print("START", stage, flush=True)
    with (ROOT / "logs" / (stage + ".log")).open("x") as log:
        trial = subprocess.run(commands[stage], stdout=log, stderr=subprocess.STDOUT, env=environment)
        record = dict(stage=stage, command=commands[stage], exit_code=trial.returncode)
        if stage in commands["checks"]:
            check = subprocess.run(commands["checks"][stage], stdout=log, stderr=subprocess.STDOUT, env=environment)
            record.update(check_command=commands["checks"][stage], check_exit_code=check.returncode)
        for suffix in ["scaling_resources", "bulk_resources"]:
            key = stage.rsplit("_", 1)[0] + "_" + suffix
            if stage.endswith("_" + suffix.split("_")[0]) and key in commands["checks"]:
                path = ROOT / (stage.replace("_", "-") + "-resources.json")
                with path.open("x") as resource:
                    check = subprocess.run(commands["checks"][key], stdout=resource, stderr=log, env=environment)
                record[key + "_exit_code"] = check.returncode
    result["stages"].append(record)
    output.write_text(json.dumps(result, indent=2) + "\n")
    print("END", stage, record, flush=True)
if any(value for record in result["stages"] for key, value in record.items() if key.endswith("exit_code")):
    raise SystemExit(1)
