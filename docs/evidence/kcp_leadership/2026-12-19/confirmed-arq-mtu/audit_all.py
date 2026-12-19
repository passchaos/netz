"""Audit all completed qualification stages from their actual peer log files."""
import json
from pathlib import Path
import subprocess
ROOT = Path(__file__).resolve().parent
REPO = Path(__file__).resolve().parents[5]
commands = json.loads((ROOT / "commands.json").read_text())
records = []
for receipt_path in sorted(ROOT.glob("*-receipts.json")):
    if receipt_path.name in ["postpull-build-receipts.json", "raw-audit-receipts.json"]: continue
    receipt = json.loads(receipt_path.read_text())
    for stage in receipt["stages"]:
        if any(v for k, v in stage.items() if k.endswith("exit_code")):
            raise ValueError("failed stage in " + str(receipt_path))
        name = stage["stage"]
        command = stage["command"]
        result_path = command[command.index("--output") + 1] + "/results.json"
        audit = commands["checks"][name] if name in ["mixed", "mixed_bulk", "precompact_bulk"] else ["python3", str(ROOT / "audit_raw.py"), result_path]
        result = subprocess.run(audit, cwd=REPO, text=True, capture_output=True)
        records.append({"stage": name, "command": audit, "exit_code": result.returncode, "stdout": result.stdout, "stderr": result.stderr})
        if result.returncode: break
output = ROOT / "raw-audit-receipts.json"
output.write_text(json.dumps({"stages": records}, indent=2) + "\n")
if any(r["exit_code"] for r in records): raise SystemExit(1)
print("PASS raw receipt audits for", len(records), "completed stages")
