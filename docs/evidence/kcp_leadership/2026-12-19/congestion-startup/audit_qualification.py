"""Reverify all seventeen retained matrices, raw receipts and resource summaries."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[4]
TOOLS = REPO / "tools/interop/kcp"
RAW = ROOT.parent / "once-capacity/audit_raw.py"


def audit(path):
    result = json.loads(path.read_text())
    if "requested_pairs" in result:
        checker = TOOLS / "production/check.py"
        helper = ROOT.parents[1] / "2026-12-17/fec-coding-cost/stock-go-resources.py"
    elif "native_security" in result:
        checker = TOOLS / "production/quic/check.py"
        helper = ROOT / "quic_resource_audit.py"
    elif "counts" in result:
        checker = TOOLS / "scaling/check_native.py"
        helper = ROOT.parents[1] / "2026-12-16/instance-wake-boundary/paired_resources.py"
    else:
        checker = TOOLS / "production/check_native.py"
        helper = ROOT.parents[1] / "2026-12-17/fec-link-control/bulk-resources.py"
    check = [sys.executable, str(checker), str(path)]
    if checker.name == "check.py" and "quic" not in checker.parts or "scaling" in checker.parts:
        check.append("--qualification")
    row = {"stage": path.parent.name, "result_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
           "transfers": len(result["trials"]), "raw_peer_receipts": 2 * len(result["trials"]),
           "failures": len(result["failures"]), "checks": []}
    for label, command in [("checker", check), ("raw_receipts", [sys.executable, str(RAW), str(path)]),
                           ("resources", [sys.executable, str(helper), str(path)])]:
        run = subprocess.run(command, cwd=REPO, text=True, capture_output=True)
        record = {"label": label, "command": command, "exit_code": run.returncode,
                  "tool_sha256": hashlib.sha256(Path(command[1]).read_bytes()).hexdigest(),
                  "stderr": run.stderr}
        if label == "resources" and run.returncode == 0:
            computed = json.loads(run.stdout)
            saved = json.loads((ROOT / (path.parent.name + "-resources.json")).read_text())
            if (computed["pairs"], computed["rows"]) != (saved["pairs"], saved["rows"]):
                raise ValueError("saved resource summary differs: " + str(path))
            record["verified_resource_rows"] = len(computed["rows"])
        else:
            record["stdout"] = run.stdout
        row["checks"].append(record)
    return row


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    paths = sorted(ROOT.glob("*/results.json"))
    if len(paths) != 17:
        raise ValueError("expected seven complete primary and ten followup stages")
    with ThreadPoolExecutor(max_workers=4) as executor:
        rows = list(executor.map(audit, paths))
    report = {"source_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip(),
              "stages": rows, "verified_transfers": sum(r["transfers"] for r in rows),
              "raw_peer_receipts": sum(r["raw_peer_receipts"] for r in rows),
              "scope": "Seven full primary matrices plus ten explicit targeted sixteen-pair followups; every original sample retained"}
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    if any(r["failures"] or any(c["exit_code"] for c in r["checks"]) for r in rows):
        raise SystemExit(1)
    print("PASS", len(rows), "stages,", report["verified_transfers"], "transfers,", report["raw_peer_receipts"], "raw peer receipts")
