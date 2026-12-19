"""Retain sixteen-pair followups for significant timing and CPU primary costs."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[4]
TOOLS = REPO / "tools/interop/kcp"
RAW = ROOT.parent / "once-capacity/audit_raw.py"
SCALING_RESOURCES = ROOT.parents[1] / "2026-12-16/instance-wake-boundary/paired_resources.py"
GO_RESOURCES = ROOT.parents[1] / "2026-12-17/fec-coding-cost/stock-go-resources.py"


def stages(group):
    if group in ("default", "policy"):
        cases = [(1, 64, "on", ["native_shared", "native_isolated"]),
                 (8, 64, "on", ["native_isolated"]),
                 (256, 1024, "off", ["native_isolated"])] if group == "default" else [
                     (1, 64, "off", ["native_isolated"]),
                     (1, 64, "on", ["native_shared"]),
                     (64, 64, "off", ["native_isolated"]),
                     (64, 1024, "off", ["native_isolated"]),
                     (256, 64, "on", ["native_shared"])]
        cpus = ["1", "2"] if group == "default" else ["7", "8"]
        for count, payload, fec, shapes in cases:
            name = f"{group}-followup-n{count}-p{payload}-fec{fec}"
            command = [sys.executable, str(TOOLS / "scaling/compare_native.py"),
                       str(REPO / "zig-out/bin/netz-kcp-startup-baseline-scaling"),
                       str(REPO / "zig-out/bin/netz-kcp-startup-candidate-scaling"),
                       "--pairs", "16", "--iterations", "100", "--counts", str(count),
                       "--payloads", str(payload), "--fec", fec, "--shapes", *shapes,
                       "--cpus", *cpus, "--output", str(ROOT / name)]
            yield name, command, TOOLS / "scaling/check_native.py", SCALING_RESOURCES
    else:
        condition = "rtt20" if group == "go64" else "rtt20_rate10"
        threshold = "64" if group == "go64" else "128"
        name = f"go-10-{threshold}-followup-{condition}-echo"
        command = [sys.executable, str(TOOLS / "production/run.py"),
                   str(REPO / "zig-out/bin/netz-kcp-startup-candidate-production"),
                   str(REPO / "zig-out/bin/kcp-go-production-baseline"),
                   "--native-startup", "10", threshold, "--pairs", "16", "--conditions", condition,
                   "--cases", "echo", "--fec", "off", "--congestion", "on", "--cpus", "4", "5", "6",
                   "--output", str(ROOT / name)]
        yield name, command, TOOLS / "production/check.py", GO_RESOURCES


def main(group):
    environment = os.environ.copy()
    for name in ("NETZ_KCP_INITIAL_CWND", "NETZ_KCP_INITIAL_SSTHRESH"):
        environment.pop(name, None)
    if group == "policy":
        environment.update(NETZ_KCP_INITIAL_CWND="10", NETZ_KCP_INITIAL_SSTHRESH="128")
    records = []
    receipt = ROOT / f"{group}-followup-receipts.json"
    if receipt.exists():
        raise ValueError("followup group already launched")
    for name, command, checker, resources in stages(group):
        row = {"stage": name, "command": command, "startup_environment": {
            k: environment[k] for k in ("NETZ_KCP_INITIAL_CWND", "NETZ_KCP_INITIAL_SSTHRESH") if k in environment}}
        with (ROOT / f"{name}-driver.log").open("w") as log:
            row["driver_exit_code"] = subprocess.run(command, cwd=REPO, env=environment,
                                                      stdout=log, stderr=subprocess.STDOUT).returncode
        path = ROOT / name / "results.json"
        if path.exists():
            for label, action, suffix in [
                    ("checker", [sys.executable, str(checker), str(path), "--qualification"], "check.log"),
                    ("raw_audit", [sys.executable, str(RAW), str(path)], "raw.log"),
                    ("resources", [sys.executable, str(resources), str(path)], "resources.json")]:
                with (ROOT / f"{name}-{suffix}").open("w") as log:
                    row[label + "_exit_code"] = subprocess.run(action, cwd=REPO, stdout=log,
                                                               stderr=subprocess.STDOUT).returncode
                row[label + "_command"] = action
        records.append(row)
        receipt.write_text(json.dumps({"group": group, "scope": "targeted sixteen-pair followup; primary full matrices remain retained",
                                       "stages": records}, indent=2) + "\n")
        print(name, {k: v for k, v in row.items() if k.endswith("exit_code")}, flush=True)
    if any(v for row in records for k, v in row.items() if k.endswith("exit_code")):
        raise SystemExit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("group", choices=["default", "policy", "go64", "go128"])
    main(parser.parse_args().group)
