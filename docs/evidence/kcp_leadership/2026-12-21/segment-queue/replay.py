#!/usr/bin/env python3
"""Replay retained complete queue experiments from their archived raw logs."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[5]
EVIDENCE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("extracted", type=Path, help="extracted segment-queue directory")
    parser.add_argument("--archive-only", action="store_true",
                        help="verify every archived file against already audited original bytes")
    args = parser.parse_args()
    receipt = json.loads((EVIDENCE / "archive.json").read_text())
    total = 0
    for matrix in receipt["matrices"]:
        for name, digest in matrix["files"].items():
            assert hashlib.sha256((args.extracted / name).read_bytes()).hexdigest() == digest, name
        total += len(json.loads((args.extracted / matrix["matrix"] / "results.json").read_text())["trials"])
    assert total == receipt["total_transfers"]
    if not args.archive_only:
        for matrix in receipt["matrices"]:
            name = matrix["matrix"]
            result = args.extracted / name / "results.json"
            if name.endswith("core"):
                checker = "comparison/check.py"
                binary = ROOT / "zig-out/segment-queue" / ("baseline" if name == "baseline-core" else "validated") / "bin/netz-kcp-ikcp-bench"
                parameters = [str(binary), "--min-pairs", "8"]
            elif name == "native-production":
                checker, parameters = "production/check_native.py", []
            elif name in ("native-scaling", "tail-repeat", "scaling-repeat"):
                checker, parameters = "scaling/check_native.py", ["--qualification"]
            elif name == "go-production":
                checker, parameters = "production/check.py", ["--qualification"]
            else:
                checker, parameters = "scaling/check.py", ["--qualification"]
            subprocess.run(["python3", "-B", str(ROOT / "tools/interop/kcp" / checker),
                            str(result), *parameters], cwd=ROOT, check=True)
    print("PASS", total, "retained complete transfers and every archived file hash")


if __name__ == "__main__":
    main()
