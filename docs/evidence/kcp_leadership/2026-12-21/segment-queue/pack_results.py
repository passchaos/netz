#!/usr/bin/env python3
"""Archive complete queue experiments without dropping any slow trial."""
import argparse
import hashlib
import json
from pathlib import Path
import tarfile

MATRICES = ("baseline-core", "candidate-core", "native-production", "native-scaling",
            "tail-repeat", "scaling-repeat", "go-production", "go-scaling-fixed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    rows = []
    for name in MATRICES:
        directory = args.root / name
        result = json.loads((directory / "results.json").read_text())
        assert not result.get("failures"), name
        assert not (directory / "results.partial.json").exists(), name
        files = sorted(p for p in directory.rglob("*") if p.is_file())
        rows.append({"matrix": name, "trials": len(result["trials"]),
                     "summary_rows": len(result["summary"]),
                     "files": {str(p.relative_to(args.root)):
                               hashlib.sha256(p.read_bytes()).hexdigest() for p in files}})
    archive = args.output / "raw-results.tar.gz"
    with tarfile.open(archive, "w:gz") as stream:
        for name in MATRICES:
            stream.add(args.root / name, arcname="segment-queue/" + name)
    receipt = {"sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
               "bytes": archive.stat().st_size,
               "total_transfers": sum(row["trials"] for row in rows), "matrices": rows}
    (args.output / "archive.json").write_text(json.dumps(receipt, indent=2) + "\n")
    print("PASS", receipt["total_transfers"], "retained transfers; archive", receipt["sha256"])


if __name__ == "__main__":
    main()
