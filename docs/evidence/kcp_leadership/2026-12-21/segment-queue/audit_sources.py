#!/usr/bin/env python3
"""Check immutable images and reconstruct every recorded runtime source."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check(manifest, repo):
    data = json.loads(manifest.read_text())
    binary = Path(data["binary_path"])
    assert sha(binary.read_bytes()) == data["binary_sha256"], binary
    with tempfile.TemporaryDirectory() as directory:
        tree = Path(directory)
        for name in data["runtime_sources"]:
            original = subprocess.run(
                ["git", "show", data["source_commit"] + ":" + name],
                cwd=repo, capture_output=True)
            if original.returncode == 0:
                destination = tree / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(original.stdout)
        if data["runtime_patch"]:
            subprocess.run(["git", "apply", "--whitespace=nowarn", "-"], cwd=tree,
                           input=data["runtime_patch"].encode(), check=True,
                           capture_output=True)
        for name, content in data["new_sources"].items():
            destination = tree / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(content)
        for name, digest in data["runtime_sources"].items():
            assert sha((tree / name).read_bytes()) == digest, name
    return {"manifest": str(manifest), "binary_sha256": data["binary_sha256"],
            "verified_runtime_sources": len(data["runtime_sources"])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifests", nargs="+", type=Path)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    rows = [check(manifest, args.repo) for manifest in args.manifests]
    args.output.write_text(json.dumps(rows, indent=2) + "\n")
    print("PASS", len(rows), "fixed images and",
          sum(row["verified_runtime_sources"] for row in rows), "source hashes")


if __name__ == "__main__":
    main()
