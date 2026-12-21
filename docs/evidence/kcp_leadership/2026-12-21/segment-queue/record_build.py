#!/usr/bin/env python3
"""Freeze the exact source tree and image used by the queue experiment."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--build-log", required=True)
    args = parser.parse_args()
    repo, binary = args.repo.resolve(), args.binary.resolve()
    runtime = sorted((repo / "src/kcp").rglob("*.zig"))
    tracked = set(subprocess.check_output(
        ["git", "ls-files", "src/kcp"], cwd=repo, text=True).splitlines())
    workloads = sorted((repo / "tools/interop/kcp").rglob("*.zig"))
    workloads += sorted((repo / "tools/interop/kcp").rglob("*.c"))
    result = {
        "source_commit": subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip(),
        "runtime_patch": subprocess.check_output(
            ["git", "diff", "HEAD", "--", "src/kcp"], cwd=repo, text=True),
        "new_sources": {str(p.relative_to(repo)): p.read_text() for p in runtime
                        if str(p.relative_to(repo)) not in tracked},
        "runtime_sources": {str(p.relative_to(repo)): digest(p) for p in runtime},
        "workload_sources": {str(p.relative_to(repo)): digest(p) for p in workloads},
        "optimize": "ReleaseFast",
        "zig_version": subprocess.check_output(["zig", "version"], text=True).strip(),
        "binary_path": str(binary), "binary_sha256": digest(binary),
        "build_log": args.build_log,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    changed = set(result["new_sources"])
    changed.update(re.findall(r"^diff --git a/\S+ b/(\S+)$",
                              result["runtime_patch"], re.MULTILINE))
    for p in runtime:
        if str(p.relative_to(repo)) not in changed:
            continue
        snapshot = args.output.parent / "source-snapshot" / p.relative_to(repo)
        if snapshot.exists() and snapshot.read_bytes() != p.read_bytes():
            raise ValueError("frozen source changed: " + str(p))
        snapshot.parent.mkdir(parents=True, exist_ok=True)
        snapshot.write_bytes(p.read_bytes())
    sidecar = binary.with_suffix(".manifest.json")
    if sidecar.exists() and sidecar.read_text() != args.output.read_text():
        raise ValueError("existing fixed manifest differs: " + str(sidecar))
    sidecar.write_text(args.output.read_text())
    print(json.dumps({k: result[k] for k in ["source_commit", "binary_sha256"]}))


if __name__ == "__main__":
    main()
