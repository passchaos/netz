"""Verify unchanged candidate inputs, run required tests and freeze both peers."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[4]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--name", required=True)
parser.add_argument("--resume-from", type=Path)
args = parser.parse_args()
output = ROOT / ("build-verification-" + args.name + ".json")
if output.exists():
    raise ValueError("preserve previous build verification")
spec = importlib.util.spec_from_file_location("build_peers", ROOT / "build_peers.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


def source_hashes():
    return {str(path.relative_to(REPO)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted((REPO / "src/kcp").rglob("*.zig"))}


receipt = dict(source_hashes=source_hashes(), dependency_revisions=builder.dependency_revisions(),
               source_patch=subprocess.check_output(["git", "diff", "--", "src/kcp"], cwd=REPO, text=True),
               new_sources={name: (REPO / name).read_text() for name in subprocess.check_output(
                   ["git", "ls-files", "--others", "--exclude-standard", "--", "src/kcp"], cwd=REPO, text=True).splitlines()},
               commands=[])
if args.resume_from:
    previous = json.loads(args.resume_from.read_text())
    if (previous["source_hashes"] != receipt["source_hashes"] or
            previous["dependency_revisions"] != receipt["dependency_revisions"]):
        raise ValueError("resume inputs differ from the verified attempt")
    expected_counts = {"debug": 342, "release": 346}
    if any(record["exit_code"] or record["actual_tests"] != [expected_counts.get(record["name"])] * 2
           for record in previous["commands"]):
        raise ValueError("only successful verified commands may be resumed")
    receipt["commands"] = [{**record, "previous_expected_tests": record["expected_tests"],
                            "expected_tests": expected_counts[record["name"]]} for record in previous["commands"]]
    receipt["resumed_from"] = str(args.resume_from)
output.write_text(json.dumps(receipt, indent=2) + "\n")
commands = [
    ("debug", ["zig", "build", "test-kcp", "run-kcp-echo", "-Doptimize=Debug", "-j3", "--prefix", "zig-out/confirmed-arq-mtu", "--summary", "all"], 342),
    ("release", ["zig", "build", "test-kcp", "interop-kcp", "build-kcp-native-peer", "build-kcp-scaling-peer",
                 "-Doptimize=ReleaseFast", "-j3", "--prefix", "zig-out/confirmed-arq-mtu", "--summary", "all"], 346),
]
for name, command, expected in commands:
    if any(record["name"] == name for record in receipt["commands"]):
        print("REUSE verified", name, flush=True)
        continue
    print("START", name, flush=True)
    log = ROOT / "logs" / (args.name + "-" + name + ".log")
    with log.open("x") as handle:
        result = subprocess.run(command, cwd=REPO, stdout=handle, stderr=subprocess.STDOUT)
    match = re.search(r"(\d+)/(\d+) tests passed", log.read_text())
    actual = list(map(int, match.groups())) if match else None
    record = dict(name=name, command=command, exit_code=result.returncode,
                  expected_tests=expected, actual_tests=actual, log=str(log.relative_to(REPO)))
    receipt["commands"].append(record)
    output.write_text(json.dumps(receipt, indent=2) + "\n")
    if result.returncode or actual != [expected, expected]:
        raise SystemExit(result.returncode or 1)
    print("PASS", name, actual, flush=True)

receipt["source_inputs_unchanged"] = source_hashes() == receipt["source_hashes"]
receipt["dependency_inputs_unchanged"] = builder.dependency_revisions() == receipt["dependency_revisions"]
output.write_text(json.dumps(receipt, indent=2) + "\n")
if not receipt["source_inputs_unchanged"] or not receipt["dependency_inputs_unchanged"]:
    raise ValueError("inputs changed during build")
release_record = next(record for record in receipt["commands"] if record["name"] == "release")
shutil.copy2(REPO / release_record["log"], ROOT / "logs/release-tests.log")
builder.main()
receipt["frozen_peers"] = True
output.write_text(json.dumps(receipt, indent=2) + "\n")
print("PASS required tests, example, official interop and unchanged frozen inputs", flush=True)
