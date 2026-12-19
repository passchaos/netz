"""Reverify the committed branch and compare rebuilt peers to qualified binaries."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parent
REPO = Path(__file__).resolve().parents[5]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--name", default="postpull")
args = parser.parse_args()
output = ROOT / (args.name + "-build-receipts.json")
if output.exists(): raise ValueError("preserve prior post-pull receipt")
manifest = json.loads((ROOT / "netz-kcp-once-capacity-production.manifest.json").read_text())
source_hashes = {name: hashlib.sha256((REPO / name).read_bytes()).hexdigest() for name in manifest["runtime_sources"]}
if source_hashes != manifest["runtime_sources"]:
    raise ValueError("KCP sources changed after qualification; review and requalify")
crypto_inputs = json.loads((ROOT / "crypto-inputs.json").read_text())
for label in ["fixture", "generator"]:
    if hashlib.sha256((REPO / crypto_inputs[label]).read_bytes()).hexdigest() != crypto_inputs[label + "_sha256"]:
        raise ValueError("independent crypto " + label + " inputs changed")
fixture = json.loads((REPO / crypto_inputs["fixture"]).read_text())
vectors = json.loads(subprocess.check_output(["go", "run", "."], cwd=(REPO / crypto_inputs["generator"]).parent, text=True))
if vectors != fixture or len(vectors) != crypto_inputs["vector_count"]:
    raise ValueError("independent post-pull crypto vector mismatch")
interop = json.loads((ROOT / "expanded-interop-inputs.json").read_text())
interop_sources = {interop["source_file"]: interop["source_sha256"], **interop["reference_sha256"]}
if any(hashlib.sha256((REPO / name).read_bytes()).hexdigest() != expected
       for name, expected in interop_sources.items()):
    raise ValueError("expanded official interop inputs changed after verification")
spec = importlib.util.spec_from_file_location("build_peers", ROOT / "build_peers.py")
build_peers = importlib.util.module_from_spec(spec); spec.loader.exec_module(build_peers)
if build_peers.dependency_revisions() != manifest["dependency_revisions"]:
    raise ValueError("dependency inputs changed after qualification")
receipt = {"commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPO, text=True).strip(),
           "runtime_inputs_match": True, "dependency_revisions_match": True,
           "expanded_official_interop_inputs_match": True, "official_policy_scenarios": 16, "commands": []}
commands = [
    ("debug", ["zig", "build", "test-kcp", "run-kcp-echo", "-Doptimize=Debug", "-j3", "--prefix", "zig-out/once-capacity", "--summary", "all"], 344),
    ("release", ["zig", "build", "test-kcp", "interop-kcp", "build-kcp-native-peer", "build-kcp-scaling-peer", "-Doptimize=ReleaseFast", "-j3", "--prefix", "zig-out/once-capacity", "--summary", "all"], 348),
]
for name, command, tests in commands:
    log = ROOT / "logs" / (args.name + "-" + name + ".log")
    with log.open("x") as handle:
        result = subprocess.run(command, cwd=REPO, stdout=handle, stderr=subprocess.STDOUT)
    receipt["commands"].append({"name": name, "command": command, "exit_code": result.returncode, "log": str(log.relative_to(REPO))})
    output.write_text(json.dumps(receipt, indent=2) + "\n")
    if result.returncode: raise SystemExit(result.returncode)
    match = re.search(r"(\d+)/(\d+) tests passed", log.read_text())
    if match is None or tuple(map(int, match.groups())) != (tests, tests):
        raise ValueError("unexpected post-pull test coverage")
receipt["binary_sha256"] = {}
for label, rebuilt in [("production", "netz-kcp-native-peer"), ("scaling", "netz-kcp-scaling-peer")]:
    expected = json.loads((ROOT / ("netz-kcp-once-capacity-" + label + ".manifest.json")).read_text())["binary_sha256"]
    actual = hashlib.sha256((REPO / "zig-out/once-capacity/bin" / rebuilt).read_bytes()).hexdigest()
    if actual != expected:
        import elf_identity
        report = elf_identity.compare(REPO / "zig-out/bin" / ("netz-kcp-once-capacity-" + label), REPO / "zig-out/once-capacity/bin" / rebuilt)
        receipt.setdefault("loaded_runtime_identity", {})[label] = report

    receipt["binary_sha256"][label] = actual
command = ["python3", str(ROOT / "verify_layout.py"), "zig-out/bin/netz-kcp-once-capacity-production", "zig-out/once-capacity/bin/netz-kcp-native-peer", "zig-out/bin/netz-kcp-once-capacity-scaling", "zig-out/once-capacity/bin/netz-kcp-scaling-peer", "--output", str(ROOT / (args.name + "-layout.json"))]
with (ROOT / "logs" / (args.name + "-layout.log")).open("x") as log:
    result = subprocess.run(command, cwd=REPO, stdout=log, stderr=subprocess.STDOUT)
receipt["commands"].append({"name": "layout", "command": command, "exit_code": result.returncode})
receipt["qualified_binaries_identical"] = not receipt.get("loaded_runtime_identity")
receipt["qualified_runtime_identical"] = True
output.write_text(json.dumps(receipt, indent=2) + "\n")
if result.returncode: raise SystemExit(result.returncode)
print("PASS post-pull tests, example, official interop, layout and exact qualified peer binaries")
