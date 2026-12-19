"""Verify all original hot offsets and six runtime sizes from fixed DWARF."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[5]
spec = importlib.util.spec_from_file_location("original_layout", ROOT / "docs/evidence/kcp_leadership/2026-12-16/fec-policy-boundary/verify_layout.py")
original = importlib.util.module_from_spec(spec)
spec.loader.exec_module(original)
EXPECTED = {"kcp.runtime.owner.Impl": 848, "kcp.runtime.peer.Peer": 4960,
            "kcp.fec.encoder.Encoder": 176, "kcp.runtime.waiters.registry.Node": 64,
            "kcp.runtime.waiters.registry.Registry": 48, "kcp.crypto.context.Context": 3584}


def sizes(binary):
    result = {}
    structure = False
    attributes = {}
    for line in subprocess.check_output(["readelf", "--debug-dump=info", str(binary)], text=True).splitlines():
        if "Abbrev Number:" in line:
            if structure and attributes.get("name") in EXPECTED:
                result[attributes["name"]] = int(attributes["byte_size"])
            structure = "(DW_TAG_structure_type)" in line
            attributes = {}
        elif structure and "DW_AT_name" in line:
            attributes["name"] = line.rsplit(":", 1)[-1].strip()
        elif structure and "DW_AT_byte_size" in line:
            attributes["byte_size"] = line.rsplit(":", 1)[-1].strip()
    if result != EXPECTED:
        raise ValueError("original six hot type sizes changed or missing: " + str(result))
    return dict(binary=str(binary), sha256=hashlib.sha256(binary.read_bytes()).hexdigest(), sizes=result)


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("baseline", type=Path)
parser.add_argument("candidate", type=Path)
parser.add_argument("baseline_scaling", type=Path)
parser.add_argument("candidate_scaling", type=Path)
parser.add_argument("--output", type=Path, required=True)
args = parser.parse_args()
baseline, candidate = original.layouts(args.baseline), original.layouts(args.candidate)
if baseline != candidate or sum(len(v["members"]) for v in baseline.values()) != 73:
    raise ValueError("original 73 hot member offsets changed or missing")
result = dict(baseline=baseline, candidate=candidate, all_member_offsets_equal=True,
              baseline_sizes=sizes(args.baseline_scaling), candidate_sizes=sizes(args.candidate_scaling))
args.output.write_text(json.dumps(result, indent=2) + "\n")
print("PASS all 73 original offsets and six original hot-state sizes")
