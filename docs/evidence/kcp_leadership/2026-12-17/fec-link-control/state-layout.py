"""Read actual ACK policy tail sizes from a completed fixed executable."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("binary", type=Path)
args = parser.parse_args()
names = {"kcp.fec.acknowledged.State", "kcp.fec.policy.State"}
sizes, attributes = {}, {}
structure = False

def flush():
    if structure and attributes.get("name") in names and "byte_size" in attributes:
        sizes[attributes["name"]] = int(attributes["byte_size"])

for line in subprocess.check_output(["readelf", "--debug-dump=info", str(args.binary)], text=True).splitlines():
    if "Abbrev Number:" in line:
        flush()
        structure = "(DW_TAG_structure_type)" in line
        attributes = {}
    elif structure and "DW_AT_name" in line:
        attributes["name"] = line.rsplit(":", 1)[-1].strip()
    elif structure and "DW_AT_byte_size" in line:
        attributes["byte_size"] = line.rsplit(":", 1)[-1].strip()
flush()
if set(sizes) != names:
    raise ValueError("missing ACK policy types")
print(json.dumps({"binary": str(args.binary),
                  "binary_sha256": hashlib.sha256(args.binary.read_bytes()).hexdigest(),
                  "sizes": sizes}, indent=2))
