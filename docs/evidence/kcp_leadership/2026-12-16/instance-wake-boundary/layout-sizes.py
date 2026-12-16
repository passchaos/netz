"""Read actual runtime type sizes from fixed executable DWARF metadata."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('binary', type=Path)
args = parser.parse_args()
names = {'kcp.runtime.owner.Impl', 'kcp.runtime.peer.Peer',
         'kcp.runtime.waiters.registry.Node', 'kcp.runtime.waiters.registry.Registry'}
sizes = {}
structure = False
attributes = {}
for line in subprocess.check_output(['readelf', '--debug-dump=info', str(args.binary)], text=True).splitlines():
    if 'Abbrev Number:' in line:
        if structure and attributes.get('name') in names:
            sizes[attributes['name']] = int(attributes['byte_size'])
        structure = '(DW_TAG_structure_type)' in line
        attributes = {}
    elif structure and 'DW_AT_name' in line:
        attributes['name'] = line.rsplit(':', 1)[-1].strip()
    elif structure and 'DW_AT_byte_size' in line:
        attributes['byte_size'] = line.rsplit(':', 1)[-1].strip()
if not {'kcp.runtime.owner.Impl', 'kcp.runtime.peer.Peer'} <= sizes.keys():
    raise ValueError('missing runtime sizes')
print(json.dumps({'binary': str(args.binary), 'binary_sha256': hashlib.sha256(args.binary.read_bytes()).hexdigest(),
                  'sizes': sizes}, indent=2))
