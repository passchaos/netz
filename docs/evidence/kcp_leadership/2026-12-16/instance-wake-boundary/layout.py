"""Read actual runtime type sizes from fixed executable DWARF metadata."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import re

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('binary', type=Path)
args = parser.parse_args()
names = {'kcp.runtime.owner.Impl', 'kcp.runtime.peer.Peer',
         'kcp.runtime.waiters.registry.Node', 'kcp.runtime.waiters.registry.Registry',
         'kcp.fec.encoder.Encoder'}
types, parents = {}, {}
kind, depth = '', 0
attributes = {}
def flush():
    name = attributes.get('name')
    if kind == 'DW_TAG_structure_type' and name in names and 'byte_size' in attributes:
        types[name] = {'size': int(attributes['byte_size']), 'members': []}
        parents[depth] = name
    elif kind == 'DW_TAG_member' and parents.get(depth - 1) in types and name:
        location = attributes.get('data_member_location', '')
        if location.isdecimal():
            types[parents[depth - 1]]['members'].append([name, int(location)])
for line in subprocess.check_output(['readelf', '--debug-dump=info', str(args.binary)], text=True).splitlines():
    header = re.match(r'\s*<(\d+)><[a-f0-9]+>: Abbrev Number: \d+(?: \((DW_TAG_\w+)\))?', line)
    if header:
        flush()
        depth, kind = int(header[1]), header[2] or ''
        for level in list(parents):
            if level >= depth:
                del parents[level]
        attributes = {}
    else:
        attribute = re.search(r'DW_AT_(name|byte_size|data_member_location)\s*:', line)
        if attribute:
            attributes[attribute[1]] = line.rsplit(':', 1)[-1].strip()
flush()
sizes = {name: value['size'] for name, value in types.items()}
if not {'kcp.runtime.owner.Impl', 'kcp.runtime.peer.Peer'} <= sizes.keys():
    raise ValueError('missing runtime sizes')
print(json.dumps({'binary': str(args.binary), 'binary_sha256': hashlib.sha256(args.binary.read_bytes()).hexdigest(),
                  'sizes': sizes, 'types': types}, indent=2))
