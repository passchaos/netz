"""Compare every direct field offset for the KCP hot state objects."""
import argparse
import json
import re
import subprocess
from pathlib import Path

NAMES = {'kcp.runtime.peer.Peer', 'kcp.fec.encoder.Encoder', 'kcp.runtime.owner.Impl'}


def layouts(binary):
    raw = subprocess.check_output(['readelf', '--debug-dump=info', str(binary)], text=True)
    entries = {}
    for block in re.split(r'(?=^ <\d+><[0-9a-f]+>:)', raw, flags=re.M):
        if '(DW_TAG_structure_type)' not in block.splitlines()[0]:
            continue
        name = re.search(r'DW_AT_name\s*:.*: (.+)', block)
        if not name or name.group(1) not in NAMES:
            continue
        size = re.search(r'DW_AT_byte_size\s*: (\d+)', block)
        depth = int(re.match(r' <(\d+)>', block).group(1))
        entry = {'size': int(size.group(1)), 'members': []}
        entries[name.group(1)] = entry
        tail = raw[raw.find(block) + len(block):]
        for member in re.split(r'(?=^ <\d+><[0-9a-f]+>:)', tail, flags=re.M):
            level = re.match(r' <(\d+)>', member)
            if not level:
                continue
            if int(level.group(1)) <= depth:
                break
            if int(level.group(1)) != depth + 1 or '(DW_TAG_member)' not in member.splitlines()[0]:
                continue
            field = re.search(r'DW_AT_name\s*:.*: (.+)', member)
            location = re.search(r'DW_AT_data_member_location: (\d+)', member)
            if field and location:
                entry['members'].append([field.group(1), int(location.group(1))])
        if not entry['members']:
            raise ValueError('missing field offsets for ' + name.group(1))
    if set(entries) != NAMES:
        raise ValueError('missing hot state types')
    return entries


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    baseline, candidate = layouts(args.baseline), layouts(args.candidate)
    if baseline != candidate:
        raise ValueError('hot state layout differs')
    args.output.write_text(json.dumps({'baseline': baseline, 'refined': candidate,
                                      'all_member_offsets_equal': True}, indent=2) + '\n')
    print('PASS Peer, Encoder and Owner sizes and every member offset match baseline')
