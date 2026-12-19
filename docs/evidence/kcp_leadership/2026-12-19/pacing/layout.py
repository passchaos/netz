#!/usr/bin/env python3
"""Audit actual pacing state sizes and every preexisting direct field offset."""
import argparse
import importlib.util
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[5]
OUTPUT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('layout_reader', REPO / 'docs/evidence/kcp_leadership/2026-12-16/fec-policy-boundary/verify_layout.py')
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
reader.NAMES |= {'kcp.crypto.context.Context', 'kcp.runtime.waiters.registry.Registry', 'kcp.runtime.waiters.registry.Node'}
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--baseline', type=Path, default=REPO / 'zig-out/bin/netz-kcp-startup-candidate-production')
parser.add_argument('--candidate', type=Path, default=REPO / 'zig-out/bin/netz-kcp-pacing-precision-final-production')
parser.add_argument('--output', type=Path, default=OUTPUT / 'layout-audit.json')
args = parser.parse_args()
baseline = reader.layouts(args.baseline)
candidate = reader.layouts(args.candidate)
changes = {}
for name, old in baseline.items():
    new = candidate[name]
    old_members, new_members = dict(old['members']), dict(new['members'])
    if not set(old_members) <= set(new_members):
        raise ValueError('preexisting field missing: ' + name)
    changes[name] = dict(baseline_size=old['size'], candidate_size=new['size'],
                         moved_members={key: [offset, new_members[key]] for key, offset in old_members.items()
                                        if offset != new_members[key]},
                         added_members={key: offset for key, offset in new_members.items() if key not in old_members})
for name in ('kcp.crypto.context.Context',
             'kcp.runtime.waiters.registry.Registry', 'kcp.runtime.waiters.registry.Node'):
    if baseline[name] != candidate[name]:
        raise ValueError('unrelated state layout changed: ' + name)
expected_sizes = {
    'kcp.runtime.peer.Peer': 4992,
    'kcp.runtime.owner.Impl': 880,
    'kcp.fec.encoder.Encoder': 184,
    'kcp.crypto.context.Context': 3584,
    'kcp.runtime.waiters.registry.Registry': 48,
    'kcp.runtime.waiters.registry.Node': 64,
}
if {name: candidate[name]['size'] for name in expected_sizes} != expected_sizes:
    raise ValueError('unexpected final hot-state sizes')
if candidate['kcp.fec.encoder.Encoder']['size'] != baseline['kcp.fec.encoder.Encoder']['size'] + 8:
    raise ValueError('unexpected embedded Output growth')
args.output.write_text(json.dumps(dict(all_original_members_audited=True,
                                                       baseline=baseline, candidate=candidate, changes=changes), indent=2) + '\n')
print(json.dumps(changes, indent=2))
