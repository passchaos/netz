#!/usr/bin/env python3
"""Freeze built peers with replayable tracked patches and owned new sources."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess

REPO = Path(__file__).resolve().parents[5]
OUTPUT = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--prefix', default='zig-out/pacingfast-qualified')
parser.add_argument('--label', default='qualified')
args = parser.parse_args()


def git(*args):
    return subprocess.check_output(['git', *args], cwd=REPO, text=True).strip()


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


runtime = sorted((REPO / 'src/kcp').rglob('*.zig'))
peers = sorted((REPO / 'tools/interop/kcp').rglob('*.zig'))
drivers = sorted((REPO / 'tools/interop/kcp').rglob('*.py'))
inputs = runtime + peers + drivers + [REPO / name for name in ('build.zig', 'build.zig.zon', 'build/kcp.zig', 'src/root.zig')]
names = [str(path.relative_to(REPO)) for path in inputs]
new = {name: (REPO / name).read_text() for name in names
       if subprocess.run(['git', 'cat-file', '-e', 'HEAD:' + name], cwd=REPO, capture_output=True).returncode}
dependencies = {}
for name, relative in re.findall(r'\.(\w+)\s*=\s*\.\{\s*\.path\s*=\s*"([^"]+)"', (REPO / 'build.zig.zon').read_text()):
    path = (REPO / relative).resolve()
    dependencies[name] = {
        'path': str(path),
        'commit': subprocess.check_output(['git', '-C', str(path), 'rev-parse', 'HEAD'], text=True).strip(),
        'sources': {str(p.relative_to(path)): digest(p) for p in sorted(path.rglob('*'))
                    if p.is_file() and (p.suffix in {'.zig', '.c', '.h', '.S', '.s'} or p.name == 'build.zig.zon')
                    and not any(part in p.parts for part in ('.zig-cache', 'zig-out', '.git', '.trae'))},
    }
zio = REPO / 'zig-pkg/zio-0.19.1-xHbVVBJ1LADvnDEO38bIpqardZa0Mf-A5AscjQKRYcou'
dependencies['zio'] = dict(path=str(zio), commit='4117b9482e97d67e58c9fc1ffb8cae91665f73e9',
                           sources={str(p.relative_to(zio)): digest(p) for p in sorted(zio.rglob('*.zig'))})
base = dict(source_commit=git('rev-parse', 'HEAD'),
            runtime_patch=subprocess.check_output(['git', 'diff', 'HEAD', '--', *names], cwd=REPO, text=True),
            new_sources=new, runtime_sources={str(p.relative_to(REPO)): digest(p) for p in runtime},
            peer_sources={str(p.relative_to(REPO)): digest(p) for p in inputs if p not in runtime},
            dependency_builds=dependencies,
            zig_version=subprocess.check_output(['zig', 'version'], text=True).strip(),
            startup='standard 1/2; matrix opts into 10/128', pacing_default='disabled',
            compile_command=['zig', 'build', 'test-kcp', 'interop-kcp', 'build-kcp-native-peer', 'build-kcp-scaling-peer', 'build-kcp-quic-bench',
                             '-Doptimize=ReleaseFast', '-j3', '--prefix', args.prefix, '--summary', 'all'])
for role, source in [('production', 'netz-kcp-native-peer'), ('scaling', 'netz-kcp-scaling-peer')]:
    target = REPO / 'zig-out/bin' / ('netz-kcp-pacingfast-' + args.label + '-' + role)
    if target.exists():
        raise ValueError('fixed image already exists: ' + str(target))
    shutil.copy2(REPO / args.prefix / 'bin' / source, target)
    manifest = dict(base, binary=str(target), binary_sha256=digest(target))
    text = json.dumps(manifest, indent=2) + '\n'
    target.with_suffix('.manifest.json').write_text(text)
    (OUTPUT / ('candidate-' + args.label + '-' + role + '.json')).write_text(text)
    print(role, manifest['binary_sha256'])
