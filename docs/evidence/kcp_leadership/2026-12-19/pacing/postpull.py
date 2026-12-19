#!/usr/bin/env python3
"""Reverify tests and exact qualified peer images after pulling the branch."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[4]
ELF_SPEC = importlib.util.spec_from_file_location('elf_identity', ROOT.parent / 'once-capacity/elf_identity.py')
elf = importlib.util.module_from_spec(ELF_SPEC)
ELF_SPEC.loader.exec_module(elf)


def verify(name, command):
    with (ROOT / ('postpull-verify-' + name + '.log')).open('w') as log:
        result = subprocess.run(command, cwd=REPO, stdout=log, stderr=subprocess.STDOUT)
    return dict(name=name, command=command, exit_code=result.returncode)


if __name__ == '__main__':
    commands = [
        ('debug', ['zig', 'build', 'test-kcp', 'run-kcp-echo', '-Doptimize=Debug', '-j2', '--summary', 'all']),
        ('release', ['zig', 'build', 'test-kcp', 'interop-kcp', 'build-kcp-native-peer', 'build-kcp-scaling-peer',
                     '-Doptimize=ReleaseFast', '-j3', '--prefix', 'zig-out/pacing-postpull-verify', '--summary', 'all']),
    ]
    with ThreadPoolExecutor(max_workers=2) as executor:
        receipts = list(executor.map(lambda item: verify(*item), commands))
    report = dict(commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=REPO, text=True).strip(),
                  checks=receipts, binaries={})
    (ROOT / 'postpull-verify-receipts.json').write_text(json.dumps(report, indent=2) + '\n')
    if any(row['exit_code'] for row in receipts):
        raise SystemExit(1)
    for role, name in [('production', 'netz-kcp-native-peer'), ('scaling', 'netz-kcp-scaling-peer')]:
        fixed = REPO / 'zig-out/bin' / ('netz-kcp-pacing-precision-final-verified-' + role)
        manifest = json.loads(fixed.with_suffix('.manifest.json').read_text())
        rebuilt = REPO / 'zig-out/pacing-postpull-verify/bin' / name
        fixed_hash = hashlib.sha256(fixed.read_bytes()).hexdigest()
        actual = hashlib.sha256(rebuilt.read_bytes()).hexdigest()
        if fixed_hash != manifest['binary_sha256']:
            raise ValueError('fixed image differs from manifest: ' + role)
        if actual != fixed_hash:
            identity = elf.compare(fixed, rebuilt)
            if not identity['loaded_runtime_identical']:
                raise ValueError('post-pull loaded image differs from qualification: ' + role)
        else:
            identity = dict(loaded_runtime_identical=True, identical_full_file=True)
        for source, digest in (manifest['runtime_sources'] | manifest['peer_sources']).items():
            if hashlib.sha256((REPO / source).read_bytes()).hexdigest() != digest:
                raise ValueError('post-pull input differs from qualification: ' + source)
        report['binaries'][role] = dict(qualified_sha256=fixed_hash, rebuilt_sha256=actual,
                                        full_file_identical=fixed_hash == actual,
                                        loaded_runtime_identical=True,
                                        qualified_image=str(fixed), rebuilt_image=str(rebuilt))
    report['all_qualified_sources_and_loaded_images_identical'] = True
    (ROOT / 'postpull-verify-receipts.json').write_text(json.dumps(report, indent=2) + '\n')
    print('PASS post-pull Debug, ReleaseFast/official C and exact qualified production/scaling images')
