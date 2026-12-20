"""Bind ReleaseFast benchmark peers to the current working-tree sources."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('binaries', nargs='+', type=Path)
args = parser.parse_args()
base = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
patch = subprocess.check_output(['git', 'diff', 'HEAD', '--', 'src/kcp'], text=True)
untracked = subprocess.check_output(['git', 'ls-files', '--others', '--exclude-standard', '--', 'src/kcp'],
                                   text=True).splitlines()
new_sources = {name: Path(name).read_text() for name in untracked}
sources = {str(path): hashlib.sha256(path.read_bytes()).hexdigest()
           for path in sorted(Path('src/kcp').rglob('*.zig'))}
for binary in args.binaries:
    manifest = dict(source_commit=base, runtime_patch=patch, runtime_sources=sources,
                    new_sources=new_sources, optimize='ReleaseFast', zig_version='0.16.0',
                    binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                    build_log='logs/release.log')
    binary.with_suffix('.manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(binary, manifest['binary_sha256'])
