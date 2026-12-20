"""Record the fixed ACK retirement benchmark images and their runtime sources."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('output', type=Path)
args = parser.parse_args()
output = args.output
sources = sorted(Path('src/kcp').rglob('*.zig'))
def digest(data):
    return hashlib.sha256(data).hexdigest()
commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
patch = subprocess.check_output(['git', 'diff', 'HEAD', '--', 'src/kcp'], text=True)
for name in ('base-release', 'release'):
    builds = sorted((output / name / 'bin').glob('netz-kcp-*-peer'))
    assert len(builds) == 2, builds
    inputs = {
        str(path): digest(path.read_bytes() if name == 'release'
                          else subprocess.check_output(['git', 'show', f'{commit}:{path}']))
        for path in sources
    }
    for binary in builds:
        manifest = dict(source_commit=commit, runtime_patch=patch if name == 'release' else '',
                        runtime_sources=inputs, optimize='ReleaseFast', zig_version='0.16.0',
                        binary_sha256=digest(binary.read_bytes()),
                        build_log=f'{name}.log')
        binary.with_suffix('.manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
        print(name, binary.name, manifest['binary_sha256'])
