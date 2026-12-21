"""Freeze source hashes and the exact patch for one locally built native peer."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path)
    parser.add_argument('manifest', type=Path)
    parser.add_argument('--optimize', required=True)
    parser.add_argument('--build-log', required=True)
    args = parser.parse_args()
    sources = [*Path('src/kcp').rglob('*.zig')]
    workloads = [*Path('tools/interop/kcp').rglob('*.zig'), Path('build/kcp.zig')]
    untracked = subprocess.check_output(['git', 'ls-files', '--others', '--exclude-standard', 'src/kcp'], text=True).splitlines()
    manifest = dict(source_commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
                    runtime_patch=subprocess.check_output(['git', 'diff', '--', 'src/kcp'], text=True),
                    new_sources={name: Path(name).read_text() for name in untracked},
                    runtime_sources={str(path): sha(path) for path in sorted(sources)},
                    workload_sources={str(path): sha(path) for path in sorted(workloads)},
                    optimize=args.optimize, zig_version=subprocess.check_output(['zig', 'version'], text=True).strip(),
                    binary_path=str(args.binary.resolve()), binary_sha256=sha(args.binary), build_log=args.build_log)
    args.manifest.write_text(json.dumps(manifest, indent=2) + '\n')
