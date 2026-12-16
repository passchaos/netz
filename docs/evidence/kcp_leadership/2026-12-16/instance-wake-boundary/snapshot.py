"""Freeze current native peers with exact KCP and workload source provenance."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--variant', default='admitted-poll')
    parser.add_argument('--evidence', type=Path, default=Path(__file__).parent)
    parser.add_argument('--build-log', default='zig-out/kcp-admitted-poll-release.log')
    parser.add_argument('--kinds', nargs='+', choices=['production', 'scaling'], default=['production', 'scaling'])
    parser.add_argument('--notification-policy', choices=['broadcast', 'per_connection'], default='broadcast')
    parser.add_argument('--binary-directory', type=Path, default=Path('zig-out/bin'))
    args = parser.parse_args()
    root = Path.cwd()
    args.evidence.mkdir(parents=True, exist_ok=True)
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
    patch = subprocess.check_output(['git', 'diff', '--', 'src/kcp', 'build/kcp.zig', 'tools/interop/kcp'], text=True)
    paths = subprocess.check_output(['git', 'ls-files', '--others', '--exclude-standard', 'src/kcp', 'tools/interop/kcp'], text=True).splitlines()
    sources = {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(Path('src/kcp').rglob('*.zig'))}
    dependencies = {}
    for name in ['vail', 'vort', 'kron', 'regexz', 'webpkiz']:
        directory = root.parent / name
        revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=directory, text=True).strip()
        diff = subprocess.check_output(['git', 'diff', 'HEAD'], cwd=directory)
        dependencies[name] = dict(commit=revision, tracked_diff_sha256=hashlib.sha256(diff).hexdigest(), dirty=bool(diff))
    for kind, current, workload in [
        ('production', 'netz-kcp-native-peer', ['tools/interop/kcp/bench_peer.zig', 'tools/interop/kcp/native/peer.zig', 'tools/interop/kcp/native/transport.zig']),
        ('scaling', 'netz-kcp-scaling-peer', ['tools/interop/kcp/scaling/native.zig']),
    ]:
        if kind not in args.kinds:
            continue
        workload += ['tools/interop/kcp/protection/peer.zig', 'build/kcp.zig']
        fixed = root / 'zig-out/bin' / ('netz-kcp-' + args.variant + '-' + kind)
        if fixed.exists():
            raise RuntimeError('refuse to overwrite fixed binary ' + str(fixed))
        shutil.copy2(args.binary_directory / current, fixed)
        manifest = dict(source_commit=commit, runtime_patch=patch, new_sources={p: Path(p).read_text() for p in paths},
                        runtime_sources=sources, workload_sources={p: Path(p).read_text() for p in workload},
                        optimize='ReleaseFast', zig_version=subprocess.check_output(['zig', 'version'], text=True).strip(),
                        dependency_revisions=dependencies, build_zig_zon_sha256=hashlib.sha256(Path('build.zig.zon').read_bytes()).hexdigest(),
                        build_log=args.build_log, notification_policy=args.notification_policy,
                        binary_sha256=hashlib.sha256(fixed.read_bytes()).hexdigest())
        output = fixed.with_suffix('.manifest.json')
        output.write_text(json.dumps(manifest, indent=2) + '\n')
        shutil.copy2(output, args.evidence / output.name)
        print(fixed.name, manifest['binary_sha256'])
