#!/usr/bin/env python3
"""Freeze the adaptive-congestion native peer with reproducible manifests."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[5]
EVIDENCE = Path(__file__).resolve().parent
REPO = ROOT
DEPENDENCIES = {
    'vail': Path('/nav_env/project-z/vail'),
    'vort': Path('/nav_env/project-z/vort'),
    'kron': Path('/nav_env/project-z/kron'),
    'regexz': Path('/nav_env/project-z/regexz'),
    'webpkiz': Path('/nav_env/project-z/webpkiz'),
}


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def dependency_revisions():
    result = {}
    for name, path in DEPENDENCIES.items():
        commit = subprocess.check_output(['git', '-C', str(path), 'rev-parse', 'HEAD'], text=True).strip()
        diff = subprocess.check_output(['git', '-C', str(path), 'diff'], text=True)
        dirty = bool(subprocess.check_output(['git', '-C', str(path), 'status', '--porcelain'], text=True).strip())
        result[name] = {
            'commit': commit,
            'tracked_diff_sha256': hashlib.sha256(diff.encode()).hexdigest(),
            'dirty': dirty,
        }
    return result


def main():
    commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=REPO, text=True).strip()
    patch = subprocess.check_output(['git', 'diff', '--', 'src/kcp'], cwd=REPO, text=True)
    runtime_sources = {str(path.relative_to(REPO)): sha256(path) for path in sorted((REPO / 'src/kcp').rglob('*.zig'))}
    untracked = subprocess.check_output(['git', 'ls-files', '--others', '--exclude-standard', '--', 'src/kcp'], cwd=REPO, text=True).splitlines()
    new_sources = {name: (REPO / name).read_text() for name in sorted(untracked)}
    workloads = [
        'tools/interop/kcp/bench_peer.zig',
        'tools/interop/kcp/native/peer.zig',
        'tools/interop/kcp/native/transport.zig',
        'tools/interop/kcp/protection/peer.zig',
        'tools/interop/kcp/congestion/peer.zig',
        'tools/interop/kcp/pacing/peer.zig',
        'build/kcp.zig',
    ]
    source = REPO / 'zig-out/bin/netz-kcp-native-peer'
    target = REPO / 'zig-out/bin/netz-kcp-adaptive-production'
    shutil.copy2(source, target)
    manifest = {
        'source_commit': commit,
        'runtime_patch': patch,
        'new_sources': new_sources,
        'runtime_sources': runtime_sources,
        'workload_sources': {path: (REPO / path).read_text() for path in workloads},
        'optimize': 'ReleaseFast',
        'zig_version': subprocess.check_output(['zig', 'version'], text=True).strip(),
        'dependency_revisions': dependency_revisions(),
        'build_zig_zon_sha256': sha256(REPO / 'build.zig.zon'),
        'build_log': str((EVIDENCE / 'logs/release-build.log').relative_to(REPO)),
        'notification_policy': 'broadcast',
        'congestion_probe': {
            'delay_threshold': 'max(2 ms, minimum_rtt / 3)',
            'initial_reduction': 'cwnd - max(1, cwnd / 8)',
            'post_delay_growth': 'legacy additive after hold',
            'rto_cushion_ms': 40,
            'rto_cushion_scope': 'congestion-controlled sessions with more than one record in flight',
        },
        'pacing_derived_rate': 'scaled by ceil(fec_data+fec_parity / fec_data) for negotiated FEC',
        'binary_sha256': sha256(target),
    }
    text = json.dumps(manifest, indent=2) + '\n'
    (REPO / 'zig-out/bin/netz-kcp-adaptive-production.manifest.json').write_text(text)
    (EVIDENCE / 'netz-kcp-adaptive-production.manifest.json').write_text(text)
    (EVIDENCE / 'build-inputs.json').write_text(json.dumps(runtime_sources, indent=2) + '\n')
    print('netz-kcp-adaptive-production', manifest['binary_sha256'])


if __name__ == '__main__':
    main()
