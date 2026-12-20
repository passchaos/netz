#!/usr/bin/env python3
"""Freeze production, scaling and QUIC peers with zero clean partial-group parity."""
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
    production_workloads = [
        'tools/interop/kcp/bench_peer.zig',
        'tools/interop/kcp/oob.zig',
        'tools/interop/kcp/native/peer.zig',
        'tools/interop/kcp/native/transport.zig',
        'tools/interop/kcp/protection/peer.zig',
        'tools/interop/kcp/congestion/peer.zig',
        'tools/interop/kcp/pacing/peer.zig',
        'build/kcp.zig',
    ]
    scaling_workloads = [
        'tools/interop/kcp/scaling/native.zig',
        'tools/interop/kcp/protection/peer.zig',
        'tools/interop/kcp/congestion/peer.zig',
        'tools/interop/kcp/pacing/peer.zig',
        'build/kcp.zig',
    ]
    quic_workloads = [
        'tools/interop/kcp/bench_peer.zig',
        'tools/interop/kcp/oob.zig',
        'tools/interop/kcp/transport.zig',
        'build/kcp.zig',
    ]
    common = {
        'source_commit': commit,
        'runtime_patch': patch,
        'new_sources': new_sources,
        'runtime_sources': runtime_sources,
        'optimize': 'ReleaseFast',
        'zig_version': subprocess.check_output(['zig', 'version'], text=True).strip(),
        'dependency_revisions': dependency_revisions(),
        'build_zig_zon_sha256': sha256(REPO / 'build.zig.zon'),
        'build_log': str((EVIDENCE / 'logs/release.log').relative_to(REPO)),
        'notification_policy': 'broadcast',
        'fec_clean_partial_zero': {
            'qualification': '32 clean authenticated ACK progress events and a fresh receiver zero-gap report',
            'full_groups': 'zero parity; receiver compacts on all systematic data shards',
            'clean_partial_groups': 'zero parity; receiver delivers systematic shards immediately and releases bounded storage on age expiry or eviction',
            'single_gap_partial_groups': 'one retention-releasing parity for recovery',
            'invalidation': 'retransmission, multi-gap report, stale age, idle expiry or unqualified path restores configured full parity',
        },
    }
    outputs = [
        ('netz-kcp-partial-zero-production', 'zig-out/partialzero/bin/netz-kcp-native-peer', production_workloads),
        ('netz-kcp-partial-zero-scaling', 'zig-out/partialzero/bin/netz-kcp-scaling-peer', scaling_workloads),
        ('netz-kcp-partial-zero-quic-bench', 'zig-out/partialzero/bin/netz-kcp-quic-bench', quic_workloads),
    ]
    for name, source, workloads in outputs:
        target = REPO / 'zig-out/bin' / name
        shutil.copy2(REPO / source, target)
        manifest = dict(common)
        manifest['workload_sources'] = {path: (REPO / path).read_text() for path in workloads}
        manifest['binary_sha256'] = sha256(target)
        text = json.dumps(manifest, indent=2) + '\n'
        (REPO / 'zig-out/bin' / (name + '.manifest.json')).write_text(text)
        (EVIDENCE / (name + '.manifest.json')).write_text(text)
        print(name, manifest['binary_sha256'])
    for reference in ['kcp-go-adaptive-reference', 'kcp-go-scaling-adaptive-reference']:
        shutil.copy2(REPO / 'zig-out/bin' / (reference + '.manifest.json'), EVIDENCE / (reference + '.manifest.json'))
    (EVIDENCE / 'build-inputs.json').write_text(json.dumps(runtime_sources, indent=2) + '\n')


if __name__ == '__main__':
    main()
