"""Resolve recorded sources from immutable snapshots and their Git revisions."""
import hashlib
import json
from pathlib import Path
import subprocess
import re
import tempfile


def source_bytes(name, digest, repo, snapshots, revisions):
    for path in [snapshots / name, repo / name]:
        if path.exists():
            data = path.read_bytes()
            if hashlib.sha256(data).hexdigest() == digest:
                return data
    for revision in revisions:
        result = subprocess.run(['git', 'show', revision + ':' + name], cwd=repo, capture_output=True)
        if result.returncode == 0 and hashlib.sha256(result.stdout).hexdigest() == digest:
            return result.stdout
    raise ValueError('recorded source unavailable or changed: ' + name)


def snapshot_differences(sources, repo, output, revision):
    for name, digest in sources.items():
        data = source_bytes(name, digest, repo, output, [revision])
        tracked = subprocess.run(['git', 'show', revision + ':' + name], cwd=repo, capture_output=True)
        if tracked.returncode or tracked.stdout != data:
            path = output / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)


def native_build(binary):
    path = binary.with_suffix('.manifest.json')
    if not path.exists():
        return None
    result = json.loads(path.read_text())
    if result['binary_sha256'] != hashlib.sha256(binary.read_bytes()).hexdigest():
        raise ValueError('native binary does not match its fixed build manifest')
    return result


def restore_native_sources(manifest, repo, snapshots):
    """Rebuild a frozen uncommitted source tree from its recorded base/patch."""
    patch = manifest.get('runtime_patch', '')
    if not patch:
        return
    names = set(manifest['runtime_sources'])
    names.update(b for _, b in re.findall(r'^diff --git a/(\S+) b/(\S+)$', patch, re.MULTILINE))
    with tempfile.TemporaryDirectory() as directory:
        tree = Path(directory)
        for name in sorted(names):
            base = subprocess.run(['git', 'show', manifest['source_commit'] + ':' + name], cwd=repo, capture_output=True)
            if base.returncode == 0:
                path = tree / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(base.stdout)
        subprocess.run(['git', 'apply', '--whitespace=nowarn', '-'], cwd=tree,
                       input=patch.encode(), check=True, capture_output=True)
        for name, data in manifest.get('new_sources', {}).items():
            path = tree / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(data)
        for name, digest in manifest['runtime_sources'].items():
            data = (tree / name).read_bytes()
            if hashlib.sha256(data).hexdigest() != digest:
                raise ValueError('reconstructed native source differs: ' + name)
            path = snapshots / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
