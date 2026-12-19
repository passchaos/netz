"""Resolve recorded sources from immutable snapshots and their Git revisions."""
import hashlib
import json
from pathlib import Path
import subprocess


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
