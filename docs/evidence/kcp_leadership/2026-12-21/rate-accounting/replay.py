"""Reaudit retained raw KCP receipts and reproduce paired resource summaries."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent


def check(script, result, *options):
    subprocess.run([sys.executable, '-B', str(script), str(result), *options], check=True)


def verify_images(result):
    data = json.loads(result.read_text())
    assert not data.get('failures'), result
    if 'binary_sha256' in data:
        expected = data['binary_sha256']
        if 'reference_build' in data:
            assert data['reference_build']['reference_commit'] == 'f7d332cad5a5abc5ded9bc02f89f81803ffff866'
        for name, digest in expected.items():
            manifest = data.get('native_build') if name in ('native', 'netz') else data.get('reference_build')
            if manifest and 'binary_path' in manifest:
                assert hashlib.sha256(Path(manifest['binary_path']).read_bytes()).hexdigest() == digest
            elif name in ('go', 'kcp-go'):
                images = json.loads((HERE / 'reference-images.json').read_text())
                assert hashlib.sha256(Path(images[digest]['path']).read_bytes()).hexdigest() == digest
    elif 'binaries' in data:
        for image in data['binaries'].values():
            if 'binary_path' in image:
                assert hashlib.sha256(Path(image['binary_path']).read_bytes()).hexdigest() == image['binary_sha256']
            elif 'path' in image:
                assert hashlib.sha256(Path(image['path']).read_bytes()).hexdigest() == image['sha256']
            elif 'source' in image:
                path = Path(image['source']['binary_path'])
                assert hashlib.sha256(path.read_bytes()).hexdigest() == image['sha256']
    return data


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('receipts', type=Path)
    args = parser.parse_args()
    root = args.receipts.resolve()
    tools = Path('tools/interop/kcp')
    matrices = [
        ('scaling-paced', tools / 'scaling/check_native.py', ['--qualification']),
        ('scaling-default', tools / 'scaling/check_native.py', ['--qualification']),
        ('default-bulk', tools / 'production/check_native.py', []),
        ('links', HERE / 'check_links.py', []),
        ('links-repeat', HERE / 'check_links.py', []),
        ('final-scaling-paced', tools / 'scaling/check_native.py', ['--qualification']),
        ('final-go-scaling', tools / 'scaling/check.py', ['--qualification']),
        ('final-go-production', tools / 'production/check.py', ['--qualification']),
        ('final-go-capped', tools / 'production/check.py', ['--qualification']),
        ('final-default-bulk', tools / 'production/check_native.py', []),
        ('final-links', HERE / 'check_links.py', []),
        ('final-scaling-repeat-fec', tools / 'scaling/check_native.py', ['--qualification']),
        ('final-scaling-repeat-cpu', tools / 'scaling/check_native.py', ['--qualification']),
    ]
    count = 0
    for name, script, options in matrices:
        path = root / name / 'results.json'
        if not path.exists():
            continue
        data = verify_images(path)
        check(script, path, *options)
        count += len(data['trials'])
    cap_paths = [root / 'capped' / case / 'results.json' for case in
                 ('shared-524288', 'duplex-524288', 'shared-2097152', 'duplex-2097152')]
    repeated = root / 'duplex-short-repeat/results.json'
    caps = [path for path in [*cap_paths, repeated] if path.exists()]
    if caps:
        for path in caps:
            count += len(verify_images(path)['trials'])
        actual = json.loads(subprocess.check_output([sys.executable, '-B',
                            'docs/evidence/kcp_leadership/2026-12-21/startup-rate/summarize.py',
                            *map(str, caps)]))
        for path, summary in ((HERE / 'capped-summary.json', {key: value for key, value in actual.items()
                                                          if key != 'duplex-short-repeat'}),
                              (HERE / 'duplex-short-repeat-summary.json',
                               {'duplex-short-repeat': actual['duplex-short-repeat']})):
            assert json.loads(path.read_text()) == summary, path
    for name in ('scaling-paced', 'scaling-default', 'final-scaling-paced',
                 'final-scaling-repeat-fec', 'final-scaling-repeat-cpu'):
        result = root / name / 'results.json'
        if not result.exists():
            continue
        actual = json.loads(subprocess.check_output([sys.executable, '-B', str(HERE / 'summarize_scaling.py'), str(result)]))
        saved = HERE / ('initial-scaling-summary.json' if name in ('scaling-paced', 'scaling-default') else
                        'final-scaling-repeat-summary.json' if name.startswith('final-scaling-repeat') else
                        'final-scaling-summary.json')
        assert json.loads(saved.read_text())[name] == actual[name]
    print(f'Replayed {count} completed KCP/reference trials with original failures retained in logs')
