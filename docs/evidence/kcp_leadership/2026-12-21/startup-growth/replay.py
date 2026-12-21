"""Re-run the trace and reservation audits from the archived evidence."""
import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
BASE = 'd773e83bd2c549403aed654170edad0ad423726d'
BULK = 'docs/evidence/kcp_leadership/2026-12-20/timeout-flight-recovery'
GROWTH_CASES = ('growth-shared-2097152', 'growth-duplex-2097152',
                'growth-shared-524288', 'growth-duplex-524288')


def compare(name, script, arguments, cwd):
    output = subprocess.check_output([sys.executable, '-B', script, *arguments], cwd=cwd)
    assert output == (HERE / name).read_bytes(), name
    print(f'Reproduced {name}')


def verify_sources(repo):
    manifest = json.loads((HERE / 'provenance.json').read_text())
    assert manifest['base'] == BASE
    sources = subprocess.check_output(['git', '-C', repo, 'archive', BASE, 'src/kcp'])

    def sha(path):
        return hashlib.sha256(path.read_bytes()).hexdigest()

    for name, image in manifest['images'].items():
        assert sha(Path(image['path'])) == image['sha256']
        with TemporaryDirectory() as work:
            tree = Path(work)
            with tarfile.open(fileobj=io.BytesIO(sources)) as archive:
                archive.extractall(tree, filter='data')
            for relative, digest in image['patches'].items():
                source = HERE / relative
                assert sha(source) == digest
                if source.suffix == '.zig':
                    shutil.copyfile(source, tree / 'src/kcp/runtime/pacing/trace.zig')
                    continue
                patch = source.read_bytes()
                if source.suffix == '.gz':
                    patch = gzip.decompress(patch)
                subprocess.run(['git', 'apply', '--include=src/kcp/*'], cwd=work, input=patch, check=True)
            actual = {str(path.relative_to(tree)): sha(path) for path in (tree / 'src/kcp').rglob('*.zig')}
            assert actual == image['runtime_sources'], name
            print(f'Verified {name} source hashes and binary')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('receipts', type=Path, help='directory containing the extracted case directories')
    root = parser.parse_args().receipts.resolve()
    repo = subprocess.check_output(['git', '-C', HERE, 'rev-parse', '--show-toplevel'], text=True).strip()
    verify_sources(repo)
    sources = subprocess.check_output(['git', '-C', repo, 'archive', BASE, 'tools/interop/kcp',
                                       f'{BULK}/check_bulk.py', f'{BULK}/compare_bulk.py'])
    with TemporaryDirectory() as work:
        with tarfile.open(fileobj=io.BytesIO(sources)) as archive:
            archive.extractall(work, filter='data')
        patch = gzip.decompress((HERE.parent / 'wire-burst/candidate.patch.gz').read_bytes())
        subprocess.run(['git', 'apply', '--include=tools/interop/kcp/*',
                        f'--include={BULK}/check_bulk.py'], cwd=work, input=patch, check=True)
        suite = Path(work) / 'tools/interop/kcp/contention'
        compare('trace-report.json', HERE / 'inspect_trace.py',
                ['--suite', suite, *(root / name / 'results.json' for name in ('trace-duplex', 'trace-shared'))],
                work)
        for case in ('outage', 'cap'):
            name = f'reservation-{case}'
            flags = ['--forward-outage'] if case == 'outage' else []
            compare(f'{name}-audit.json', Path(work) / BULK / 'check_bulk.py',
                    [root / name / 'results.json', '--candidate-wire-burst', '10', *flags], work)
    compare('growth-summary.json', HERE / 'summarize_growth.py',
            [root / name / 'results.json' for name in GROWTH_CASES], repo)


if __name__ == '__main__':
    main()
