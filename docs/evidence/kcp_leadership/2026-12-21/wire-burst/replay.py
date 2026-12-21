"""Reproduce the saved audits with the rejected candidate's fixture sources."""
import argparse
import gzip
import io
from pathlib import Path
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
BASE = 'f0c697fd47a5590f2da59ad4f9791dbf93d2116b'
BULK = 'docs/evidence/kcp_leadership/2026-12-20/timeout-flight-recovery'
CASES = ('solo-shared-524288', 'solo-shared-2097152', 'solo-duplex-524288', 'solo-duplex-2097152',
         'auto-six-shared', 'auto-six-duplex', 'capacity-two-shared', 'capacity-two-duplex')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('receipts', type=Path, help='directory containing the extracted raw cases')
    root = parser.parse_args().receipts.resolve()
    repo = subprocess.check_output(['git', '-C', HERE, 'rev-parse', '--show-toplevel'], text=True).strip()
    sources = subprocess.check_output(['git', '-C', repo, 'archive', BASE, 'tools/interop/kcp',
                                       f'{BULK}/check_bulk.py', f'{BULK}/compare_bulk.py'])
    with TemporaryDirectory() as work:
        with tarfile.open(fileobj=io.BytesIO(sources)) as archive:
            archive.extractall(work, filter='data')
        patch = gzip.decompress((HERE / 'candidate.patch.gz').read_bytes())
        subprocess.run(['git', 'apply', '--include=tools/interop/kcp/*',
                        f'--include={BULK}/check_bulk.py'], cwd=work, input=patch, check=True)
        scenarios = [root / case / 'results.json' for case in CASES]
        checks = [
            ('paired-summary.json', HERE / 'summarize.py', *scenarios),
            ('overflow.json', HERE / 'overflow.py', *(path for path in scenarios if 'duplex' in path.parent.name)),
            ('outage-audit.json', Path(work) / BULK / 'check_bulk.py', root / 'outage-two' / 'results.json',
             '--candidate-wire-burst', '2', '--forward-outage'),
        ]
        for name, script, *args in checks:
            actual = subprocess.check_output([sys.executable, '-B', script, *args], cwd=work)
            assert actual == (HERE / name).read_bytes(), name
            print(f'Reproduced {name}')


if __name__ == '__main__':
    main()
