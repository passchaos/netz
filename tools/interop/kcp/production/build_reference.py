#!/usr/bin/env python3
"""Build a stock pinned kcp-go adapter without changing the reference checkout."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

COMMIT = 'f7d332cad5a5abc5ded9bc02f89f81803ffff866'

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('checkout', type=Path)
    parser.add_argument('--sources',type=Path)
    parser.add_argument('--build-dir', type=Path, default=Path('zig-out/kcp-go-build'))
    parser.add_argument('--output', type=Path, default=Path('zig-out/bin/kcp-go-peer'))
    args = parser.parse_args()
    checkout = args.checkout.resolve()
    revision = subprocess.check_output(['git','-C',str(checkout),'rev-parse','HEAD'],text=True).strip()
    dirty = subprocess.check_output(['git','-C',str(checkout),'status','--porcelain','--untracked-files=no'],text=True).strip()
    if revision != COMMIT or dirty:
        parser.error(f'requires clean pinned reference {COMMIT}, found {revision}, dirty={bool(dirty)}')
    build, output = args.build_dir.resolve(), args.output.resolve()
    build.mkdir(parents=True,exist_ok=True)
    output.parent.mkdir(parents=True,exist_ok=True)
    source_dir = args.sources.resolve() if args.sources else Path(__file__).resolve().parent/'reference'
    sources = sorted(source_dir.glob('*.go'))
    if not sources: parser.error('reference source directory contains no Go files')
    for source in sources:
        shutil.copyfile(source, build/source.name)
    for name in ['go.mod','go.sum']:
        lock = source_dir/name
        if not lock.exists(): lock=Path(__file__).resolve().parent/'reference'/name
        shutil.copyfile(lock,build/name)
    subprocess.run(['go','mod','edit','-replace','github.com/xtaci/kcp-go/v5='+str(checkout)],cwd=build,check=True)
    subprocess.run(['go','mod','tidy'],cwd=build,check=True)
    subprocess.run(['go','build','-trimpath','-buildvcs=false','-o',str(output),'.'],cwd=build,check=True)
    manifest = {'reference_commit':COMMIT,'reference_tree':subprocess.check_output(['git','-C',str(checkout),'rev-parse','HEAD^{tree}'],text=True).strip(),
                'reference_go_mod_sha256':hashlib.sha256((checkout/'go.mod').read_bytes()).hexdigest(),
                'sources':{str(source):hashlib.sha256(source.read_bytes()).hexdigest() for source in sources},
                'go_version':subprocess.check_output(['go','version'],text=True).strip(),
                'build_flags':['-trimpath','-buildvcs=false'],
                'modules':subprocess.check_output(['go','list','-m','-json','all'],cwd=build,text=True),
                'go_sum_sha256':hashlib.sha256((build/'go.sum').read_bytes()).hexdigest(),
                'binary_sha256':hashlib.sha256(output.read_bytes()).hexdigest()}
    output.with_suffix('.manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    print(json.dumps({k:manifest[k] for k in ['reference_commit','go_version','binary_sha256']},indent=2))
if __name__ == '__main__':
    main()
