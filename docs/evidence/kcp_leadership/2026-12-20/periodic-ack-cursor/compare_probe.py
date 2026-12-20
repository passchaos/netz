"""Alternating fixed-mode native peers on short bulk across impaired links."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path.cwd() / 'tools/interop/kcp'))
from benchmark import trial
from scaling.resources import wait_peers

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('baseline', type=Path)
parser.add_argument('candidate', type=Path)
parser.add_argument('--pairs', type=int, default=8)
parser.add_argument('--conditions', nargs='+', default=['rtt20_rate10', 'rtt20', 'rtt20_loss1', 'rtt20_burst3'])
parser.add_argument('--output', required=True, type=Path)
args = parser.parse_args()
cpus = [4, 5, 6]
os.sched_setaffinity(0, {2})
for key in list(os.environ):
    if key.startswith('NETZ_KCP_'):
        del os.environ[key]
binaries = {name: getattr(args, name).resolve() for name in ('baseline', 'candidate')}
args.output.mkdir(parents=True, exist_ok=True)
for name in binaries:
    (args.output / name).mkdir()
result = dict(
    binaries={name: dict(path=str(path), sha256=hashlib.sha256(path.read_bytes()).hexdigest())
              for name, path in binaries.items()},
    load_before=os.getloadavg(), conditions=args.conditions, pairs=args.pairs, cpus=cpus,
    trials=[], failures=[],
)
partial = args.output / 'results.partial.json'
for condition in args.conditions:
    for protocol in ('native_cc', 'native_fec_cc'):
        for pair in range(1, args.pairs + 1):
            for name in (('baseline', 'candidate') if pair % 2 else ('candidate', 'baseline')):
                identity = dict(condition=condition, protocol=protocol, pair=pair, version=name)
                try:
                    row = trial(binaries[name],args.output / name,condition,'bulk',32768,524288,1,0,pair,protocol,cpus,
                                resource_collector=wait_peers, require_fec_policy=True)
                    row.update(identity)
                    result['trials'].append(row)
                    print('PASS', identity, round(row['throughput_mib_s'], 3), row['records']['client']['kcp_retransmits'], flush=True)
                except Exception as error:
                    result['failures'].append(dict(**identity, error=str(error)))
                    print('FAIL', identity, error, flush=True)
                partial.write_text(json.dumps(result, indent=2) + '\n')
result['load_after'] = os.getloadavg()
partial.write_text(json.dumps(result, indent=2) + '\n')
partial.rename(args.output / 'results.json')
sys.exit(bool(result['failures']))
