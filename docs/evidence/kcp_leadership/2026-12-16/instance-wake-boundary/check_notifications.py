"""Match every selected native process's actual notification policy to its fixed build."""
import argparse
import json
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('result', type=Path)
parser.add_argument('--policy', choices=['broadcast', 'per_connection'], required=True)
args = parser.parse_args()
r = json.loads(args.result.read_text())
if r['failures']:
    raise ValueError('failed transfers retained')
manifest = r['binaries']['candidate'] if 'binaries' in r else r['native_build']
manifest = manifest.get('source', manifest)
if manifest.get('notification_policy') != args.policy:
    raise ValueError('fixed-build notification policy mismatch')
checked = set()
for trial in r['trials']:
    if 'count' in trial:
        if trial['version'] == 'go' or trial.get('build', 'candidate') != 'candidate':
            continue
        directory = args.result.parent / trial['build'] if 'build' in trial else args.result.parent
        name = f"n{trial['count']}-p{trial['payload']}-fec{int(trial['fec'])}-r{trial['pair']}-{trial['version']}"
    else:
        if trial.get('version') == 'baseline' or not trial['protocol'].startswith('native'):
            continue
        directory = args.result.parent / 'candidate' if trial.get('version') == 'candidate' else args.result.parent
        scenario = {key: trial[key] for key in ['condition', 'mode', 'payload']}
        name = f"{scenario['condition']}-{scenario['mode']}-{scenario['payload']}-r{trial['pair']}-{trial['protocol']}"
    for role in ['client', 'server']:
        path = directory / (name + '-' + role + '.log')
        records = [json.loads(line)['notification_policy'] for line in path.read_text().splitlines()
                   if line.startswith('{"notification_policy":')]
        if records != [args.policy]:
            raise ValueError('missing, duplicate or incorrect actual notification policy: ' + str(path))
        if path in checked:
            raise ValueError('duplicate native process')
        checked.add(path)
if not checked:
    raise ValueError('no native processes checked')
print('PASS', len(checked), 'native process notification records:', args.policy)
