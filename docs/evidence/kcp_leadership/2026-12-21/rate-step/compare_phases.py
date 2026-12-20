"""Pair audited down-step queue delay and up-step utilization."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[5] / 'tools/interop/kcp/contention'))
from check import paired


def summarize(path):
    audit = json.loads(path.read_text())
    rows = {(row['label'], row['pair']): row for row in audit['rows']}
    result = {}
    for label in audit['candidate']:
        phases = {}
        for metric, index in (('forward_wait_p95_ns', 1), ('busy_fraction', 2)):
            ratios = []
            for name, pair in rows:
                if name != label:
                    continue
                old, new = (next((phase for phase in rows[side, pair].get('phases', []) if phase['index'] == index), None)
                            for side in (label, label + '-candidate'))
                if old and new and old[metric] and new[metric] is not None:
                    ratios.append(new[metric] / old[metric])
            if ratios:
                phases[metric] = dict(pairs=len(ratios), **paired(ratios))
        result[label] = phases
    return result


if __name__ == '__main__':
    print(json.dumps({Path(name).stem: summarize(Path(name)) for name in sys.argv[1:]}, indent=2))
