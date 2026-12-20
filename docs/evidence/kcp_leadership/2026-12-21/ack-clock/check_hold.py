"""Verify hold receipts and separate pairs with incidental queue loss."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[5] / 'tools/interop/kcp/contention'))
from check import paired


def inspect(path):
    matrix = json.loads(path.read_text())
    assert not matrix['failures'] and matrix['cases'] == [['rtt20_rate10', 2097152]]
    selected = {}
    for trial in matrix['trials']:
        hold = trial['reverse_hold']
        assert hold['milliseconds'] == 120 and hold['at_forward_payload'] == 320
        assert 0 < hold['held_datagrams'] <= trial['relay']['seen'][1]
        assert 0 < hold['longest_delay_ms'] <= 120
        assert trial['relay']['seen'][0] >= 320
        selected[trial['protocol'], trial['pair'], trial['version']] = trial
    assert len(selected) == len(matrix['trials'])
    no_drop = {}
    for name in ('native_cc', 'native_fec_cc'):
        ratios = []
        for index in range(1, matrix['pairs'] + 1):
            baseline, candidate = (selected[name, index, version] for version in ('baseline', 'candidate'))
            if not any(baseline['relay']['dropped'] + candidate['relay']['dropped']):
                ratios.append(candidate['throughput_mib_s'] / baseline['throughput_mib_s'])
        no_drop[name] = dict(pairs=len(ratios), **paired(ratios)) if ratios else dict(pairs=0)
    return dict(transfers=len(selected), queue_drops=sum(sum(t['relay']['dropped']) for t in selected.values()),
                transfers_with_drops=sum(any(t['relay']['dropped']) for t in selected.values()), no_drop=no_drop)


if __name__ == '__main__':
    print(json.dumps(inspect(Path(sys.argv[1])), indent=2))
