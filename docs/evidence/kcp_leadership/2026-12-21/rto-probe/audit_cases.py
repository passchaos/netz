"""Check controlled impairment receipts and pair the retry count ratios."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[5] / 'tools/interop/kcp/contention'))
from check import paired


def audit(path):
    data = json.loads(path.read_text())
    assert not data['failures'] and data['pairs'] >= 8
    rows = {}
    for trial in data['trials']:
        held = trial.get('reverse_hold')
        reverse = trial.get('reverse_outage')
        forward = trial.get('forward_outage')
        assert sum(item is not None for item in (held, reverse, forward)) == 1
        if held:
            assert held['milliseconds'] == 120 and held['at_forward_payload'] == 320
            assert 0 < held['held_datagrams'] <= trial['relay']['seen'][1]
            assert 0 < held['longest_delay_ms'] <= 120
        if reverse:
            assert reverse['after_large_forward_datagrams'] == 320 and reverse['duration_ms'] == 120
            assert 0 < reverse['dropped_datagrams'] <= trial['relay']['dropped'][1]
        if forward:
            assert forward['at_forward_payload'] == 320 and forward['milliseconds'] == 100
            assert 0 < forward['dropped_payloads'] <= trial['relay']['dropped'][0]
        key = (trial['protocol'], trial['pair'], trial['version'])
        assert key not in rows
        rows[key] = trial['records']['client']['kcp_retransmits']
    counts = {}
    for protocol in ('native_cc', 'native_fec_cc'):
        ratios = []
        for pair in range(1, data['pairs'] + 1):
            old, new = (rows[protocol, pair, version] for version in ('baseline', 'candidate'))
            if old:
                ratios.append(new / old)
        if ratios:
            counts[protocol] = dict(pairs=len(ratios), **paired(ratios))
    assert len(rows) == data['pairs'] * 4
    return dict(verified_transfers=len(rows), retry_ratio=counts)


if __name__ == '__main__':
    print(json.dumps(audit(Path(sys.argv[1])), indent=2))
