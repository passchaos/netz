"""Check whether a matched ACK echoed a timed-out segment's first send."""
import json
from pathlib import Path
import sys


def inspect(path):
    matrix = json.loads(path.read_text())
    assert not matrix['failures']
    rows = []
    for trial in matrix['trials']:
        if not trial['label'].endswith('-candidate'):
            continue
        where = path.parent / f"{trial['pair']}-{trial['label']}"
        relay = json.loads((where / 'relay.json').read_text())
        lines = (where / '0-client.log').read_text().splitlines()
        trace = [list(map(int, row.split()[1:])) for row in lines if row.startswith('TIMEOUT_TRACE ')]
        exhausted = [row for row in trace if row[0] == 0]
        assert len(exhausted) <= trial['records'][0]['client']['kcp_retransmits']
        proofs = []
        for _, timeout_at, sequence, original, resend, transmissions in exhausted:
            if transmissions != 1 or resend == original:
                continue
            matched = next((ack for ack in trace if ack[0] == 1 and ack[1] >= timeout_at
                            and ack[2] == sequence and ack[4] == original), None)
            if matched:
                proofs.append(dict(sequence=sequence, original=original, retry=resend,
                                   ack_delay_after_retry_ms=(matched[1] - timeout_at) / 1e6))
        rows.append(dict(label=trial['label'], pair=trial['pair'], timeouts=len(exhausted),
                         own_queue_drops=[sum(evt[0] == 0 and evt[1] == direction and evt[4] is None
                                              for evt in relay['events']) for direction in (0, 1)],
                         original_echoes=proofs))
    return dict(verified_traces=len(rows), original_echo_trials=sum(bool(row['original_echoes']) for row in rows), trials=rows)


if __name__ == '__main__':
    print(json.dumps(inspect(Path(sys.argv[1])), indent=2))
