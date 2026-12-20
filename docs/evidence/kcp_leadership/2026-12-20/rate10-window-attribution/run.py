"""Capture native sender and fixed reference traffic on the same UDP relay."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

DEFAULTS = dict(native='zig-out/kcp-direct-ack/release/bin/netz-kcp-native-peer',
                quic='zig-out/bin/netz-kcp-partial-zero-quic-bench')
DEFAULT_HASHES = dict(native='3468f8fc5646430b9a5cc96c5f6a0883a168f0845c62ea6b3c9fc1e738760781',
                      quic='44c6520632788faf8828b85d95ef1e7315c533bbed2e320b6ed3883f77d4bb53')
CASES = (('native_trace', 'native_cc'), ('native_trace', 'native_fec_cc'),
         ('native', 'native_cc'), ('native', 'native_fec_cc'), ('quic', 'quic'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('native_trace', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--pairs', type=int, default=4)
    args = parser.parse_args()
    sys.path.insert(0, str(args.source.resolve() / 'tools/interop/kcp'))
    from benchmark import trial
    from scaling.resources import wait_peers

    for name in list(os.environ):
        if name.startswith('NETZ_KCP_'):
            del os.environ[name]
    os.sched_setaffinity(0, {2})
    cpus = [4, 5, 6]
    binaries = {key: Path(value).resolve() for key, value in dict(DEFAULTS, native_trace=args.native_trace).items()}
    hashes = {key: hashlib.sha256(binary.read_bytes()).hexdigest() for key, binary in binaries.items()}
    assert all(hashes[key] == value for key, value in DEFAULT_HASHES.items())
    args.output.mkdir(parents=True)
    result = dict(binaries={key: dict(path=str(path), sha256=hashes[key]) for key, path in binaries.items()},
                  pairs=args.pairs, cases=CASES, cpus=cpus, controller_cpu=2, load_before=os.getloadavg(),
                  trials=[], failures=[])
    for size in (524288, 2097152):
        for pair in range(1, args.pairs + 1):
            for variant, protocol in CASES if pair % 2 else reversed(CASES):
                where = args.output / str(size) / variant
                where.mkdir(parents=True, exist_ok=True)
                identity = dict(size=size, pair=pair, protocol=protocol, variant=variant)
                try:
                    row = trial(binaries[variant], where, 'rtt20_rate10', 'bulk', 32768, size, 1, 0,
                                pair, protocol, cpus, resource_collector=wait_peers,
                                require_fec_policy=variant != 'quic')
                except Exception as error:
                    result['failures'].append(dict(identity, error=str(error)))
                    print('FAIL', identity, error, flush=True)
                else:
                    result['trials'].append(dict(row, **identity))
                    print('PASS', identity, round(row['throughput_mib_s'], 3),
                          row['records']['client']['kcp_retransmits'], flush=True)
                partial = args.output / 'results.partial.json'
                partial.write_text(json.dumps(result) + '\n')
    result['load_after'] = os.getloadavg()
    partial.write_text(json.dumps(result) + '\n')
    partial.rename(args.output / 'results.json')
    return bool(result['failures'])


if __name__ == '__main__':
    sys.exit(main())
