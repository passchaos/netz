"""Record native KCP window and loss progression on a shared 10 Mbit/s relay."""
import hashlib
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, 'tools/interop/kcp')
from benchmark import trial
from scaling.resources import wait_peers

out = Path('zig-out/kcp-window-recovery')
binary = (out / 'trace-debug/bin/netz-kcp-native-peer').resolve()
for key in list(os.environ):
    if key.startswith('NETZ_KCP_'):
        del os.environ[key]
os.sched_setaffinity(0, {2})
result = dict(binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(), mode='Debug',
              cpus=[4, 5, 6], load_before=os.getloadavg(), trials=[], failures=[])
for size, pairs in ((524288, 1), (2097152, 5)):
    runs = out / 'trace' / str(size)
    runs.mkdir(parents=True)
    for pair in range(1, pairs + 1):
        protocols = ('native_cc', 'native_fec_cc')
        if pair % 2 == 0:
            protocols = tuple(reversed(protocols))
        for protocol in protocols:
            try:
                row = trial(binary, runs, 'rtt20_rate10', 'bulk', 32768, size, 1, 0, pair,
                            protocol, result['cpus'], resource_collector=wait_peers)
                result['trials'].append(row)
                print('PASS', size, pair, protocol, row['throughput_mib_s'], row['records']['client']['kcp_retransmits'])
            except Exception as exc:
                result['failures'].append(dict(size=size, pair=pair, protocol=protocol, error=str(exc)))
                print('FAIL', size, pair, protocol, exc)
            (out/'trace/results.partial.json').write_text(json.dumps(result, indent=2)+'\n')
result['load_after'] = os.getloadavg()
(out/'trace/results.json').write_text(json.dumps(result, indent=2)+'\n')
(out/'trace/results.partial.json').unlink()
