#!/usr/bin/env python3
"""Replay the two failed seeds with explicit timeout-state diagnostics."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parent
REPO = ROOT.parents[4]
sys.path.insert(0, str(REPO / 'tools/interop/kcp/production/quic'))
from run import production

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--label', default='diagnostics')
parser.add_argument('--output', default='timeout-replay')
args = parser.parse_args()
BINARY = REPO / ('zig-out/bin/netz-kcp-pacing-' + args.label + '-production')
OUT = ROOT / args.output
OUT.mkdir(exist_ok=False)
result = dict(purpose='diagnostic repeats; no performance qualification',
              binary_sha256=hashlib.sha256(BINARY.read_bytes()).hexdigest(), attempts=[])
for attempt in range(1, 9):
    for condition, protocol, rate, seed in [('rtt20_rate10', 'native_fec_cc', 0, 3),
                                           ('rtt20_burst3', 'native_cc', 1250000, 5)]:
        directory = OUT / (condition + '-attempt' + str(attempt))
        directory.mkdir()
        for name in list(os.environ):
            if name.startswith('NETZ_KCP_'):
                os.environ.pop(name)
        os.environ.update(NETZ_KCP_PACING='1', NETZ_KCP_PACING_RATE=str(rate),
                          NETZ_KCP_INITIAL_CWND='10', NETZ_KCP_INITIAL_SSTHRESH='128')
        started = time.monotonic()
        row = dict(condition=condition, protocol=protocol, rate=rate, seed_pair=seed, attempt=attempt)
        try:
            trial = production.udp.trial(BINARY, directory, condition, 'bulk', 32768, 524288,
                                         1, 0, seed, protocol, [4, 5, 6],
                                         resource_collector=lambda processes, executable, deadline:
                                             production.peer_resources.wait_peers(processes, executable, deadline),
                                         require_fec_policy=True)
            row['completed_trial'] = trial
            print('PASS', condition, attempt, trial['throughput_mib_s'], flush=True)
        except Exception as error:
            row['error'] = str(error)
            print('FAIL', condition, attempt, str(error), flush=True)
        row['wall_seconds'] = time.monotonic() - started
        result['attempts'].append(row)
        (OUT / 'results.json').write_text(json.dumps(result, indent=2) + '\n')
