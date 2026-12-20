# Receive-batch ACK coalescing

## Scope and mechanism

This checkpoint coalesces due ACKs across a receive batch in the reliable
non-pool UDP dispatch path. It changes no wire format, handshake, negotiated
profile, startup default, pacing default or FEC configuration.

- `Session.inputDeferredWithProgress` accepts ARQ input and schedules ACKs
  without emitting them; the batch owner flushes due ACKs after dispatching the
  complete receive batch. ACK threshold, maximum-delay and gap policies are
  preserved through `flushDueAcks`.
- Each queued ACK stores the cumulative receive cursor at its own arrival
  (`Ack.unacknowledged`), so batched ACK segments still advertise the same
  progression as separately sent ACKs instead of all carrying the final cursor.
- `receive.input` recognizes ACK-only datagrams and performs per-ACK-segment
  RTT sampling, retirement, fast-ack accounting and congestion growth. Mixed
  PUSH/ACK datagrams retain their previous once-per-datagram behavior. The
  returned progress-event count feeds FEC clean-link qualification per ACK
  segment, preserving the 32-event adaptation window under coalescing.
- Deferred ACKs are emitted once per touched peer per receive batch, packed
  into one authenticated datagram up to the MTU. Single-packet echoes and the
  OOB reader-pool path retain their previous output timing and packetization.

## Verification

- `logs/debug.log`: Debug `test-kcp` 406/406 (four new ACK-batch regressions)
  and public authenticated FEC echo pass.
- `logs/release.log`: ReleaseFast 410/410 (406 `test-kcp` plus 4 official C
  `interop-kcp` tests) and public echo pass.
- `layout.log` and `layout-audit.json` confirm unchanged audited hot layouts:
  Peer 4992, Owner 880, Encoder 184, Context 3584, waiter Node 64 and Registry
  48.
- Independent checkers pass all three matrices:
  - `quic-check.log`: 312 transfers / 26 paired rows
  - `production-check.log`: 448 transfers / 28 paired rows
  - `scaling-check.log`: 384 trials / 32 paired rows
- Fixed binaries:
  - production `zig-out/bin/netz-kcp-ack-batch-production` SHA256
    `204344de32968abb1572b2d415e8721b9bbcc262e29381f68adde47aa6df52b4`
  - scaling `zig-out/bin/netz-kcp-ack-batch-scaling` SHA256
    `77030008357ab0c2e90bb2f76756540026994b8f3c07d3a4458bd6cdf17df1de`
  - pinned Go reference manifests are beside `results-*`; source patches,
    workload sources, dependency revisions and build inputs are in the two
    `netz-kcp-ack-batch-*.manifest.json` files and `build-inputs.json`.

## Results

All matrices use matched startup `1/2`, eight alternating pairs and fixed
CPUs. Host load was high (QUIC 29.0-32.9, production 25.9-32.2, scaling
24.4-34.5); paired ratios and intervals are the comparison basis.

### Stock-Go production (448 transfers / 28 rows)

Bulk throughput is 12 proven wins, 0 losses and 0 crossing rows with 96/96 pair
wins (1.123-4.476). CPU and RSS medians are lower in 28/28 rows, wire in 20/28,
echo p50 in 14/16 and echo p99 in 13/16. Every bulk wire row is now lower,
including plain loopback 1.068 versus Go 1.085, RTT20 1.074-1.075 versus
1.086-1.087, loss1 1.087-1.090 versus 1.098-1.102, FEC loopback 1.258-1.296
versus 1.428-1.430, RTT20/cc 1.314 versus 1.430 and loss1/cc 1.313 versus
1.442. Bulk CPU also drops substantially (loopback 0.026-0.032 versus
0.065-0.080 s; RTT20 0.010-0.012 versus 0.018-0.026 s). Retained costs are
the eight plain echo wire rows (ACK remains separate from the echo response),
two tiny echo p50 rows (`rtt20_loss1` 20.53-20.58 versus 20.52-20.57 ms) and
three echo p99 rows (`rtt20` plain/no-congestion 24.72 versus 24.28 ms,
`rtt20` FEC/cc 24.66 versus 24.33 ms and `rtt20_loss1` plain/no-congestion
51.40 versus 50.93 ms).

### Matched-startup QUIC (312 transfers / 26 rows)

Bulk throughput is 10 wins and 2 losses: loopback 5.160x/3.925x, RTT20
1.329x/1.293x, burst3 1.346x crossing (6/8)/1.981x win, loss1 1.265x win
(7/8)/1.970x win and reorder5 3.367x/6.845x win. Rate10 remains 0.819/0.692
losses. CPU ratios win all 12 bulk rows (1.25-3.77x). Bulk wire improves across
every non-rate10 row: loopback plain 1.068 versus QUIC 1.058 and FEC 1.248
versus 1.058; RTT20 plain 1.074 versus 1.057 and FEC 1.315 versus 1.057;
burst3 plain 1.114 and FEC 1.415; loss1 plain 1.089 and FEC 1.312; reorder5
plain 1.371 and FEC 1.334. Rate10 wire is unchanged (plain 1.095 versus 1.056,
FEC 1.269 versus 1.056) because the shared bottleneck serializes packets so
the receiver rarely batches them.

### Stock-Go scaling (384 trials / 32 rows)

Throughput is 30 proven wins, 0 losses and two crossing rows
(`N1/p1024/plain/isolated` 1.457 [0.851,3.102], 6/8 and
`N8/p1024/plain/isolated` 1.313 [0.882,1.676], 6/8), with 246/256 pair wins.
p50, CPU and RSS medians are lower in 32/32 rows, p99 in 30/32 and wire splits
16/32. All 16 FEC wire rows are lower (2.61-7.44 versus Go 3.51-8.20); plain
scaling echo rows retain higher wire. The two p99 costs are N8/p1024 isolated
plain 2.080 versus 1.635 ms and FEC 2.048 versus 1.992 ms. The two crossing
plain isolated rows are unchanged-code single-packet echo paths; their 6/8
medians remain above parity and the intervals cross under host load.

## Retained gaps

QUIC rate10 plain/FEC remain proven losses with unchanged burst-limited wire.
Plain echo wire (sixteen production/scaling echo rows) remains higher because
single-packet echoes do not coalesce and ACKs are not yet piggybacked on the
response. Small production echo p50/p99, scaling crossing rows/p99 and
FEC/no-congestion wire 1.412-1.413 remain explicit. Enabled-pacing CPU/tail,
expanded FEC default-path/service qualification, expanded security,
lifecycle/platform and current-platform reference gates remain open in
[ACCEPTANCE.md](../../../../kcp/ACCEPTANCE.md).

## Reproduce

```sh
python3 docs/evidence/kcp_leadership/2026-12-20/ack-batching/build_peers.py
python3 tools/interop/kcp/production/quic/run.py zig-out/bin/netz-kcp-ack-batch-production zig-out/bin/netz-kcp-pacingfast-qualified-quic-bench --pairs 8 --conditions loopback rtt20 rtt20_loss1 rtt20_rate10 rtt20_burst3 rtt20_reorder5 --native-startup 1 2 --output docs/evidence/kcp_leadership/2026-12-20/ack-batching/results-quic
python3 tools/interop/kcp/production/quic/check.py docs/evidence/kcp_leadership/2026-12-20/ack-batching/results-quic/results.json
python3 tools/interop/kcp/production/run.py zig-out/bin/netz-kcp-ack-batch-production zig-out/bin/kcp-go-adaptive-reference --pairs 8 --conditions loopback rtt20 rtt20_loss1 --native-startup 1 2 --output docs/evidence/kcp_leadership/2026-12-20/ack-batching/results-production
python3 tools/interop/kcp/production/check.py docs/evidence/kcp_leadership/2026-12-20/ack-batching/results-production/results.json --qualification
python3 tools/interop/kcp/scaling/run.py zig-out/bin/netz-kcp-ack-batch-scaling zig-out/bin/kcp-go-scaling-adaptive-reference --output docs/evidence/kcp_leadership/2026-12-20/ack-batching/results-scaling --native-startup 1 2
python3 tools/interop/kcp/scaling/check.py docs/evidence/kcp_leadership/2026-12-20/ack-batching/results-scaling/results.json --qualification
python3 docs/evidence/kcp_leadership/2026-12-20/ack-batching/layout.py
```

## Publication verification

The checkpoint commit `971f417920` was pulled (already up to date), reverified
after pull with Debug 406/406 plus public echo
(`postpull-verify-debug.log`), ReleaseFast/official-C 410/410 plus public echo
(`postpull-verify-release.log`), unchanged hot layouts
(`postpull-layout.log`, `postpull-layout-audit.json`), and all three
independent checkers (`postpull-quic-check.log`,
`postpull-production-check.log`, `postpull-scaling-check.log`), and pushed.
`postpull-receipts.json` and `publication.json` record the complete receipt;
`git-pull.log` and `git-push.log` retain the remote branch sequence.
